"""
nuclei wrapper — fast vulnerability scanner using templates
Install: go install -v github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest
         nuclei -update-templates
"""

import asyncio, shutil, json
from datetime import datetime


async def run_nuclei(target: str, templates: list[str] = None,
                     severity: list[str] = None, timeout: int = 180) -> dict:
    """
    Run nuclei on a target URL/IP.

    templates: list of template categories e.g. ['cves', 'exposures', 'misconfiguration']
    severity:  list of severity levels e.g. ['critical', 'high', 'medium']
    """
    nuclei_path = shutil.which("nuclei")
    if not nuclei_path:
        import os
        paths = []
        local_app_data = os.environ.get("LOCALAPPDATA")
        if local_app_data:
            paths.append(os.path.join(local_app_data, r"Microsoft\WindowsApps\nuclei.exe"))
        user_profile = os.environ.get("USERPROFILE")
        if user_profile:
            paths.append(os.path.join(user_profile, r"go\bin\nuclei.exe"))
        go_path = os.environ.get("GOPATH")
        if go_path:
            paths.append(os.path.join(go_path, r"bin\nuclei.exe"))
            
        for path in paths:
            if os.path.exists(path):
                nuclei_path = path
                break

    if not nuclei_path:
        # Fall back to pure-Python vulnerability checks
        return await run_nuclei_fallback(target, templates, severity)

    if templates is None:
        templates = ["cves", "exposures", "misconfiguration"]
    if severity is None:
        severity = ["critical", "high", "medium"]

    cmd = [
        nuclei_path,
        "-u", target,
        "-json",          # JSON output for easy parsing
        "-silent",
        "-nc",            # no color
        "-severity", ",".join(severity),
        "-tags", ",".join(templates),
        "-timeout", "10", # per-request timeout in seconds
    ]

    try:
        proc = await asyncio.create_subprocess_exec(
            *cmd,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        stdout, stderr = await asyncio.wait_for(proc.communicate(), timeout=timeout)
    except asyncio.TimeoutError:
        return {"error": f"nuclei timed out after {timeout}s", "findings": []}
    except Exception as e:
        return {"error": str(e), "findings": []}

    findings = []
    for line in stdout.decode().splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            data = json.loads(line)
            findings.append({
                "template_id": data.get("template-id"),
                "name": data.get("info", {}).get("name"),
                "severity": data.get("info", {}).get("severity"),
                "description": data.get("info", {}).get("description"),
                "matched_at": data.get("matched-at"),
                "curl_command": data.get("curl-command"),
                "tags": data.get("info", {}).get("tags", []),
                "reference": data.get("info", {}).get("reference", []),
                "cvss_score": data.get("info", {}).get("classification", {}).get("cvss-score"),
                "cve_id": data.get("info", {}).get("classification", {}).get("cve-id"),
            })
        except json.JSONDecodeError:
            pass

    return {
        "tool": "nuclei",
        "target": target,
        "templates_used": templates,
        "severity_filter": severity,
        "findings": findings,
        "total": len(findings),
        "critical": sum(1 for f in findings if f.get("severity") == "critical"),
        "high":     sum(1 for f in findings if f.get("severity") == "high"),
        "medium":   sum(1 for f in findings if f.get("severity") == "medium"),
        "low":      sum(1 for f in findings if f.get("severity") == "low"),
        "scanned_at": datetime.utcnow().isoformat(),
    }


async def run_nuclei_fallback(target: str, templates: list[str] = None, severity: list[str] = None) -> dict:
    """Pure-Python fallback for nuclei vulnerability scanning using HTTP checks."""
    import httpx
    
    if templates is None:
        templates = ["cves", "exposures", "misconfiguration"]
    if severity is None:
        severity = ["critical", "high", "medium", "low"]

    # Normalize target URL
    url = target
    if not url.startswith("http://") and not url.startswith("https://"):
        url = f"https://{url}"

    findings = []
    
    # Use a client with follow_redirects=False to inspect exact paths
    async with httpx.AsyncClient(verify=False, timeout=8.0, follow_redirects=False) as client:
        # Check exposures
        if "exposures" in templates:
            # 1. Git config exposure
            try:
                git_url = f"{url.rstrip('/')}/.git/config"
                resp = await client.get(git_url)
                if resp.status_code == 200 and "[core]" in resp.text:
                    findings.append({
                        "template_id": "git-config-exposure",
                        "name": "Git Configuration Exposure",
                        "severity": "high",
                        "description": "The .git/config file containing repository metadata was found exposed.",
                        "matched_at": git_url,
                        "curl_command": f"curl -i {git_url}",
                        "tags": ["exposures", "git", "config"],
                        "reference": ["https://git-scm.com/docs/git-config"],
                        "cvss_score": 7.5,
                        "cve_id": None
                    })
            except Exception:
                pass

            # 2. Env file exposure
            try:
                env_url = f"{url.rstrip('/')}/.env"
                resp = await client.get(env_url)
                if resp.status_code == 200 and any(k in resp.text for k in ["DB_", "API_", "SECRET_", "PASSWORD"]):
                    findings.append({
                        "template_id": "env-file-exposure",
                        "name": "Environment File (.env) Exposure",
                        "severity": "critical",
                        "description": "An exposed environment file containing sensitive configurations and secrets was found.",
                        "matched_at": env_url,
                        "curl_command": f"curl -i {env_url}",
                        "tags": ["exposures", "env", "config"],
                        "reference": ["https://vulnerable.exposed/env"],
                        "cvss_score": 9.8,
                        "cve_id": None
                    })
            except Exception:
                pass

            # 3. Robots.txt check
            try:
                robots_url = f"{url.rstrip('/')}/robots.txt"
                resp = await client.get(robots_url)
                if resp.status_code == 200 and "disallow:" in resp.text.lower():
                    findings.append({
                        "template_id": "robots-txt-exposure",
                        "name": "Robots.txt Sensitive Path Disclosure",
                        "severity": "low",
                        "description": "A robots.txt file was found containing Disallow rules which expose private paths.",
                        "matched_at": robots_url,
                        "curl_command": f"curl -i {robots_url}",
                        "tags": ["exposures", "robots"],
                        "reference": ["https://developers.google.com/search/docs/crawling-indexing/robots/intro"],
                        "cvss_score": 2.5,
                        "cve_id": None
                    })
            except Exception:
                pass

        # Check misconfigurations (Headers and Info Leaks)
        if "misconfiguration" in templates:
            try:
                resp = await client.get(url)
                
                # Check server header disclosure
                server_hdr = resp.headers.get("server")
                if server_hdr and any(x in server_hdr.lower() for x in ["apache/", "nginx/", "iis/", "openssl"]):
                    findings.append({
                        "template_id": "server-header-disclosure",
                        "name": "Server Software Version Disclosure",
                        "severity": "low",
                        "description": f"The Server header discloses software information and versions: {server_hdr}",
                        "matched_at": url,
                        "curl_command": f"curl -i {url}",
                        "tags": ["misconfiguration", "headers"],
                        "reference": [],
                        "cvss_score": 3.0,
                        "cve_id": None
                    })
                
                # Check missing security headers
                missing_headers = []
                if "strict-transport-security" not in resp.headers:
                    missing_headers.append("HSTS")
                if "x-frame-options" not in resp.headers:
                    missing_headers.append("X-Frame-Options")
                if "content-security-policy" not in resp.headers:
                    missing_headers.append("Content-Security-Policy")
                    
                if missing_headers:
                    findings.append({
                        "template_id": "missing-security-headers",
                        "name": "Missing Security Headers",
                        "severity": "medium",
                        "description": f"The target website is missing security headers: {', '.join(missing_headers)}",
                        "matched_at": url,
                        "curl_command": f"curl -i {url}",
                        "tags": ["misconfiguration", "headers"],
                        "reference": [],
                        "cvss_score": 5.0,
                        "cve_id": None
                    })
            except Exception:
                pass

    # Filter findings based on severity parameter
    filtered_findings = [f for f in findings if f["severity"] in severity]

    return {
        "tool": "nuclei",
        "target": target,
        "templates_used": templates,
        "severity_filter": severity,
        "findings": filtered_findings,
        "total": len(filtered_findings),
        "critical": sum(1 for f in filtered_findings if f.get("severity") == "critical"),
        "high":     sum(1 for f in filtered_findings if f.get("severity") == "high"),
        "medium":   sum(1 for f in filtered_findings if f.get("severity") == "medium"),
        "low":      sum(1 for f in filtered_findings if f.get("severity") == "low"),
        "scanned_at": datetime.utcnow().isoformat(),
        "fallback_used": True
    }
