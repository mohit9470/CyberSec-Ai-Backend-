"""
XSS Detection — Routes nuclei with XSS-focused template tags.
Detects reflected, stored, DOM-based XSS, and header injection vulnerabilities.
"""

import asyncio
import shutil
import json
import os
from datetime import datetime


XSS_TEMPLATE_TAGS = ["xss", "headless"]
XSS_SEVERITIES = ["critical", "high", "medium", "low"]


async def run_xss_scan(target: str, severity: list[str] = None, timeout: int = 180) -> dict:
    """
    Run XSS-focused nuclei scan on a target URL.

    Args:
        target: Target URL e.g. https://example.com
        severity: Severity levels to filter (default: critical, high, medium)
        timeout: Max execution time in seconds (default 180)

    Returns:
        Structured dict with XSS findings, affected endpoints, and payloads.
    """
    if not target.startswith("http"):
        target = f"https://{target}"

    if severity is None:
        severity = ["critical", "high", "medium"]

    results = {
        "tool": "xss_scan",
        "target": target,
        "scanned_at": datetime.utcnow().isoformat(),
        "findings": [],
        "total": 0,
        "reflected_xss": 0,
        "stored_xss": 0,
        "dom_xss": 0,
    }

    # Locate nuclei binary
    nuclei_path = shutil.which("nuclei")
    if not nuclei_path:
        for candidate in [
            os.path.join(os.environ.get("USERPROFILE", ""), r"go\bin\nuclei.exe"),
            os.path.join(os.environ.get("LOCALAPPDATA", ""), r"Microsoft\WindowsApps\nuclei.exe"),
        ]:
            if os.path.exists(candidate):
                nuclei_path = candidate
                break

    if not nuclei_path:
        return await run_xss_fallback(target, severity)

    cmd = [
        nuclei_path,
        "-u", target,
        "-tags", ",".join(XSS_TEMPLATE_TAGS),
        "-severity", ",".join(severity),
        "-json",
        "-silent",
        "-nc",
        "-timeout", "10",
        "-max-redirects", "3",
    ]

    try:
        proc = await asyncio.create_subprocess_exec(
            *cmd,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        stdout, stderr = await asyncio.wait_for(proc.communicate(), timeout=timeout)
    except asyncio.TimeoutError:
        results["error"] = f"XSS scan timed out after {timeout}s"
        return results
    except Exception as e:
        results["error"] = str(e)
        return results

    for line in stdout.decode(errors="replace").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            data = json.loads(line)
            template_id = data.get("template-id", "")
            info = data.get("info", {})
            tags = info.get("tags", [])

            finding = {
                "template_id": template_id,
                "name": info.get("name", ""),
                "severity": info.get("severity", "unknown"),
                "description": info.get("description", ""),
                "matched_at": data.get("matched-at", ""),
                "extracted_results": data.get("extracted-results", []),
                "curl_command": data.get("curl-command", ""),
                "tags": tags,
                "reference": info.get("reference", []),
            }
            results["findings"].append(finding)

            # Classify XSS type
            sev = info.get("severity", "")
            name_lower = info.get("name", "").lower()
            if "dom" in name_lower or "dom" in str(tags):
                results["dom_xss"] += 1
            elif "stored" in name_lower:
                results["stored_xss"] += 1
            else:
                results["reflected_xss"] += 1

        except json.JSONDecodeError:
            pass

    results["total"] = len(results["findings"])
    results["critical"] = sum(1 for f in results["findings"] if f.get("severity") == "critical")
    results["high"] = sum(1 for f in results["findings"] if f.get("severity") == "high")
    results["medium"] = sum(1 for f in results["findings"] if f.get("severity") == "medium")

    return results


async def run_xss_fallback(target: str, severity: list[str] = None) -> dict:
    """Pure-Python fallback for XSS detection scanner checking URL parameter reflection."""
    import urllib.parse
    import httpx
    
    if severity is None:
        severity = ["critical", "high", "medium", "low"]

    results = {
        "tool": "xss_scan",
        "target": target,
        "scanned_at": datetime.utcnow().isoformat(),
        "findings": [],
        "total": 0,
        "reflected_xss": 0,
        "stored_xss": 0,
        "dom_xss": 0,
        "fallback_used": True
    }

    # Normalize target URL
    url = target
    if not url.startswith("http://") and not url.startswith("https://"):
        url = f"https://{url}"

    parsed = urllib.parse.urlparse(url)
    params = urllib.parse.parse_qs(parsed.query)

    # If no parameters, let's test a few common ones
    test_params = list(params.keys())
    if not test_params:
        test_params = ["q", "query", "id", "search", "name", "redirect", "url"]

    # We will test parameter reflection
    payload = "<script>alert('XSS')</script>"
    
    async with httpx.AsyncClient(verify=False, timeout=8.0, follow_redirects=True) as client:
        # 1. Check reflected parameters
        for param in test_params[:4]: # test at most 4 params to avoid flooding
            try:
                # Construct query parameters
                qs = {p: (params[p][0] if p in params else "1") for p in test_params}
                qs[param] = payload
                
                # Strip existing query and build url
                base_url = urllib.parse.urlunparse((parsed.scheme or "https", parsed.netloc, parsed.path, "", "", ""))
                resp = await client.get(base_url, params=qs)
                
                if payload in resp.text:
                    finding = {
                        "template_id": "reflected-xss",
                        "name": f"Reflected Cross-Site Scripting (XSS) in Parameter '{param}'",
                        "severity": "high",
                        "description": f"User input in query parameter '{param}' is reflected in the HTML response without adequate sanitization or encoding.",
                        "matched_at": f"{base_url}?{urllib.parse.urlencode(qs)}",
                        "curl_command": f"curl -g '{base_url}?{urllib.parse.urlencode(qs)}'",
                        "tags": ["xss", "reflected"],
                        "reference": ["https://owasp.org/www-community/attacks/xss/"],
                        "cvss_score": 6.1
                    }
                    if finding["severity"] in severity:
                        results["findings"].append(finding)
                        results["reflected_xss"] += 1
            except Exception:
                pass

        # 2. Check DOM XSS sources
        try:
            resp = await client.get(url)
            body_lower = resp.text.lower()
            dom_sinks = ["eval(", "document.write(", "innerHTML", "location.hash", "window.name"]
            found_sinks = [sink for sink in dom_sinks if sink.lower() in body_lower]
            if found_sinks:
                finding = {
                    "template_id": "dom-xss",
                    "name": "Potential DOM-based Cross-Site Scripting (DOM XSS)",
                    "severity": "medium",
                    "description": f"The page source contains common client-side sinks/sources that can lead to DOM XSS: {', '.join(found_sinks)}",
                    "matched_at": url,
                    "curl_command": f"curl -i {url}",
                    "tags": ["xss", "dom"],
                    "reference": ["https://owasp.org/www-community/attacks/DOM_Based_XSS"],
                    "cvss_score": 5.4
                }
                if finding["severity"] in severity:
                    results["findings"].append(finding)
                    results["dom_xss"] += 1
        except Exception:
            pass

    results["total"] = len(results["findings"])
    results["critical"] = sum(1 for f in results["findings"] if f.get("severity") == "critical")
    results["high"] = sum(1 for f in results["findings"] if f.get("severity") == "high")
    results["medium"] = sum(1 for f in results["findings"] if f.get("severity") == "medium")
    results["low"] = sum(1 for f in results["findings"] if f.get("severity") == "low")

    return results


if __name__ == "__main__":
    import sys
    target = sys.argv[1] if len(sys.argv) > 1 else "https://example.com"
    print(f"Testing XSS scan on {target}...")
    res = asyncio.run(run_xss_scan(target))
    print(f"Total findings: {res['total']}")
    print(f"Reflected XSS: {res['reflected_xss']}, Stored: {res['stored_xss']}, DOM: {res['dom_xss']}")
    for f in res["findings"]:
        print(f"  [{f['severity'].upper()}] {f['name']} at {f['matched_at']}")

