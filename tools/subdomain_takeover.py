"""
Subdomain Takeover Checker — Detects dangling DNS records pointing to unclaimed cloud services.
Primary: nuclei with -tags takeover (ProjectDiscovery takeover templates)
Secondary: subjack CLI if installed
"""

import asyncio
import shutil
import json
import os
import httpx
from datetime import datetime


# Known cloud service fingerprints for dangling CNAME detection
TAKEOVER_FINGERPRINTS = {
    "github.io": "There isn't a GitHub Pages site here.",
    "s3.amazonaws.com": "NoSuchBucket",
    "s3-website": "NoSuchBucket",
    "azurewebsites.net": "404 Web Site not found",
    "cloudapp.net": "404 - Web app not found",
    "herokuapp.com": "No such app",
    "surge.sh": "project not found",
    "netlify.com": "Not Found - Request ID",
    "pantheon.io": "404 error unknown site",
    "fastly.net": "Fastly error: unknown domain",
    "helpscoutdocs.com": "No settings were found for this company",
    "ghost.io": "Failed to load resource",
    "zendesk.com": "Help Center Closed",
    "desk.com": "Sorry, We Couldn't Find That Page",
    "bitbucket.io": "Repository not found",
}


async def _check_cname_fingerprint(client: httpx.AsyncClient, subdomain: str) -> dict | None:
    """Check if a subdomain returns a cloud service 'not found' fingerprint."""
    for url in [f"http://{subdomain}", f"https://{subdomain}"]:
        try:
            resp = await client.get(url, timeout=5.0, follow_redirects=True)
            body = resp.text.lower()
            for service, fingerprint in TAKEOVER_FINGERPRINTS.items():
                if fingerprint.lower() in body and service in subdomain:
                    return {
                        "subdomain": subdomain,
                        "service": service,
                        "fingerprint": fingerprint,
                        "status_code": resp.status_code,
                        "url_checked": url,
                    }
        except Exception:
            pass
    return None


async def run_subdomain_takeover(target: str, subdomains: list[str] = None, timeout: int = 180) -> dict:
    """
    Check target domain and its subdomains for subdomain takeover vulnerabilities.

    Args:
        target: Target domain e.g. example.com or URL
        subdomains: Optional pre-discovered subdomain list to check. If None, uses nuclei.
        timeout: Max execution time in seconds

    Returns:
        Structured dict with vulnerable subdomains and cloud service fingerprints.
    """
    # Clean target
    if target.startswith("http://"):
        target = target[7:]
    elif target.startswith("https://"):
        target = target[8:]
    if "/" in target:
        target = target.split("/", 1)[0]
    if ":" in target:
        target = target.split(":", 1)[0]

    results = {
        "tool": "subdomain_takeover",
        "target": target,
        "scanned_at": datetime.utcnow().isoformat(),
        "vulnerable": [],
        "checked": 0,
        "nuclei_findings": [],
        "fingerprint_findings": [],
        "total_vulnerable": 0,
    }

    # === Method 1: nuclei -tags takeover ===
    nuclei_path = shutil.which("nuclei")
    if not nuclei_path:
        for candidate in [
            os.path.join(os.environ.get("USERPROFILE", ""), r"go\bin\nuclei.exe"),
            os.path.join(os.environ.get("LOCALAPPDATA", ""), r"Microsoft\WindowsApps\nuclei.exe"),
        ]:
            if os.path.exists(candidate):
                nuclei_path = candidate
                break

    if nuclei_path:
        cmd = [
            nuclei_path,
            "-u", f"https://{target}",
            "-tags", "takeover,dns",
            "-severity", "critical,high,medium",
            "-json",
            "-silent",
            "-nc",
            "-timeout", "10",
        ]
        try:
            proc = await asyncio.create_subprocess_exec(
                *cmd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            stdout, _ = await asyncio.wait_for(proc.communicate(), timeout=timeout)
            for line in stdout.decode(errors="replace").splitlines():
                line = line.strip()
                if not line:
                    continue
                try:
                    data = json.loads(line)
                    info = data.get("info", {})
                    finding = {
                        "template_id": data.get("template-id", ""),
                        "name": info.get("name", ""),
                        "severity": info.get("severity", "unknown"),
                        "matched_at": data.get("matched-at", ""),
                        "description": info.get("description", ""),
                        "tags": info.get("tags", []),
                        "source": "nuclei",
                    }
                    results["nuclei_findings"].append(finding)
                    results["vulnerable"].append(finding)
                except json.JSONDecodeError:
                    pass
        except (asyncio.TimeoutError, Exception) as e:
            results["nuclei_error"] = str(e)
    else:
        results["nuclei_note"] = "nuclei not installed — using fingerprint-based checks only."

    # === Method 2: HTTP Fingerprint check on known subdomains ===
    subs_to_check = subdomains or []

    # Always check the target domain itself and common subdomain patterns
    common_patterns = [
        f"www.{target}", f"dev.{target}", f"staging.{target}",
        f"api.{target}", f"beta.{target}", f"app.{target}",
        f"test.{target}", f"mail.{target}", f"cdn.{target}",
    ]
    subs_to_check = list(set(subs_to_check + common_patterns))
    results["checked"] = len(subs_to_check)

    async with httpx.AsyncClient(verify=False, timeout=5.0) as client:
        tasks = [_check_cname_fingerprint(client, sub) for sub in subs_to_check]
        fingerprint_results = await asyncio.gather(*tasks, return_exceptions=True)

    for fr in fingerprint_results:
        if isinstance(fr, dict) and fr is not None:
            fr["source"] = "fingerprint"
            results["fingerprint_findings"].append(fr)
            results["vulnerable"].append(fr)

    # === Method 3: subjack CLI (if available) ===
    subjack_path = shutil.which("subjack")
    if subjack_path and subs_to_check:
        import tempfile
        with tempfile.NamedTemporaryFile(mode="w", suffix=".txt", delete=False) as f:
            f.write("\n".join(subs_to_check))
            tmpfile = f.name
        try:
            cmd_subjack = [subjack_path, "-w", tmpfile, "-t", "20", "-timeout", "30", "-o", "-", "-ssl"]
            proc = await asyncio.create_subprocess_exec(
                *cmd_subjack,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            stdout, _ = await asyncio.wait_for(proc.communicate(), timeout=60)
            subjack_output = stdout.decode(errors="replace").strip()
            if subjack_output:
                for line in subjack_output.splitlines():
                    if line.strip():
                        results["vulnerable"].append({
                            "subdomain": line.strip(),
                            "source": "subjack",
                        })
        except Exception as e:
            results["subjack_error"] = str(e)
        finally:
            try:
                os.unlink(tmpfile)
            except Exception:
                pass

    results["total_vulnerable"] = len(results["vulnerable"])
    return results


if __name__ == "__main__":
    import sys
    target = sys.argv[1] if len(sys.argv) > 1 else "example.com"
    print(f"Testing subdomain takeover check on {target}...")
    res = asyncio.run(run_subdomain_takeover(target))
    print(f"Vulnerable: {res['total_vulnerable']}")
    for v in res["vulnerable"]:
        print(f"  [VULN] {v}")
