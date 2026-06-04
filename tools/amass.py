"""
amass wrapper — in-depth subdomain enumeration with active/passive modes
Install: go install -v github.com/owasp-amass/amass/v4/...@master
"""

import asyncio, shutil
from datetime import datetime


async def run_amass(domain: str, passive: bool = True, timeout: int = 120) -> dict:
    """
    Run amass enum on a domain.
    passive=True uses only passive sources (faster, stealthier).
    passive=False adds active DNS bruting (slower, louder).
    """
    amass_path = shutil.which("amass")
    if not amass_path:
        import os
        paths = []
        local_app_data = os.environ.get("LOCALAPPDATA")
        if local_app_data:
            paths.append(os.path.join(local_app_data, r"Microsoft\WindowsApps\amass.exe"))
        user_profile = os.environ.get("USERPROFILE")
        if user_profile:
            paths.append(os.path.join(user_profile, r"go\bin\amass.exe"))
        go_path = os.environ.get("GOPATH")
        if go_path:
            paths.append(os.path.join(go_path, r"bin\amass.exe"))
            
        for path in paths:
            if os.path.exists(path):
                amass_path = path
                break

    if not amass_path:
        return {
            "error": "amass not installed",
            "install": "go install github.com/owasp-amass/amass/v4/...@master",
            "subdomains": [],
            "count": 0,
        }

    cmd = [amass_path, "enum", "-d", domain, "-silent"]
    if passive:
        cmd.append("-passive")

    try:
        proc = await asyncio.create_subprocess_exec(
            *cmd,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        stdout, stderr = await asyncio.wait_for(proc.communicate(), timeout=timeout)
    except asyncio.TimeoutError:
        return {"error": f"amass timed out after {timeout}s", "domain": domain, "subdomains": [], "count": 0}
    except Exception as e:
        return {"error": str(e), "domain": domain, "subdomains": [], "count": 0}

    subdomains = []
    for line in stdout.decode().splitlines():
        line = line.strip()
        if line and domain in line:
            subdomains.append({"subdomain": line, "source": "amass"})

    return {
        "tool": "amass",
        "domain": domain,
        "mode": "passive" if passive else "active",
        "subdomains": subdomains,
        "count": len(subdomains),
        "scanned_at": datetime.utcnow().isoformat(),
    }
