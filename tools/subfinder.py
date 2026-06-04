"""
subfinder wrapper — fast passive subdomain enumeration
Install: go install -v github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest
"""

import asyncio, shutil, json
from datetime import datetime


async def run_subfinder(domain: str, timeout: int = 60) -> dict:
    """
    Run subfinder on a domain and return structured results.
    Falls back to a clear error message if subfinder is not installed.
    """
    subfinder_path = shutil.which("subfinder")
    if not subfinder_path:
        import os
        paths = []
        local_app_data = os.environ.get("LOCALAPPDATA")
        if local_app_data:
            paths.append(os.path.join(local_app_data, r"Microsoft\WindowsApps\subfinder.exe"))
        user_profile = os.environ.get("USERPROFILE")
        if user_profile:
            paths.append(os.path.join(user_profile, r"go\bin\subfinder.exe"))
        go_path = os.environ.get("GOPATH")
        if go_path:
            paths.append(os.path.join(go_path, r"bin\subfinder.exe"))
            
        for path in paths:
            if os.path.exists(path):
                subfinder_path = path
                break

    if not subfinder_path:
        return _not_installed("subfinder", "go install github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest")

    cmd = [subfinder_path, "-d", domain, "-silent", "-json"]

    try:
        proc = await asyncio.create_subprocess_exec(
            *cmd,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        stdout, stderr = await asyncio.wait_for(proc.communicate(), timeout=timeout)
    except asyncio.TimeoutError:
        return {"error": f"subfinder timed out after {timeout}s", "domain": domain}
    except Exception as e:
        return {"error": str(e), "domain": domain}

    subdomains = []
    for line in stdout.decode().splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            data = json.loads(line)
            subdomains.append({
                "subdomain": data.get("host", line),
                "ip": data.get("ip", ""),
                "source": data.get("source", "subfinder"),
            })
        except json.JSONDecodeError:
            subdomains.append({"subdomain": line, "ip": "", "source": "subfinder"})

    return {
        "tool": "subfinder",
        "domain": domain,
        "subdomains": subdomains,
        "count": len(subdomains),
        "scanned_at": datetime.utcnow().isoformat(),
    }


def _not_installed(tool: str, install_cmd: str) -> dict:
    return {
        "error": f"{tool} not installed",
        "install": install_cmd,
        "subdomains": [],
        "count": 0,
    }
