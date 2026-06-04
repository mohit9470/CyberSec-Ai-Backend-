"""
nmap wrapper — network port scanning and service detection
Install: sudo apt install nmap  OR  brew install nmap
"""

import asyncio, shutil, re, os
from datetime import datetime


async def run_nmap(target: str, ports: str = "80,443,22,21,8080,8443,3306,5432",
                   timeout: int = 120) -> dict:
    """
    Run nmap SYN scan on target.
    Returns structured list of open ports with service info.
    """
    nmap_path = shutil.which("nmap")
    if not nmap_path:
        # Check standard Windows installation paths
        for path in [
            r"C:\Program Files (x86)\Nmap\nmap.exe",
            r"C:\Program Files\Nmap\nmap.exe",
        ]:
            if os.path.exists(path):
                nmap_path = path
                break

    if not nmap_path:
        return {
            "error": "nmap not installed",
            "install": "sudo apt install nmap",
            "open_ports": [],
        }

    # -sV = service version detection, -T4 = aggressive timing, --open = only open ports
    cmd = [nmap_path, "-sV", "-T4", "--open", "-p", ports, target]

    try:
        proc = await asyncio.create_subprocess_exec(
            *cmd,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        stdout, stderr = await asyncio.wait_for(proc.communicate(), timeout=timeout)
    except asyncio.TimeoutError:
        return {"error": f"nmap timed out after {timeout}s", "target": target, "open_ports": []}
    except Exception as e:
        return {"error": str(e), "target": target, "open_ports": []}

    output = stdout.decode()
    open_ports = _parse_nmap_output(output)

    return {
        "tool": "nmap",
        "target": target,
        "ports_scanned": ports,
        "open_ports": open_ports,
        "count": len(open_ports),
        "raw": output,
        "scanned_at": datetime.utcnow().isoformat(),
    }


def _parse_nmap_output(output: str) -> list:
    """Parse nmap output into structured port list."""
    ports = []
    # Match lines like: 80/tcp   open  http    Apache httpd 2.4.41
    pattern = re.compile(r"(\d+)/(tcp|udp)\s+open\s+(\S+)\s*(.*)")
    for line in output.splitlines():
        m = pattern.match(line.strip())
        if m:
            ports.append({
                "port": int(m.group(1)),
                "protocol": m.group(2),
                "service": m.group(3),
                "version": m.group(4).strip(),
                "state": "open",
            })
    return ports
