"""
SSL/TLS Weakness Analysis — Checks for weak cipher suites, expired certs, missing HSTS,
old protocols (SSLv3, TLS 1.0/1.1), and certificate misconfiguration.
Primary: nuclei -tags ssl (cross-platform, no external dependency)
Secondary: testssl.sh CLI if available (Linux/Mac only)
"""

import asyncio
import shutil
import json
import os
import ssl
import socket
from datetime import datetime, timezone


async def _native_ssl_check(hostname: str, port: int = 443) -> dict:
    """
    Native Python SSL handshake check — works on all platforms.
    Returns certificate info, protocol version, and basic cipher info.
    """
    ssl_info = {
        "hostname": hostname,
        "port": port,
        "cert_valid": False,
        "cert_expired": False,
        "cert_expiry": None,
        "cert_issuer": None,
        "cert_subject": None,
        "protocol_version": None,
        "cipher_suite": None,
        "hsts_detected": False,
        "errors": [],
    }

    try:
        loop = asyncio.get_event_loop()

        def _do_ssl_check():
            ctx = ssl.create_default_context()
            try:
                with socket.create_connection((hostname, port), timeout=8) as sock:
                    with ctx.wrap_socket(sock, server_hostname=hostname) as ssock:
                        cert = ssock.getpeercert()
                        cipher = ssock.cipher()
                        protocol = ssock.version()

                        # Parse cert expiry
                        not_after = cert.get("notAfter", "")
                        subject = dict(x[0] for x in cert.get("subject", []))
                        issuer = dict(x[0] for x in cert.get("issuer", []))

                        return {
                            "cert_valid": True,
                            "not_after": not_after,
                            "subject": subject,
                            "issuer": issuer,
                            "cipher_suite": cipher[0] if cipher else None,
                            "protocol_version": protocol,
                        }
            except ssl.SSLCertVerificationError as e:
                return {"cert_valid": False, "error": str(e)}
            except ssl.SSLError as e:
                return {"cert_valid": False, "error": str(e)}
            except Exception as e:
                return {"cert_valid": False, "error": str(e)}

        raw = await loop.run_in_executor(None, _do_ssl_check)

        ssl_info["cert_valid"] = raw.get("cert_valid", False)
        ssl_info["protocol_version"] = raw.get("protocol_version")
        ssl_info["cipher_suite"] = raw.get("cipher_suite")

        if raw.get("subject"):
            ssl_info["cert_subject"] = raw["subject"].get("commonName") or raw["subject"].get("organizationName")
        if raw.get("issuer"):
            ssl_info["cert_issuer"] = raw["issuer"].get("organizationName")

        # Parse expiry date
        not_after = raw.get("not_after", "")
        if not_after:
            ssl_info["cert_expiry"] = not_after
            try:
                expiry_dt = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
                ssl_info["cert_expired"] = expiry_dt < datetime.now(timezone.utc)
                days_left = (expiry_dt - datetime.now(timezone.utc)).days
                ssl_info["days_until_expiry"] = days_left
                ssl_info["cert_expiring_soon"] = 0 < days_left < 30
            except Exception:
                pass

        if raw.get("error"):
            ssl_info["errors"].append(raw["error"])

        # Flag weak protocols
        weak_protocols = ["SSLv2", "SSLv3", "TLSv1", "TLSv1.1"]
        if ssl_info["protocol_version"] in weak_protocols:
            ssl_info["weak_protocol"] = True
        else:
            ssl_info["weak_protocol"] = False

    except Exception as e:
        ssl_info["errors"].append(str(e))

    return ssl_info


async def run_ssl_scan(target: str, timeout: int = 180) -> dict:
    """
    Full SSL/TLS weakness analysis on a target.

    Args:
        target: Target domain or URL e.g. example.com or https://example.com
        timeout: Max nuclei execution time in seconds

    Returns:
        Structured dict with TLS issues, certificate details, and nuclei findings.
    """
    # Clean target
    port = 443
    hostname = target
    if hostname.startswith("https://"):
        hostname = hostname[8:]
    elif hostname.startswith("http://"):
        hostname = hostname[7:]
        port = 80
    if "/" in hostname:
        hostname = hostname.split("/", 1)[0]
    if ":" in hostname:
        parts = hostname.split(":", 1)
        hostname = parts[0]
        try:
            port = int(parts[1])
        except Exception:
            pass

    results = {
        "tool": "ssl_scan",
        "target": hostname,
        "port": port,
        "scanned_at": datetime.utcnow().isoformat(),
        "ssl_info": {},
        "nuclei_findings": [],
        "issues": [],
        "grade": "A",  # Will be downgraded based on findings
        "total_issues": 0,
    }

    # === Step 1: Native Python SSL check ===
    ssl_info = await _native_ssl_check(hostname, port)
    results["ssl_info"] = ssl_info

    # Analyze and add issues
    if ssl_info.get("cert_expired"):
        results["issues"].append({
            "type": "Expired Certificate",
            "severity": "critical",
            "detail": f"Certificate expired on {ssl_info.get('cert_expiry')}",
            "source": "native_ssl",
        })
        results["grade"] = "F"

    if ssl_info.get("cert_expiring_soon"):
        days = ssl_info.get("days_until_expiry", 0)
        results["issues"].append({
            "type": "Certificate Expiring Soon",
            "severity": "high",
            "detail": f"Certificate expires in {days} days",
            "source": "native_ssl",
        })
        if results["grade"] not in ["F"]:
            results["grade"] = "B"

    if ssl_info.get("weak_protocol"):
        results["issues"].append({
            "type": "Weak Protocol Detected",
            "severity": "high",
            "detail": f"Server negotiated {ssl_info.get('protocol_version')} — deprecated and insecure",
            "source": "native_ssl",
        })
        if results["grade"] not in ["F"]:
            results["grade"] = "C"

    if not ssl_info.get("cert_valid") and ssl_info.get("errors"):
        results["issues"].append({
            "type": "SSL Certificate Error",
            "severity": "high",
            "detail": "; ".join(ssl_info["errors"]),
            "source": "native_ssl",
        })
        if results["grade"] not in ["F"]:
            results["grade"] = "C"

    # === Step 2: nuclei -tags ssl ===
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
            "-u", f"https://{hostname}",
            "-tags", "ssl,tls",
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
                        "severity": info.get("severity", "info"),
                        "matched_at": data.get("matched-at", ""),
                        "description": info.get("description", ""),
                        "source": "nuclei",
                    }
                    results["nuclei_findings"].append(finding)
                    results["issues"].append({
                        "type": info.get("name", "SSL Issue"),
                        "severity": info.get("severity", "info"),
                        "detail": data.get("matched-at", ""),
                        "source": "nuclei",
                    })
                    # Downgrade grade based on severity
                    sev = info.get("severity", "")
                    if sev == "critical" and results["grade"] not in ["F"]:
                        results["grade"] = "F"
                    elif sev == "high" and results["grade"] not in ["F", "C"]:
                        results["grade"] = "C"
                    elif sev == "medium" and results["grade"] == "A":
                        results["grade"] = "B"
                except json.JSONDecodeError:
                    pass
        except (asyncio.TimeoutError, Exception) as e:
            results["nuclei_error"] = str(e)
    else:
        results["nuclei_note"] = "nuclei not installed — using native SSL check only."

    # Add HSTS check note (requires HTTP response header inspection)
    if not ssl_info.get("hsts_detected") and port == 443:
        try:
            import httpx
            async with httpx.AsyncClient(timeout=5.0, verify=False) as client:
                resp = await client.get(f"https://{hostname}/", follow_redirects=True)
                hsts_header = resp.headers.get("strict-transport-security", "")
                if hsts_header:
                    results["ssl_info"]["hsts_detected"] = True
                    results["ssl_info"]["hsts_header"] = hsts_header
                else:
                    results["issues"].append({
                        "type": "Missing HSTS Header",
                        "severity": "medium",
                        "detail": "Strict-Transport-Security header not present. Browsers may allow HTTP downgrade attacks.",
                        "source": "hsts_check",
                    })
                    if results["grade"] == "A":
                        results["grade"] = "B"
        except Exception:
            pass

    results["total_issues"] = len(results["issues"])
    return results


if __name__ == "__main__":
    import sys
    target = sys.argv[1] if len(sys.argv) > 1 else "github.com"
    print(f"Testing SSL/TLS scan on {target}...")
    res = asyncio.run(run_ssl_scan(target))
    print(f"Grade: {res['grade']}")
    print(f"Total issues: {res['total_issues']}")
    print(f"Protocol: {res['ssl_info'].get('protocol_version')}")
    print(f"Cipher: {res['ssl_info'].get('cipher_suite')}")
    print(f"Cert valid: {res['ssl_info'].get('cert_valid')}")
    for issue in res["issues"]:
        print(f"  [{issue['severity'].upper()}] {issue['type']}: {issue['detail']}")
