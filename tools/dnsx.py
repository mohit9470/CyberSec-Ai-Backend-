"""
DNS Record Analysis — Wrapper for dnsx.
Queries A, AAAA, CNAME, MX, TXT, NS, and SOA records.
Falls back to Cloudflare DNS-over-HTTPS (DoH) API natively on failure.
"""

import os
import json
import httpx
import asyncio
import shutil
from datetime import datetime

# DNS record types we care about
RECORD_TYPES = ["A", "AAAA", "CNAME", "MX", "TXT", "NS", "SOA"]

async def query_doh_record(client: httpx.AsyncClient, name: str, rtype: str) -> list[str]:
    """Helper to query a specific DNS record type via Cloudflare DoH JSON API."""
    url = "https://cloudflare-dns.com/dns-query"
    params = {"name": name, "type": rtype}
    headers = {"Accept": "application/dns-json"}
    
    try:
        resp = await client.get(url, params=params, headers=headers, timeout=5.0)
        if resp.status_code == 200:
            data = resp.json()
            answers = data.get("Answer", [])
            results = []
            for ans in answers:
                # ans looks like: {"name": "example.com.", "type": 1, "TTL": 120, "data": "93.184.215.14"}
                data_val = ans.get("data")
                if data_val:
                    # Clean training periods from hostname outputs if present
                    if isinstance(data_val, str) and data_val.endswith("."):
                        data_val = data_val[:-1]
                    results.append(str(data_val))
            return results
    except Exception as e:
        print(f"DNS DoH: Failed to query {rtype} record for {name}: {e}")
    return []

async def run_dnsx(target: str) -> dict:
    """
    Runs DNS Record Analysis on target domain.
    Attempts to run local dnsx command if installed, otherwise falls back to Cloudflare DoH.
    """
    # Clean target: strip protocol if present
    if target.startswith("http://"):
        target = target[7:]
    elif target.startswith("https://"):
        target = target[8:]
    if "/" in target:
        target = target.split("/", 1)[0]
    if ":" in target:
        target = target.split(":", 1)[0]

    results = {
        "tool": "dnsx",
        "target": target,
        "scanned_at": datetime.utcnow().isoformat(),
        "records": {},
        "fallback_used": False
    }

    # Check if dnsx binary is available in PATH
    dnsx_bin = shutil.which("dnsx")
    if dnsx_bin:
        # Run binary via subprocess
        try:
            # We request JSON logs outputting all record types
            cmd = [dnsx_bin, "-d", target, "-a", "-aaaa", "-mx", "-txt", "-ns", "-cname", "-soa", "-resp-only", "-json"]
            proc = await asyncio.create_subprocess_exec(
                *cmd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE
            )
            stdout, stderr = await proc.communicate()
            if proc.returncode == 0 and stdout:
                lines = stdout.decode("utf-8").splitlines()
                for line in lines:
                    try:
                        record = json.loads(line.strip())
                        # dnsx JSON output format may contain keys matching record names or types
                        rtype = record.get("type", "unknown").upper()
                        value = record.get("value", "")
                        if rtype and value:
                            if rtype not in results["records"]:
                                results["records"][rtype] = []
                            if value not in results["records"][rtype]:
                                results["records"][rtype].append(value)
                    except Exception:
                        pass
                if results["records"]:
                    return results
        except Exception as err:
            print(f"dnsx CLI execution failed, falling back to DoH: {err}")

    # Fallback to DoH
    results["fallback_used"] = True
    async with httpx.AsyncClient(verify=False) as client:
        tasks = [query_doh_record(client, target, rtype) for rtype in RECORD_TYPES]
        dns_responses = await asyncio.gather(*tasks)
        for rtype, records in zip(RECORD_TYPES, dns_responses):
            if records:
                results["records"][rtype] = sorted(list(set(records)))

    return results

if __name__ == "__main__":
    test_domain = "google.com"
    print(f"Testing run_dnsx on {test_domain}...")
    res = asyncio.run(run_dnsx(test_domain))
    print(json.dumps(res, indent=2))
