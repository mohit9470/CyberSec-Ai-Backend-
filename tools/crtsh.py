"""
crt.sh Certificate Transparency logs — Harvester for historical subdomains.
Natively queries crt.sh output JSON to extract unique subdomains.
"""

import httpx
import json
import asyncio
from datetime import datetime
from urllib.parse import urlparse

async def run_crtsh(target: str) -> dict:
    """
    Queries crt.sh for certificate logs matching target domain.
    Extracts, cleans, and returns a unique list of subdomains.
    """
    # Clean target: strip protocols, ports, and paths
    if target.startswith("http://"):
        target = target[7:]
    elif target.startswith("https://"):
        target = target[8:]
    if "/" in target:
        target = target.split("/", 1)[0]
    if ":" in target:
        target = target.split(":", 1)[0]

    results = {
        "tool": "crtsh",
        "target": target,
        "scanned_at": datetime.utcnow().isoformat(),
        "subdomains": []
    }

    url = "https://crt.sh/"
    params = {
        "q": f"%.{target}",
        "output": "json"
    }
    
    headers = {
        "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) CyberSecAI/1.0"
    }

    try:
        # Use a longer timeout because crt.sh database query can sometimes take a few seconds
        async with httpx.AsyncClient(timeout=15.0) as client:
            resp = await client.get(url, params=params, headers=headers)
            if resp.status_code == 200:
                data = resp.json()
                subdomains = set()
                
                for entry in data:
                    # name_value can contain multiple domains separated by newlines
                    name_value = entry.get("name_value", "")
                    common_name = entry.get("common_name", "")
                    
                    for name in (name_value.splitlines() + [common_name]):
                        name = name.strip().lower()
                        # Remove leading wildcard '*.'
                        if name.startswith("*."):
                            name = name[2:]
                        # Clean up formatting
                        if name.startswith("."):
                            name = name[1:]
                            
                        # Verify it belongs to the target domain
                        if name == target or name.endswith(f".{target}"):
                            # Avoid false positives or weird strings
                            if name and not name.startswith(" ") and "." in name:
                                subdomains.add(name)
                                
                results["subdomains"] = sorted(list(subdomains))
            else:
                print(f"crt.sh returned status code {resp.status_code}")
    except Exception as e:
        print(f"crt.sh API lookup encountered an error: {e}")
        # Return empty list on failure rather than raising exception
        results["error"] = str(e)

    return results

if __name__ == "__main__":
    test_domain = "google.com"
    print(f"Testing crt.sh on {test_domain}...")
    res = asyncio.run(run_crtsh(test_domain))
    print(f"Subdomains found: {len(res.get('subdomains', []))}")
    if res.get("subdomains"):
        print("Sample:", res.get("subdomains")[:10])
