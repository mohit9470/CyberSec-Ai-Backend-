"""
shodan wrapper — query Shodan API for target host intelligence
"""

import os
import socket
import re
import httpx
import asyncio
from datetime import datetime


def _is_ip(target: str) -> bool:
    """Check if target is an IPv4 address."""
    return bool(re.match(r"^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$", target))


async def run_shodan(target: str, timeout: int = 30) -> dict:
    """
    Query Shodan API for target host info (IP or domain).
    Resolves domain to IP first if needed.
    """
    api_key = os.getenv("SHODAN_API_KEY")
    if not api_key or api_key.startswith("your-") or api_key == "SHODAN_API_KEY":
        return {
            "error": "Shodan API Key not configured",
            "install": "Add SHODAN_API_KEY=your_key to your .env file. Get a free developer key at account.shodan.io",
            "results": {},
        }

    # Resolve domain to IP if target is a hostname
    ip = target
    resolved_from = None
    if not _is_ip(target):
        try:
            # Run blocking DNS resolution in thread executor
            loop = asyncio.get_event_loop()
            ip = await loop.run_in_executor(None, socket.gethostbyname, target)
            resolved_from = target
        except Exception as e:
            return {
                "error": f"Failed to resolve hostname {target}",
                "details": str(e)
            }

    url = f"https://api.shodan.io/shodan/host/{ip}"
    params = {"key": api_key}

    try:
        async with httpx.AsyncClient() as client:
            resp = await client.get(url, params=params, timeout=timeout)
            
            if resp.status_code == 404:
                return {
                    "tool": "shodan",
                    "target": target,
                    "ip": ip,
                    "resolved_from": resolved_from,
                    "message": "No public Shodan data found for this host IP.",
                    "ports": [],
                    "vulns": [],
                }
            elif resp.status_code == 401 or resp.status_code == 403:
                return {
                    "error": "Shodan authentication failed",
                    "details": "Invalid Shodan API Key. Check your .env file."
                }
            elif resp.status_code != 200:
                return {
                    "error": f"Shodan API returned status code {resp.status_code}",
                    "details": resp.text
                }
            
            data = resp.json()
    except httpx.RequestError as e:
        return {"error": "HTTP request failed", "details": str(e)}
    except Exception as e:
        return {"error": "Unknown error querying Shodan", "details": str(e)}

    # Parse and structure the Shodan result fields
    parsed_results = {
        "ip": data.get("ip_str"),
        "resolved_from": resolved_from,
        "ports": data.get("ports", []),
        "hostnames": data.get("hostnames", []),
        "org": data.get("org"),
        "isp": data.get("isp"),
        "country": data.get("country_name"),
        "os": data.get("os"),
        "last_update": data.get("last_update"),
        "vulns": data.get("vulns", []),
        "tags": data.get("tags", []),
    }

    return {
        "tool": "shodan",
        "target": target,
        "results": parsed_results,
        "scanned_at": datetime.utcnow().isoformat(),
    }
