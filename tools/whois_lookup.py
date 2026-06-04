"""
WHOIS lookup — domain registration info
Uses python-whois library (no external binary needed)
pip install python-whois
"""

import asyncio
from datetime import datetime


async def run_whois(domain: str) -> dict:
    """
    Run WHOIS lookup on a domain.
    Uses python-whois which works cross-platform without system tools.
    """
    loop = asyncio.get_event_loop()
    try:
        import whois as python_whois
    except ImportError:
        return {
            "error": "python-whois not installed",
            "install": "pip install python-whois",
        }

    try:
        result = await loop.run_in_executor(None, python_whois.whois, domain)
        return {
            "tool": "whois",
            "domain": domain,
            "registrar": str(result.registrar) if result.registrar else None,
            "creation_date": str(result.creation_date[0] if isinstance(result.creation_date, list)
                                 else result.creation_date),
            "expiration_date": str(result.expiration_date[0] if isinstance(result.expiration_date, list)
                                   else result.expiration_date),
            "updated_date": str(result.updated_date[0] if isinstance(result.updated_date, list)
                                else result.updated_date),
            "name_servers": result.name_servers if isinstance(result.name_servers, list)
                            else [result.name_servers] if result.name_servers else [],
            "status": result.status if isinstance(result.status, list)
                      else [result.status] if result.status else [],
            "emails": result.emails if isinstance(result.emails, list)
                      else [result.emails] if result.emails else [],
            "org": str(result.org) if result.org else None,
            "country": str(result.country) if result.country else None,
            "dnssec": str(result.dnssec) if hasattr(result, "dnssec") else None,
            "scanned_at": datetime.utcnow().isoformat(),
        }
    except Exception as e:
        return {"error": str(e), "domain": domain, "tool": "whois"}
