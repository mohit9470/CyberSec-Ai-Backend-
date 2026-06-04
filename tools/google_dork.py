"""
Google Dorking — Search helper for OSINT.
Formulates search queries (dorks) and executes them using DuckDuckGo HTML search natively.
Provides clickable search engine URLs on fallback/rate-limiting.
"""

import httpx
import re
import urllib.parse
import asyncio
from datetime import datetime

# Common Google Dorks for VAPT Recon
COMMON_DORKS = {
    "directory_listing": 'site:{target} intitle:"index of /"',
    "config_files": "site:{target} ext:xml OR ext:conf OR ext:cnf OR ext:reg OR ext:inf OR ext:rdp OR ext:cfg OR ext:txt OR ext:ora OR ext:ini",
    "database_files": "site:{target} ext:sql OR ext:dbf OR ext:mdb",
    "backup_files": "site:{target} ext:bkf OR ext:bkp OR ext:bak OR ext:old OR ext:backup",
    "exposed_env": 'site:{target} "DB_PASSWORD" OR "SECRET_KEY" OR "aws_access_key_id" OR ext:env',
    "login_pages": "site:{target} inurl:login OR inurl:admin OR inurl:portal OR inurl:dashboard",
    "public_docs": "site:{target} ext:pdf OR ext:doc OR ext:docx OR ext:xls OR ext:xlsx OR ext:ppt OR ext:pptx",
}

async def run_google_dork(target: str, dork_type: str = "login_pages", custom_dork: str = None) -> dict:
    """
    Formulates and executes a Google dork.
    Uses DuckDuckGo HTML search scraper as a lightweight fallback.
    Returns discovered URLs and direct click-through search links.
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

    # Resolve query
    if custom_dork:
        query = custom_dork
    else:
        dork_template = COMMON_DORKS.get(dork_type, COMMON_DORKS["login_pages"])
        query = dork_template.format(target=target)

    # Encode query for URL links
    encoded_query = urllib.parse.quote_plus(query)
    
    results = {
        "tool": "google_dork",
        "target": target,
        "dork_type": dork_type if not custom_dork else "custom",
        "query": query,
        "scanned_at": datetime.utcnow().isoformat(),
        "google_search_url": f"https://google.com/search?q={encoded_query}",
        "duckduckgo_search_url": f"https://html.duckduckgo.com/html/?q={encoded_query}",
        "urls": [],
        "rate_limited": False
    }

    # Execute search query via DDG HTML
    headers = {
        "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"
    }

    try:
        async with httpx.AsyncClient(timeout=8.0) as client:
            resp = await client.get(results["duckduckgo_search_url"], headers=headers)
            if resp.status_code == 200:
                html_content = resp.text
                
                # Extract all absolute links from DDG HTML search results
                # DDG HTML page includes result link redirects in format: /l/?kh=-1&uddg=https%3A%2F%2F...
                # Or standard direct organic href link matches
                raw_links = re.findall(r'href=["\']([^"\']+)["\']', html_content)
                organic_links = set()
                
                for link in raw_links:
                    # Clean up DDG redirect links
                    if "/l/?uddg=" in link:
                        parsed_link = urllib.parse.urlparse(link)
                        queries = urllib.parse.parse_qs(parsed_link.query)
                        if "uddg" in queries and queries["uddg"]:
                            url_val = queries["uddg"][0]
                            # Filter results for target to stay relevant
                            if target in url_val and "duckduckgo" not in url_val:
                                organic_links.add(url_val)
                    elif link.startswith("http://") or link.startswith("https://"):
                        if "duckduckgo" not in link and "ddg" not in link and target in link:
                            organic_links.add(link)
                            
                results["urls"] = sorted(list(organic_links))
            elif resp.status_code == 403 or "captcha" in resp.text.lower():
                results["rate_limited"] = True
                print("DDG HTML search returned rate limit / captcha block.")
            else:
                print(f"DDG HTML search returned status code {resp.status_code}")
    except Exception as e:
        print(f"DDG search query failed: {e}")
        # Gracefully handle search connection failures by providing browser click fallbacks
        results["error"] = str(e)

    return results

if __name__ == "__main__":
    test_domain = "nmap.org"
    print(f"Testing Google Dorking on {test_domain}...")
    res = asyncio.run(run_google_dork(test_domain, dork_type="login_pages"))
    print(f"Dork Query: {res.get('query')}")
    print(f"Results found: {len(res.get('urls', []))}")
    if res.get("urls"):
        print("URLs:")
        for url in res.get("urls"):
            print(" -", url)
    else:
        print("Fallback search URL:", res.get("google_search_url"))
