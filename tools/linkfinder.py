"""
LinkFinder — Extract endpoints and routes from Javascript source files.
Native Python implementation based on LinkFinder regex patterns by Gerben Javado.
Runs out-of-the-box with no external binary requirements.
"""

import re
import os
import httpx
import asyncio
from datetime import datetime
from urllib.parse import urljoin, urlparse

# Javado's LinkFinder regex for finding endpoints/paths in JS content
ENDPOINT_REGEX = re.compile(
    r'(?:"|\')'                               # Start quote " or '
    r'('                                      # Capture Group 1: full path/URL
    r'((?:[a-zA-Z]{1,10}:)?//[^/\s"\'`()<>]+)?' # Optional protocol and domain (wrapped in optional group)
    r'((?:/|\.\./|\./)[a-zA-Z0-9_/%-]+)+'     # One or more path segments starting with /, ./, or ../
    r'(\?[a-zA-Z0-9_.=-]+)?'                 # Optional query params
    r'(?:&[a-zA-Z0-9_.=-]+)*'                # Optional extra query params
    r')'
    r'(?:"|\')',                              # End quote " or '
    re.VERBOSE
)

# Regex to find script files in HTML
SCRIPT_SRC_REGEX = re.compile(r'<script\s+[^>]*src=["\']([^"\']+)["\']', re.IGNORECASE)

# Regex to find inline javascript blocks in HTML
INLINE_JS_REGEX = re.compile(r'<script(?:\s+[^>]*)?>([\s\S]*?)</script>', re.IGNORECASE)

def extract_endpoints_from_text(text: str) -> list[str]:
    """Applies LinkFinder regex to extract unique endpoints from raw JS/text."""
    if not text:
        return []
    matches = ENDPOINT_REGEX.findall(text)
    endpoints = []
    for match in matches:
        # Match is a tuple if we have multiple nested groups in the regex.
        # With our regex structure, the first element (match[0]) is the full match.
        endpoint = match[0] if isinstance(match, tuple) else match
        endpoint = endpoint.strip()
        # Avoid false positives (e.g. file extensions or common patterns)
        if len(endpoint) > 1 and not endpoint.startswith("//www.w3.org") and not endpoint.endswith(".png") and not endpoint.endswith(".jpg") and not endpoint.endswith(".css"):
            endpoints.append(endpoint)
    return sorted(list(set(endpoints)))

async def fetch_file(client: httpx.AsyncClient, url: str) -> str:
    """Helper to fetch a URL safely with timeout."""
    try:
        resp = await client.get(url, timeout=8.0, follow_redirects=True)
        if resp.status_code == 200:
            return resp.text
    except Exception as e:
        print(f"LinkFinder: Failed to fetch {url}: {e}")
    return ""

async def run_linkfinder(target_url: str) -> dict:
    """
    Mine a target URL (either HTML page or direct JS file) for routes and endpoints.
    Resolves relative URLs to absolute links.
    """
    if not target_url.startswith("http://") and not target_url.startswith("https://"):
        target_url = "http://" + target_url

    parsed_target = urlparse(target_url)
    base_domain = parsed_target.netloc

    results = {
        "tool": "linkfinder",
        "target": target_url,
        "scanned_at": datetime.utcnow().isoformat(),
        "scripts_parsed_count": 0,
        "endpoints": [],
        "inline_endpoints": [],
        "script_endpoints": {}
    }

    all_endpoints = set()

    async with httpx.AsyncClient(verify=False, headers={"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) CyberSecAI/1.0"}) as client:
        # Fetch the main target content
        main_content = await fetch_file(client, target_url)
        if not main_content:
            return {"error": f"Failed to retrieve target URL: {target_url}", "tool": "linkfinder", "target": target_url}

        # Case A: Direct JS file scanning
        is_js_file = target_url.endswith(".js") or ".js?" in target_url
        if is_js_file:
            endpoints = extract_endpoints_from_text(main_content)
            results["scripts_parsed_count"] = 1
            results["script_endpoints"][target_url] = endpoints
            all_endpoints.update(endpoints)
        else:
            # Case B: HTML page scanning (extract scripts and inline blocks)
            # 1. Parse inline javascript blocks
            inline_blocks = INLINE_JS_REGEX.findall(main_content)
            for block in inline_blocks:
                endpoints = extract_endpoints_from_text(block)
                results["inline_endpoints"].extend(endpoints)
                all_endpoints.update(endpoints)
            results["inline_endpoints"] = sorted(list(set(results["inline_endpoints"])))

            # 2. Find external script file references
            script_srcs = SCRIPT_SRC_REGEX.findall(main_content)
            script_urls = []
            for src in script_srcs:
                absolute_url = urljoin(target_url, src)
                # Only crawl script files belonging to the same host/domain to avoid crawling external CDNs (unless configured)
                if urlparse(absolute_url).netloc == base_domain:
                    script_urls.append(absolute_url)

            script_urls = list(set(script_urls))
            results["scripts_parsed_count"] = len(script_urls)

            # Fetch and parse external script files concurrently
            if script_urls:
                fetch_tasks = [fetch_file(client, url) for url in script_urls]
                script_contents = await asyncio.gather(*fetch_tasks)
                for script_url, content in zip(script_urls, script_contents):
                    if content:
                        endpoints = extract_endpoints_from_text(content)
                        results["script_endpoints"][script_url] = endpoints
                        all_endpoints.update(endpoints)

        # Merge and deduplicate all discovered endpoints
        results["endpoints"] = sorted(list(all_endpoints))
        
    return results

if __name__ == "__main__":
    # Test stub
    test_url = "https://google.com"
    print(f"Testing LinkFinder on {test_url}...")
    res = asyncio.run(run_linkfinder(test_url))
    print(f"Scripts scanned: {res.get('scripts_parsed_count')}")
    print(f"Endpoints found: {len(res.get('endpoints', []))}")
    if res.get('endpoints'):
        print(f"Sample: {res.get('endpoints')[:5]}")
