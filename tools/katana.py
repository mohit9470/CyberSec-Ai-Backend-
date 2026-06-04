"""
katana wrapper — fast JS-aware web crawler and spider
Install: go install -v github.com/projectdiscovery/katana/cmd/katana@latest
"""

import asyncio
import shutil
import json
from datetime import datetime


async def run_katana(target_url: str, depth: int = 2, timeout: int = 120) -> dict:
    """
    Run katana on a target URL to extract links and JS endpoints.
    depth: crawl depth (default: 2 for speed)
    """
    katana_path = shutil.which("katana")
    if not katana_path:
        import os
        paths = []
        local_app_data = os.environ.get("LOCALAPPDATA")
        if local_app_data:
            paths.append(os.path.join(local_app_data, r"Microsoft\WindowsApps\katana.exe"))
        user_profile = os.environ.get("USERPROFILE")
        if user_profile:
            paths.append(os.path.join(user_profile, r"go\bin\katana.exe"))
        go_path = os.environ.get("GOPATH")
        if go_path:
            paths.append(os.path.join(go_path, r"bin\katana.exe"))
            
        for path in paths:
            if os.path.exists(path):
                katana_path = path
                break

    if not katana_path:
        return await run_katana_fallback(target_url, depth)

    cmd = [
        katana_path,
        "-u", target_url,
        "-d", str(depth),
        "-json",             # JSON output format
        "-silent",           # Silent mode (no banner)
        "-jc",               # Compact JSON output
        "-nc"                # No color
    ]

    try:
        proc = await asyncio.create_subprocess_exec(
            *cmd,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        stdout, stderr = await asyncio.wait_for(proc.communicate(), timeout=timeout)
    except asyncio.TimeoutError:
        return {"error": f"katana timed out after {timeout}s", "endpoints": [], "count": 0}
    except Exception as e:
        return {"error": str(e), "endpoints": [], "count": 0}

    endpoints = []
    for line in stdout.decode().splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            data = json.loads(line)
            # Katana JSON output structure has "request" or direct fields like "url" / "endpoint"
            endpoint_url = data.get("request", {}).get("url") or data.get("url") or data.get("endpoint")
            if endpoint_url:
                endpoints.append({
                    "url": endpoint_url,
                    "source": data.get("source", "crawler"),
                    "tag": data.get("tag", ""),
                    "attribute": data.get("attribute", ""),
                })
        except json.JSONDecodeError:
            endpoints.append({
                "url": line,
                "source": "crawler",
                "tag": "",
                "attribute": "",
            })

    return {
        "tool": "katana",
        "target": target_url,
        "depth": depth,
        "endpoints": endpoints,
        "urls": [ep["url"] for ep in endpoints],
        "count": len(endpoints),
        "scanned_at": datetime.utcnow().isoformat(),
    }


async def run_katana_fallback(target_url: str, depth: int = 2) -> dict:
    """Pure-Python fallback web crawler using httpx and regular expressions."""
    import re
    import urllib.parse
    import httpx
    
    # Normalize target URL
    url = target_url
    if not url.startswith("http://") and not url.startswith("https://"):
        url = f"https://{url}"

    parsed_target = urllib.parse.urlparse(url)
    target_domain = parsed_target.netloc

    visited = set()
    to_visit = {url}
    endpoints = []

    # Simple regexes to extract links/scripts
    href_re = re.compile(r'href=["\']([^"\']+)["\']', re.IGNORECASE)
    src_re = re.compile(r'src=["\']([^"\']+)["\']', re.IGNORECASE)
    action_re = re.compile(r'action=["\']([^"\']+)["\']', re.IGNORECASE)

    async with httpx.AsyncClient(verify=False, timeout=5.0, follow_redirects=True) as client:
        for current_depth in range(depth):
            if not to_visit:
                break
            
            next_visit = set()
            for current_url in list(to_visit)[:10]:  # limit to max 10 pages scanned to avoid hang
                if current_url in visited:
                    continue
                visited.add(current_url)

                try:
                    resp = await client.get(current_url)
                    if resp.status_code != 200:
                        continue

                    # Parse links from the page
                    html = resp.text
                    found_links = set()
                    found_links.update(href_re.findall(html))
                    found_links.update(src_re.findall(html))
                    found_links.update(action_re.findall(html))

                    for link in found_links:
                        # Clean and absolute-ize link
                        link = link.strip()
                        if not link or link.startswith("javascript:") or link.startswith("mailto:") or link.startswith("tel:"):
                            continue
                        
                        abs_link = urllib.parse.urljoin(current_url, link)
                        # Remove fragment
                        abs_link = urllib.parse.urlsplit(abs_link)._replace(fragment="").geturl()

                        parsed_link = urllib.parse.urlparse(abs_link)
                        
                        # Only follow links inside the same target domain
                        if parsed_link.netloc == target_domain:
                            if abs_link not in visited:
                                next_visit.add(abs_link)

                        # Add as endpoint finding
                        endpoints.append({
                            "url": abs_link,
                            "source": "fallback_crawler",
                            "tag": "a" if "href" in link else "script" if "src" in link else "form",
                            "attribute": "href" if "href" in link else "src" if "src" in link else "action",
                        })
                except Exception:
                    pass

            to_visit = next_visit

    # Deduplicate endpoints by URL
    unique_endpoints = []
    seen_urls = set()
    for ep in endpoints:
        if ep["url"] not in seen_urls:
            seen_urls.add(ep["url"])
            unique_endpoints.append(ep)

    return {
        "tool": "katana",
        "target": target_url,
        "depth": depth,
        "endpoints": unique_endpoints,
        "urls": list(seen_urls),
        "count": len(unique_endpoints),
        "scanned_at": datetime.utcnow().isoformat(),
        "fallback_used": True
    }
