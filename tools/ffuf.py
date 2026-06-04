"""
ffuf wrapper — fast web directory and parameter fuzzing
Install: go install -v github.com/ffuf/ffuf/v2@latest
"""

import asyncio
import shutil
import json
import os
import tempfile
from datetime import datetime

DEFAULT_WORDLIST_CONTENT = """admin
api
login
wp-admin
robots.txt
.git
.env
config
config.php
db
database
test
dev
backup
assets
dashboard
index.php
index.html
"""

async def run_ffuf(target_url: str, wordlist_path: str = None, timeout: int = 120) -> dict:
    """
    Run ffuf on a target URL containing 'FUZZ' (or append /FUZZ if not present).
    Example: target_url = "http://example.com/FUZZ" or "http://example.com" (will auto-append /FUZZ)
    """
    ffuf_path = shutil.which("ffuf")
    if not ffuf_path:
        import os
        paths = []
        local_app_data = os.environ.get("LOCALAPPDATA")
        if local_app_data:
            paths.append(os.path.join(local_app_data, r"Microsoft\WindowsApps\ffuf.exe"))
        user_profile = os.environ.get("USERPROFILE")
        if user_profile:
            paths.append(os.path.join(user_profile, r"go\bin\ffuf.exe"))
        go_path = os.environ.get("GOPATH")
        if go_path:
            paths.append(os.path.join(go_path, r"bin\ffuf.exe"))
            
        for path in paths:
            if os.path.exists(path):
                ffuf_path = path
                break

    if not ffuf_path:
        return await run_ffuf_fallback(target_url, wordlist_path)

    # Auto-append FUZZ if not present in the URL
    if "FUZZ" not in target_url:
        if target_url.endswith("/"):
            target_url += "FUZZ"
        else:
            target_url += "/FUZZ"

    # Set up default wordlist if not provided
    if not wordlist_path:
        wordlists_dir = os.path.join(os.path.dirname(__file__), "wordlists")
        os.makedirs(wordlists_dir, exist_ok=True)
        wordlist_path = os.path.join(wordlists_dir, "common.txt")
        if not os.path.exists(wordlist_path):
            with open(wordlist_path, "w", encoding="utf-8") as f:
                f.write(DEFAULT_WORDLIST_CONTENT.strip())

    # Ensure wordlist exists
    if not os.path.exists(wordlist_path):
        return {
            "error": f"Wordlist not found at {wordlist_path}",
            "results": [],
            "count": 0,
        }

    # Create a temporary output file for JSON results
    with tempfile.NamedTemporaryFile(suffix=".json", delete=False) as tmp_file:
        output_path = tmp_file.name

    # Set up standard ffuf flags
    cmd = [
        ffuf_path,
        "-u", target_url,
        "-w", wordlist_path,
        "-o", output_path,
        "-of", "json",
        "-s"  # Silent mode
    ]

    try:
        proc = await asyncio.create_subprocess_exec(
            *cmd,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        await asyncio.wait_for(proc.communicate(), timeout=timeout)
    except asyncio.TimeoutError:
        try: os.unlink(output_path)
        except Exception: pass
        return {"error": f"ffuf timed out after {timeout}s", "results": [], "count": 0}
    except Exception as e:
        try: os.unlink(output_path)
        except Exception: pass
        return {"error": str(e), "results": [], "count": 0}

    results = []
    try:
        if os.path.exists(output_path) and os.path.getsize(output_path) > 0:
            with open(output_path, "r", encoding="utf-8") as f:
                data = json.load(f)
                raw_results = data.get("results", [])
                for r in raw_results:
                    results.append({
                        "input": r.get("input", {}),
                        "url": r.get("url"),
                        "status": r.get("status"),
                        "length": r.get("length"),
                        "words": r.get("words"),
                        "lines": r.get("lines"),
                        "content_type": r.get("content-type"),
                    })
    except Exception as e:
        results = [{"error": f"Failed to parse results: {str(e)}"}]
    finally:
        # Clean up temp file
        try: os.unlink(output_path)
        except Exception: pass

    return {
        "tool": "ffuf",
        "target": target_url,
        "wordlist": wordlist_path,
        "results": results,
        "found": results,
        "count": len(results),
        "scanned_at": datetime.utcnow().isoformat(),
    }


async def run_ffuf_fallback(target_url: str, wordlist_path: str = None) -> dict:
    """Pure-Python fallback fuzzer using httpx to fuzz paths asynchronously."""
    import httpx
    
    # Auto-append FUZZ if not present in the URL
    url_template = target_url
    if "FUZZ" not in url_template:
        if url_template.endswith("/"):
            url_template += "FUZZ"
        else:
            url_template += "/FUZZ"

    # Set up default wordlist if not provided
    if not wordlist_path:
        wordlists_dir = os.path.join(os.path.dirname(__file__), "wordlists")
        os.makedirs(wordlists_dir, exist_ok=True)
        wordlist_path = os.path.join(wordlists_dir, "common.txt")
        if not os.path.exists(wordlist_path):
            with open(wordlist_path, "w", encoding="utf-8") as f:
                f.write(DEFAULT_WORDLIST_CONTENT.strip())

    # Read words
    words = []
    if os.path.exists(wordlist_path):
        with open(wordlist_path, "r", encoding="utf-8") as f:
            words = [line.strip() for line in f if line.strip() and not line.startswith("#")]
    else:
        words = [w.strip() for w in DEFAULT_WORDLIST_CONTENT.strip().splitlines()]

    # Limit to first 25 words for speed in fallback mode
    words = words[:25]

    results = []
    async with httpx.AsyncClient(verify=False, timeout=5.0, follow_redirects=False) as client:
        for word in words:
            # Construct target URL
            fuzz_url = url_template.replace("FUZZ", word)
            try:
                resp = await client.get(fuzz_url)
                # If status code is valid resource indicator
                if resp.status_code in [200, 204, 301, 302, 401, 403]:
                    results.append({
                        "input": {"FUZZ": word},
                        "url": fuzz_url,
                        "status": resp.status_code,
                        "length": len(resp.content),
                        "words": len(resp.text.split()),
                        "lines": len(resp.text.splitlines()),
                        "content_type": resp.headers.get("content-type", "unknown"),
                    })
            except Exception:
                pass

    return {
        "tool": "ffuf",
        "target": target_url,
        "wordlist": wordlist_path,
        "results": results,
        "found": results,
        "count": len(results),
        "scanned_at": datetime.utcnow().isoformat(),
        "fallback_used": True
    }
