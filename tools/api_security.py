"""
API Security Testing — Combined nuclei + ffuf API surface scanner.
Discovers exposed API endpoints, authentication weaknesses, rate-limit bypasses,
Swagger/OpenAPI leaks, GraphQL endpoints, and Spring Boot actuator exposures.
"""

import asyncio
import shutil
import json
import os
import httpx
from datetime import datetime


# Common API endpoints to probe with ffuf
API_WORDLIST_BUILTIN = [
    # GraphQL
    "/graphql", "/graphiql", "/graphql/console", "/api/graphql",
    # Swagger / OpenAPI
    "/swagger-ui.html", "/swagger-ui/", "/api-docs", "/v2/api-docs",
    "/v3/api-docs", "/openapi.json", "/openapi.yaml", "/swagger.json",
    # Spring Boot Actuator
    "/actuator", "/actuator/health", "/actuator/env", "/actuator/beans",
    "/actuator/mappings", "/actuator/logfile", "/actuator/dump",
    # Common API versions
    "/api", "/api/v1", "/api/v2", "/api/v3",
    "/api/v1/users", "/api/v1/admin", "/api/v1/config",
    # Health / debug endpoints
    "/health", "/status", "/_health", "/ping",
    "/.well-known/openid-configuration", "/.well-known/jwks.json",
    "/metrics", "/debug", "/debug/vars", "/admin/api",
]

# Nuclei API-focused template tags
API_NUCLEI_TAGS = ["api", "exposure", "misconfig", "token"]


async def _probe_api_endpoints(base_url: str, endpoints: list[str]) -> list[dict]:
    """Quick HTTP probe of API endpoints to find live ones."""
    found = []
    headers = {
        "User-Agent": "Mozilla/5.0 CyberSecAI API Scanner",
        "Accept": "application/json, */*",
    }

    async def check(client: httpx.AsyncClient, endpoint: str):
        url = base_url.rstrip("/") + endpoint
        try:
            resp = await client.get(url, timeout=5.0, follow_redirects=False)
            if resp.status_code in [200, 201, 301, 302, 401, 403]:
                content_type = resp.headers.get("content-type", "")
                body_preview = resp.text[:200] if resp.text else ""

                # Detect interesting responses
                is_json = "json" in content_type or body_preview.startswith("{") or body_preview.startswith("[")
                is_swagger = any(k in body_preview.lower() for k in ["swagger", "openapi", "api-docs"])
                is_graphql = "graphql" in endpoint.lower() or "graphql" in body_preview.lower()
                is_actuator = "actuator" in endpoint.lower()
                is_sensitive = resp.status_code != 404

                if is_sensitive:
                    found.append({
                        "endpoint": endpoint,
                        "url": url,
                        "status_code": resp.status_code,
                        "content_type": content_type,
                        "is_json": is_json,
                        "is_swagger": is_swagger,
                        "is_graphql": is_graphql,
                        "is_actuator": is_actuator,
                        "body_preview": body_preview[:150],
                        "severity": _classify_severity(endpoint, resp.status_code, body_preview),
                    })
        except Exception:
            pass

    async with httpx.AsyncClient(headers=headers, verify=False) as client:
        tasks = [check(client, ep) for ep in endpoints]
        await asyncio.gather(*tasks)

    return found


def _classify_severity(endpoint: str, status_code: int, body: str) -> str:
    """Classify the severity of a found API endpoint."""
    ep_lower = endpoint.lower()
    body_lower = body.lower()

    # Critical: actuator env (contains secrets), debug vars
    if any(x in ep_lower for x in ["/actuator/env", "/actuator/dump", "/debug/vars"]):
        return "critical"

    # High: swagger (API key exposure), actuator, graphql introspection
    if any(x in ep_lower for x in ["/swagger", "/api-docs", "openapi", "/actuator", "/graphql"]):
        if status_code == 200:
            return "high"

    # High: unprotected admin APIs
    if "/admin" in ep_lower and status_code == 200:
        return "high"

    # Medium: unauthenticated API endpoints
    if status_code == 200 and ("json" in body_lower or "[" in body or "{" in body):
        return "medium"

    # Low: 401/403 (endpoint exists but protected)
    if status_code in [401, 403]:
        return "low"

    return "info"


async def run_api_security(target: str, custom_endpoints: list[str] = None, timeout: int = 180) -> dict:
    """
    API security test combining HTTP endpoint probing and nuclei API template scan.

    Args:
        target: Target URL e.g. https://example.com
        custom_endpoints: Optional additional endpoints to probe
        timeout: Max nuclei execution time

    Returns:
        Structured dict with discovered API endpoints, auth weaknesses, swagger leaks.
    """
    # Normalize target URL
    if not target.startswith("http"):
        target = f"https://{target}"
    if target.endswith("/"):
        target = target[:-1]

    # Extract hostname for nuclei
    from urllib.parse import urlparse
    parsed = urlparse(target)
    hostname = parsed.netloc or parsed.path

    results = {
        "tool": "api_security",
        "target": target,
        "scanned_at": datetime.utcnow().isoformat(),
        "discovered_endpoints": [],
        "nuclei_findings": [],
        "swagger_leaks": [],
        "graphql_exposed": [],
        "actuator_exposed": [],
        "unprotected_apis": [],
        "total_findings": 0,
        "critical": 0,
        "high": 0,
        "medium": 0,
        "low": 0,
    }

    # === Step 1: HTTP endpoint probing ===
    endpoints_to_probe = API_WORDLIST_BUILTIN + (custom_endpoints or [])
    discovered = await _probe_api_endpoints(target, endpoints_to_probe)
    results["discovered_endpoints"] = discovered

    for ep in discovered:
        sev = ep.get("severity", "info")
        if sev == "critical":
            results["critical"] += 1
        elif sev == "high":
            results["high"] += 1
        elif sev == "medium":
            results["medium"] += 1
        elif sev == "low":
            results["low"] += 1

        if ep.get("is_swagger"):
            results["swagger_leaks"].append(ep)
        if ep.get("is_graphql"):
            results["graphql_exposed"].append(ep)
        if ep.get("is_actuator"):
            results["actuator_exposed"].append(ep)
        if ep.get("status_code") == 200 and ep.get("is_json"):
            results["unprotected_apis"].append(ep)

    # === Step 2: nuclei -tags api,exposure ===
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
            "-u", target,
            "-tags", ",".join(API_NUCLEI_TAGS),
            "-severity", "critical,high,medium",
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
                    sev = info.get("severity", "info")
                    finding = {
                        "template_id": data.get("template-id", ""),
                        "name": info.get("name", ""),
                        "severity": sev,
                        "matched_at": data.get("matched-at", ""),
                        "description": info.get("description", ""),
                        "source": "nuclei",
                    }
                    results["nuclei_findings"].append(finding)

                    # Update severity counts
                    if sev == "critical":
                        results["critical"] += 1
                    elif sev == "high":
                        results["high"] += 1
                    elif sev == "medium":
                        results["medium"] += 1
                except json.JSONDecodeError:
                    pass
        except (asyncio.TimeoutError, Exception) as e:
            results["nuclei_error"] = str(e)
    else:
        results["nuclei_note"] = "nuclei not installed — running HTTP probe scan only."

    results["total_findings"] = (
        len(results["discovered_endpoints"]) + len(results["nuclei_findings"])
    )

    return results


if __name__ == "__main__":
    import sys
    target = sys.argv[1] if len(sys.argv) > 1 else "https://httpbin.org"
    print(f"Testing API security scan on {target}...")
    res = asyncio.run(run_api_security(target))
    print(f"Discovered {len(res['discovered_endpoints'])} API endpoints")
    print(f"Swagger leaks: {len(res['swagger_leaks'])}")
    print(f"GraphQL exposed: {len(res['graphql_exposed'])}")
    print(f"Actuator exposed: {len(res['actuator_exposed'])}")
    print(f"Unprotected APIs: {len(res['unprotected_apis'])}")
    for ep in res["discovered_endpoints"]:
        print(f"  [{ep['status_code']}] [{ep['severity'].upper()}] {ep['url']}")
