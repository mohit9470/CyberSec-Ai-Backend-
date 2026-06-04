"""
NVD CVE Database Lookup — NIST National Vulnerability Database REST API v2
Retrieves CVSS scores, severity, affected versions, patch references, and CWE IDs.
Works without an API key (rate-limited) or faster with NVD_API_KEY in .env.
"""

import os
import httpx
import asyncio
from datetime import datetime

NVD_BASE_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"


async def run_nvd_lookup(query: str, max_results: int = 10) -> dict:
    """
    Query the NIST NVD CVE database.

    Args:
        query: Either a CVE ID (e.g. 'CVE-2021-44228') or a keyword (e.g. 'apache log4j 2.14')
        max_results: Max number of results to return (default 10)

    Returns:
        Structured dict with CVE entries, CVSS scores, and references.
    """
    api_key = os.environ.get("NVD_API_KEY", "")

    results = {
        "tool": "nvd_lookup",
        "query": query,
        "scanned_at": datetime.utcnow().isoformat(),
        "cves": [],
        "total_results": 0,
        "api_key_used": bool(api_key),
    }

    headers = {"Accept": "application/json"}
    if api_key:
        headers["apiKey"] = api_key

    # Determine if the query is a specific CVE ID or a keyword search
    is_cve_id = query.upper().startswith("CVE-")

    params = {"resultsPerPage": max_results}
    if is_cve_id:
        params["cveId"] = query.upper()
    else:
        params["keywordSearch"] = query

    try:
        async with httpx.AsyncClient(timeout=15.0) as client:
            resp = await client.get(NVD_BASE_URL, params=params, headers=headers)

            if resp.status_code == 200:
                data = resp.json()
                total = data.get("totalResults", 0)
                results["total_results"] = total

                for vuln_item in data.get("vulnerabilities", []):
                    cve = vuln_item.get("cve", {})
                    cve_id = cve.get("id", "")
                    descriptions = cve.get("descriptions", [])
                    description = next(
                        (d["value"] for d in descriptions if d.get("lang") == "en"),
                        "No description available."
                    )

                    # Extract CVSS v3.1 metrics (prefer 3.1, fallback to 3.0, then 2.0)
                    cvss_score = None
                    cvss_severity = None
                    cvss_vector = None
                    metrics = cve.get("metrics", {})

                    for version_key in ["cvssMetricV31", "cvssMetricV30", "cvssMetricV2"]:
                        metric_list = metrics.get(version_key, [])
                        if metric_list:
                            m = metric_list[0].get("cvssData", {})
                            cvss_score = m.get("baseScore")
                            cvss_severity = m.get("baseSeverity") or metric_list[0].get("baseSeverity")
                            cvss_vector = m.get("vectorString")
                            break

                    # Extract CWE IDs
                    weaknesses = cve.get("weaknesses", [])
                    cwe_ids = []
                    for w in weaknesses:
                        for desc in w.get("description", []):
                            val = desc.get("value", "")
                            if val.startswith("CWE-"):
                                cwe_ids.append(val)

                    # Extract affected versions (CPE configurations)
                    affected_products = []
                    configurations = cve.get("configurations", [])
                    for config in configurations:
                        for node in config.get("nodes", []):
                            for cpe_match in node.get("cpeMatch", []):
                                if cpe_match.get("vulnerable"):
                                    cpe_uri = cpe_match.get("criteria", "")
                                    # Parse CPE: cpe:2.3:a:vendor:product:version:...
                                    parts = cpe_uri.split(":")
                                    if len(parts) >= 6:
                                        vendor = parts[3]
                                        product = parts[4]
                                        version = parts[5]
                                        version_end = cpe_match.get("versionEndIncluding") or cpe_match.get("versionEndExcluding", "")
                                        affected_products.append({
                                            "vendor": vendor,
                                            "product": product,
                                            "version": version,
                                            "version_end": version_end,
                                        })

                    # Extract reference URLs
                    references = []
                    for ref in cve.get("references", [])[:5]:
                        ref_url = ref.get("url", "")
                        if ref_url:
                            references.append(ref_url)

                    # Extract published/modified dates
                    published = cve.get("published", "")
                    last_modified = cve.get("lastModified", "")

                    results["cves"].append({
                        "cve_id": cve_id,
                        "description": description,
                        "cvss_score": cvss_score,
                        "cvss_severity": cvss_severity,
                        "cvss_vector": cvss_vector,
                        "cwe_ids": cwe_ids,
                        "affected_products": affected_products[:5],
                        "references": references,
                        "published": published,
                        "last_modified": last_modified,
                        "nvd_url": f"https://nvd.nist.gov/vuln/detail/{cve_id}",
                    })

            elif resp.status_code == 403:
                results["error"] = "NVD API rate limited. Add NVD_API_KEY to .env for higher limits."
                results["fallback_url"] = f"https://nvd.nist.gov/vuln/search/results?query={query}"
            elif resp.status_code == 404:
                results["error"] = f"CVE not found: {query}"
            else:
                results["error"] = f"NVD API returned status {resp.status_code}"

    except httpx.TimeoutException:
        results["error"] = "NVD API request timed out (15s). Try again or visit nvd.nist.gov directly."
        results["fallback_url"] = f"https://nvd.nist.gov/vuln/search/results?query={query}"
    except Exception as e:
        results["error"] = str(e)

    return results


if __name__ == "__main__":
    import json
    print("Testing NVD lookup for CVE-2021-44228 (Log4Shell)...")
    res = asyncio.run(run_nvd_lookup("CVE-2021-44228"))
    if res.get("cves"):
        cve = res["cves"][0]
        print(f"CVE ID: {cve['cve_id']}")
        print(f"CVSS Score: {cve['cvss_score']} ({cve['cvss_severity']})")
        print(f"Description: {cve['description'][:120]}...")
    else:
        print(f"Result: {json.dumps(res, indent=2)}")
