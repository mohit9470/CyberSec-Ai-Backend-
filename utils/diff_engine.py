from sqlalchemy import select
from utils.db_manager import async_session
from models.database import ScanHistory

def _extract_subdomains(results: dict) -> list[str]:
    subs = []
    if not results or not isinstance(results, dict):
        return subs
        
    if "subfinder" in results and isinstance(results["subfinder"], dict):
        subs.extend(results["subfinder"].get("subdomains", []))
        
    if "amass" in results and isinstance(results["amass"], dict):
        subs.extend(results["amass"].get("subdomains", []))
        
    if "shodan" in results and isinstance(results["shodan"], dict):
        res_fields = results["shodan"].get("results", {})
        if isinstance(res_fields, dict):
            subs.extend(res_fields.get("hostnames", []))
            
    if "katana" in results and isinstance(results["katana"], dict):
        urls = results["katana"].get("crawled_urls", [])
        from urllib.parse import urlparse
        for url in urls:
            try:
                parsed = urlparse(url)
                if parsed.hostname:
                    subs.append(parsed.hostname)
            except Exception:
                pass

    if "linkfinder" in results and isinstance(results["linkfinder"], dict):
        endpoints = results["linkfinder"].get("endpoints", [])
        from urllib.parse import urlparse
        for ep in endpoints:
            if ep.startswith("http://") or ep.startswith("https://") or ep.startswith("//"):
                if ep.startswith("//"):
                    ep = "http:" + ep
                try:
                    parsed = urlparse(ep)
                    if parsed.hostname:
                        subs.append(parsed.hostname)
                except Exception:
                    pass

    if "crtsh" in results and isinstance(results["crtsh"], dict):
        subs.extend(results["crtsh"].get("subdomains", []))
    if "crt_sh_lookup" in results and isinstance(results["crt_sh_lookup"], dict):
        subs.extend(results["crt_sh_lookup"].get("subdomains", []))
        
    if "dnsx" in results and isinstance(results["dnsx"], dict):
        records = results["dnsx"].get("records", {})
        if isinstance(records, dict):
            for rtype in ["CNAME", "MX", "NS"]:
                vals = records.get(rtype, [])
                if isinstance(vals, list):
                    for val in vals:
                        val_cleaned = val.strip().lower()
                        if rtype == "MX" and " " in val_cleaned:
                            val_cleaned = val_cleaned.split(" ", 1)[-1]
                        subs.append(val_cleaned)

    # Subdomain takeover — extract vulnerable subdomains
    for key in ("subdomain_takeover", "subdomain_takeover_check"):
        if key in results and isinstance(results[key], dict):
            for v in results[key].get("vulnerable", []):
                sub = v.get("subdomain") or v.get("matched_at", "")
                if sub:
                    subs.append(sub)
                
    return list(set(subs))

def _extract_ports(results: dict) -> list[int]:
    ports = []
    if not results or not isinstance(results, dict):
        return ports
        
    if "nmap" in results and isinstance(results["nmap"], dict):
        ports.extend(results["nmap"].get("open_ports", []))
        
    if "shodan" in results and isinstance(results["shodan"], dict):
        res_fields = results["shodan"].get("results", {})
        if isinstance(res_fields, dict):
            ports.extend(res_fields.get("ports", []))
            
    return list(set(int(p) for p in ports))

def _extract_vulns(results: dict) -> list[dict]:
    vulns = []
    if not results:
        return vulns
        
    findings = []
    if isinstance(results, dict):
        if "nuclei" in results:
            findings = results["nuclei"].get("findings", []) if isinstance(results["nuclei"], dict) else []
        elif "findings" in results:
            findings = results.get("findings", [])
    elif isinstance(results, list):
        findings = results
        
    if not isinstance(findings, list):
        findings = []
        
    for f in findings:
        if isinstance(f, dict):
            info = f.get("info", {})
            vulns.append({
                "type": f.get("template-id", "finding"),
                "severity": info.get("severity", "medium") if isinstance(info, dict) else "medium",
                "details": f.get("matched-at", "") or (info.get("description", "") if isinstance(info, dict) else ""),
                "source": "nuclei"
            })
            
    if isinstance(results, dict) and "ffuf" in results and isinstance(results["ffuf"], dict):
        ffuf_res = results["ffuf"].get("results", [])
        for r in ffuf_res:
            status = r.get("status", 0)
            url = r.get("url", "")
            if status in [200, 301, 403]:
                url_lower = url.lower()
                if any(x in url_lower for x in ["admin", "config", "backup", "db", "env", ".git", "wp-"]):
                    vulns.append({
                        "type": "Sensitive Directory Discovered",
                        "severity": "medium",
                        "details": f"Path: {url} (Status: {status})",
                        "source": "ffuf"
                    })
                    
    if isinstance(results, dict) and "sqlmap" in results and isinstance(results["sqlmap"], dict):
        sqlmap_vulns = results["sqlmap"].get("vulnerabilities", [])
        for v in sqlmap_vulns:
            vulns.append({
                "type": v.get("type", "SQL Injection"),
                "severity": v.get("severity", "critical"),
                "details": v.get("details", ""),
                "source": "sqlmap"
            })

    if isinstance(results, dict):
        dork_res = results.get("google_dork") or results.get("google_dork_search")
        if isinstance(dork_res, dict):
            urls_list = dork_res.get("urls", [])
            dtype = dork_res.get("dork_type", "dork")
            query = dork_res.get("query", "")
            if isinstance(urls_list, list):
                for url in urls_list:
                    vulns.append({
                        "type": "Exposed Sensitive File/Directory",
                        "severity": "high" if dtype == "exposed_env" else "medium",
                        "details": f"Discovered via Dork '{dtype}' (Query: {query}) -> {url}",
                        "source": "google_dork"
                    })

    # XSS scan findings
    if isinstance(results, dict):
        xss_res = results.get("xss_scan")
        if isinstance(xss_res, dict):
            for f in xss_res.get("findings", []):
                vulns.append({
                    "type": f"XSS: {f.get('name', 'Cross-Site Scripting')}",
                    "severity": f.get("severity", "high"),
                    "details": f"Matched at: {f.get('matched_at', '')}",
                    "source": "xss_scan"
                })

    # Subdomain takeover findings
    if isinstance(results, dict):
        for key in ("subdomain_takeover", "subdomain_takeover_check"):
            takeover_res = results.get(key)
            if isinstance(takeover_res, dict):
                for v in takeover_res.get("vulnerable", []):
                    sub = v.get("subdomain") or v.get("matched_at", "")
                    service = v.get("service", v.get("name", "cloud service"))
                    vulns.append({
                        "type": "Subdomain Takeover",
                        "severity": "critical",
                        "details": f"{sub} -> unclaimed {service}",
                        "source": "subdomain_takeover"
                    })

    # SSL/TLS issues
    if isinstance(results, dict):
        for key in ("ssl_scan", "ssl_tls_analysis"):
            ssl_res = results.get(key)
            if isinstance(ssl_res, dict):
                for issue in ssl_res.get("issues", []):
                    sev = issue.get("severity", "medium")
                    if sev in ["critical", "high", "medium"]:
                        vulns.append({
                            "type": f"SSL/TLS: {issue.get('type', 'SSL Issue')}",
                            "severity": sev,
                            "details": issue.get("detail", ""),
                            "source": "ssl_scan"
                        })

    # API security findings
    if isinstance(results, dict):
        for key in ("api_security", "api_security_test"):
            api_res = results.get(key)
            if isinstance(api_res, dict):
                for ep in api_res.get("discovered_endpoints", []):
                    sev = ep.get("severity", "info")
                    if sev in ["critical", "high", "medium"]:
                        vulns.append({
                            "type": f"API Exposure: {ep.get('endpoint', '')}",
                            "severity": sev,
                            "details": f"[{ep.get('status_code')}] {ep.get('url', '')}",
                            "source": "api_security"
                        })
            
    return vulns

async def compare_and_alert(target: str, scan_type: str, current_scan_id: int):
    """Compares the current scan results with the previous run, generating diff alerts."""
    async with async_session() as session:
        stmt = select(ScanHistory).where(ScanHistory.id == current_scan_id)
        res = await session.execute(stmt)
        current_scan = res.scalar_one_or_none()
        if not current_scan or not current_scan.results:
            return None
            
        stmt = select(ScanHistory).where(
            ScanHistory.target == target,
            ScanHistory.scan_type == scan_type,
            ScanHistory.id < current_scan_id
        ).order_by(ScanHistory.start_time.desc()).limit(1)
        res = await session.execute(stmt)
        prev_scan = res.scalar_one_or_none()
        if not prev_scan or not prev_scan.results:
            print(f"Diff Engine: No previous scan records for {target} ({scan_type}) to compare against.")
            return None
            
        diff = {}
        curr_res = current_scan.results
        prev_res = prev_scan.results
        
        curr_subs = _extract_subdomains(curr_res)
        prev_subs = _extract_subdomains(prev_res)
        new_subs = list(set(curr_subs) - set(prev_subs))
        if new_subs:
            diff["new_subdomains"] = new_subs
            
        curr_ports = _extract_ports(curr_res)
        prev_ports = _extract_ports(prev_res)
        new_ports = list(set(curr_ports) - set(prev_ports))
        if new_ports:
            diff["new_open_ports"] = new_ports
            
        curr_vulns = _extract_vulns(curr_res)
        prev_vulns = _extract_vulns(prev_res)
        
        new_vulns = []
        for cv in curr_vulns:
            is_new = True
            for pv in prev_vulns:
                if cv.get("type") == pv.get("type") and cv.get("details") == pv.get("details"):
                    is_new = False
                    break
            if is_new:
                new_vulns.append(cv)
                
        if new_vulns:
            diff["new_vulnerabilities"] = new_vulns
            
        if diff:
            print(f"Diff Engine: Found new scan findings for target {target}!")
            try:
                from utils.telegram_alerts import send_telegram_alert
                await send_telegram_alert(target, scan_type, diff)
            except Exception as alert_err:
                print(f"Failed to send Telegram alert: {alert_err}")
                
        return diff
