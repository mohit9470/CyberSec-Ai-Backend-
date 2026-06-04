import asyncio
from datetime import datetime
from celery_app import celery_app
from utils.db_manager import save_scan_history, update_schedule_last_run
from tools.subfinder import run_subfinder
from tools.amass import run_amass
from tools.whois_lookup import run_whois
from tools.nmap import run_nmap
from tools.nuclei import run_nuclei
from tools.linkfinder import run_linkfinder
from tools.sqlmap import run_sqlmap
from tools.dnsx import run_dnsx
from tools.crtsh import run_crtsh
from tools.google_dork import run_google_dork
from tools.nvd_lookup import run_nvd_lookup
from tools.xss_scan import run_xss_scan
from tools.subdomain_takeover import run_subdomain_takeover
from tools.ssl_scan import run_ssl_scan
from tools.api_security import run_api_security

@celery_app.task(name="tasks.run_recon_task")
def run_recon_task(target: str, scan_type: str, tools: list, options: dict, schedule_id: int = None):
    """Celery task to run recon tools concurrently in an event loop."""
    async def async_recon():
        results = {}
        start_time = datetime.utcnow()
        tasks_list = []
        
        if scan_type in ("subdomain", "full"):
            if "subfinder" in tools:
                tasks_list.append(("subfinder", run_subfinder(target)))
            if "amass" in tools:
                tasks_list.append(("amass", run_amass(target)))
                
        if scan_type in ("whois", "full"):
            tasks_list.append(("whois", run_whois(target)))
            
        if scan_type in ("portscan", "full"):
            tasks_list.append(("nmap", run_nmap(target, ports=options.get("ports", "80,443,22,21,8080,8443"))))
            
        if "linkfinder" in tools or scan_type == "full":
            tasks_list.append(("linkfinder", run_linkfinder(target)))
            
        if "sqlmap" in tools or scan_type == "full":
            tasks_list.append(("sqlmap", run_sqlmap(target, risk=options.get("risk", 1), level=options.get("level", 1))))

        if "dnsx" in tools or scan_type in ("portscan", "full"):
            tasks_list.append(("dnsx", run_dnsx(target)))

        if "crtsh" in tools or "crt_sh_lookup" in tools or scan_type in ("subdomain", "full"):
            tasks_list.append(("crtsh", run_crtsh(target)))

        if "google_dork" in tools or "google_dork_search" in tools or scan_type == "full":
            tasks_list.append(("google_dork", run_google_dork(target, dork_type=options.get("dork_type", "login_pages"))))

        if "xss_scan" in tools or scan_type == "full":
            tasks_list.append(("xss_scan", run_xss_scan(target, severity=options.get("severity", ["critical", "high", "medium"]))))

        if "ssl_scan" in tools or "ssl_tls_analysis" in tools or scan_type == "full":
            tasks_list.append(("ssl_scan", run_ssl_scan(target)))

        if "subdomain_takeover" in tools or "subdomain_takeover_check" in tools or scan_type in ("subdomain", "full"):
            tasks_list.append(("subdomain_takeover", run_subdomain_takeover(target)))

        if "api_security" in tools or "api_security_test" in tools or scan_type == "full":
            tasks_list.append(("api_security", run_api_security(target, custom_endpoints=options.get("custom_endpoints"))))

        if tasks_list:
            tool_results = await asyncio.gather(*[coro for _, coro in tasks_list], return_exceptions=True)
            for (tool_name, _), res in zip(tasks_list, tool_results):
                if isinstance(res, Exception):
                    results[tool_name] = {"error": str(res)}
                else:
                    results[tool_name] = res
                    
        end_time = datetime.utcnow()
        
        # Save results to DB
        db_history = await save_scan_history(target, scan_type, start_time, end_time, results)
        
        if schedule_id is not None:
            await update_schedule_last_run(schedule_id)
            # Dynamically import to avoid circular dependencies
            try:
                from utils.diff_engine import compare_and_alert
                await compare_and_alert(target, scan_type, db_history.id)
            except Exception as diff_err:
                print(f"Error running diff check: {diff_err}")
                
        return results

    return asyncio.run(async_recon())

@celery_app.task(name="tasks.run_vuln_task")
def run_vuln_task(target: str, templates: list, severity: list, options: dict, schedule_id: int = None):
    """Celery task to run vulnerability scans (nuclei)."""
    async def async_vuln():
        start_time = datetime.utcnow()
        results = await run_nuclei(target, templates=templates, severity=severity)
        end_time = datetime.utcnow()
        
        db_history = await save_scan_history(target, "nuclei", start_time, end_time, results)
        
        if schedule_id is not None:
            await update_schedule_last_run(schedule_id)
            try:
                from utils.diff_engine import compare_and_alert
                await compare_and_alert(target, "nuclei", db_history.id)
            except Exception as diff_err:
                print(f"Error running diff check: {diff_err}")
                
        return results

    return asyncio.run(async_vuln())
