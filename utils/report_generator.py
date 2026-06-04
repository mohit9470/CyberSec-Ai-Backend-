import os
import json
from datetime import datetime
from sqlalchemy import select
from utils.db_manager import async_session
from models.database import ScanHistory
from cerebras.cloud.sdk import AsyncCerebras

def _get_cerebras_client():
    api_key = os.environ.get("CEREBRAS_API_KEY")
    if api_key:
        return AsyncCerebras(api_key=api_key)
    return None

async def generate_markdown_report(scan_id: int) -> str:
    """Generates a structured, clean markdown report from scan results."""
    async with async_session() as session:
        stmt = select(ScanHistory).where(ScanHistory.id == scan_id)
        result = await session.execute(stmt)
        scan = result.scalar_one_or_none()
        if not scan:
            return "# Error\n\nScan history record not found."
            
        lines = [
            f"# CyberSec AI Scan Report",
            f"**Generated On:** {datetime.utcnow().strftime('%Y-%m-%d %H:%M:%S')} UTC",
            f"**Target Host:** `{scan.target}`",
            f"**Scan Type:** `{scan.scan_type}`",
            f"**Execution Range:** `{scan.start_time.isoformat()}` to `{scan.end_time.isoformat()}`",
            "---",
            "## 1. Scan Executive Summary",
            ""
        ]
        
        res = scan.results or {}
        if not res:
            lines.append("No technical scan results recorded.")
            return "\n".join(lines)
            
        subdomains = []
        open_ports = []
        nuclei_findings = []
        whois_info = None
        
        # Subdomains
        if "subfinder" in res and isinstance(res["subfinder"], dict):
            subdomains.extend(res["subfinder"].get("subdomains", []))
        if "amass" in res and isinstance(res["amass"], dict):
            subdomains.extend(res["amass"].get("subdomains", []))
        if "katana" in res and isinstance(res["katana"], dict):
            urls = res["katana"].get("crawled_urls", [])
            from urllib.parse import urlparse
            for url in urls:
                try:
                    parsed = urlparse(url)
                    if parsed.hostname:
                        subdomains.append(parsed.hostname)
                except:
                    pass
                    
        # Open ports
        if "nmap" in res and isinstance(res["nmap"], dict):
            open_ports.extend(res["nmap"].get("open_ports", []))
        if "shodan" in res and isinstance(res["shodan"], dict):
            s_res = res["shodan"].get("results", {})
            if isinstance(s_res, dict):
                open_ports.extend(s_res.get("ports", []))
                
        # WHOIS
        if "whois" in res and isinstance(res["whois"], dict):
            whois_info = res["whois"]
            
        # Vulnerabilities
        if "nuclei" in res and isinstance(res["nuclei"], dict):
            nuclei_findings = res["nuclei"].get("findings", [])
        elif scan.scan_type == "nuclei":
            if isinstance(res, dict):
                nuclei_findings = res.get("findings", [])
            elif isinstance(res, list):
                nuclei_findings = res
                
        if not isinstance(nuclei_findings, list):
            nuclei_findings = []
            
        subdomains = sorted(list(set(subdomains)))
        open_ports = sorted(list(set(int(p) for p in open_ports)))
        
        lines.append(f"- **Asset Subdomains Discovered:** {len(subdomains)}")
        lines.append(f"- **Asset Open Ports Identified:** {len(open_ports)}")
        lines.append(f"- **Vulnerability Indicators Discovered:** {len(nuclei_findings)}")
        lines.append("")
        
        if whois_info and "error" not in whois_info:
            lines.append("## 2. WHOIS Intelligence Profile")
            lines.append(f"- **Registrar:** {whois_info.get('registrar', 'N/A')}")
            lines.append(f"- **Organization:** {whois_info.get('org', 'N/A')}")
            lines.append(f"- **Country Code:** {whois_info.get('country', 'N/A')}")
            lines.append(f"- **Creation Timestamp:** {whois_info.get('creation_date', 'N/A')}")
            name_servers = whois_info.get('name_servers', [])
            if name_servers:
                lines.append(f"- **Name Servers:** {', '.join(name_servers)}")
            lines.append("")
            
        if subdomains:
            lines.append("## 3. Discovered Subdomains List")
            for sub in subdomains:
                lines.append(f"- `{sub}`")
            lines.append("")
            
        if open_ports:
            lines.append("## 4. Open Port Inventory")
            for p in open_ports:
                lines.append(f"- Port: `{p}`")
            lines.append("")
            
        if nuclei_findings:
            lines.append("## 5. Vulnerability Findings Details")
            for f in nuclei_findings:
                if isinstance(f, dict):
                    template_id = f.get("template-id")
                    info = f.get("info", {})
                    severity = info.get("severity", "medium").upper() if isinstance(info, dict) else "MEDIUM"
                    matched = f.get("matched-at")
                    desc = info.get("description", "") if isinstance(info, dict) else ""
                    
                    lines.append(f"### `{template_id}` [{severity}]")
                    lines.append(f"- **Matched Endpoint:** `{matched}`")
                    if desc:
                        lines.append(f"- **Description:** {desc}")
                    lines.append("")
                    
        return "\n".join(lines)

async def generate_ai_pentest_narrative(scan_id: int) -> str:
    """Asks Cerebras LLM to write a professional pentest summary narrative of the scan results."""
    client = _get_cerebras_client()
    if not client:
        return "Error: Cerebras API Key not configured. Cannot write AI Narrative."
        
    async with async_session() as session:
        stmt = select(ScanHistory).where(ScanHistory.id == scan_id)
        result = await session.execute(stmt)
        scan = result.scalar_one_or_none()
        if not scan or not scan.results:
            return "Error: Technical scan results missing or unavailable."
            
        raw_markdown = await generate_markdown_report(scan_id)
        model = os.environ.get("CEREBRAS_MODEL", "gpt-oss-120b")
        
        prompt = f"""You are a professional security consultant conducting a vulnerability assessment.
Analyze the following technical scan findings and draft a professional narrative-style report.

Write exactly under the following structured sections:
1. Executive Summary: High-level overview of the target security posture.
2. Threat Assessment: Detailed narrative of what open ports, subdomains, and exposures mean together (attack paths).
3. Risk Prioritization Table: Listing key vulnerabilities with Severity, Impact, and Exploitability.
4. Remediation Action Plan: Actionable, step-by-step remediation guidance.

Here is the raw scan data:
{raw_markdown}
"""
        try:
            resp = await client.chat.completions.create(
                model=model,
                messages=[
                    {"role": "system", "content": "You are a professional security consultant writing a penetration test report summary."},
                    {"role": "user", "content": prompt}
                ],
                max_tokens=4000,
                temperature=0.3
            )
            message = resp.choices[0].message
            if getattr(message, "refusal", None):
                return f"Model refused to generate report: {message.refusal}"
            return message.content
        except Exception as e:
            return f"Error calling Cerebras API: {e}"
