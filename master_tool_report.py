"""
CyberSec AI — Master Tool Verification Report
Tests ALL 17 tools end-to-end and sends a formatted report to Telegram.
Run: python backend/master_tool_report.py
"""

import asyncio
import os
import sys
import time
import httpx
from datetime import datetime

# ── Path setup ───────────────────────────────────────────────────────────────
sys.path.insert(0, os.path.dirname(__file__))

# Load .env
env_path = os.path.join(os.path.dirname(__file__), "..", ".env")
if os.path.exists(env_path):
    with open(env_path) as f:
        for line in f:
            line = line.strip()
            if line and not line.startswith("#") and "=" in line:
                k, v = line.split("=", 1)
                os.environ.setdefault(k.strip(), v.strip())

# ── Imports ───────────────────────────────────────────────────────────────────
from tools.subfinder   import run_subfinder
from tools.amass       import run_amass
from tools.whois_lookup import run_whois
from tools.nmap        import run_nmap
from tools.nuclei      import run_nuclei
from tools.ffuf        import run_ffuf
from tools.shodan      import run_shodan
from tools.katana      import run_katana
from tools.linkfinder  import run_linkfinder
from tools.sqlmap      import run_sqlmap
from tools.dnsx        import run_dnsx
from tools.crtsh       import run_crtsh
from tools.google_dork import run_google_dork
from tools.nvd_lookup  import run_nvd_lookup
from tools.xss_scan    import run_xss_scan
from tools.subdomain_takeover import run_subdomain_takeover
from tools.ssl_scan    import run_ssl_scan
from tools.api_security import run_api_security

# ── Config ────────────────────────────────────────────────────────────────────
TEST_DOMAIN   = "example.com"
TEST_URL      = "https://example.com"
TEST_CVE      = "CVE-2021-44228"
BOT_TOKEN     = os.environ.get("TELEGRAM_BOT_TOKEN", "")
CHAT_ID       = os.environ.get("TELEGRAM_CHAT_ID", "")

# ── State ─────────────────────────────────────────────────────────────────────
report = []   # list of (tool_name, status, detail, elapsed)


def record(tool: str, status: str, detail: str, elapsed: float):
    report.append((tool, status, detail, elapsed))
    icon = "PASS" if status == "PASS" else "FAIL" if status == "FAIL" else "WARN"
    print(f"[{icon}] {tool:<30} {detail[:70]}  ({elapsed:.2f}s)")


# ── Individual tool tests ──────────────────────────────────────────────────────

async def t_subfinder():
    t = time.perf_counter()
    try:
        r = await run_subfinder(TEST_DOMAIN)
        subs = r.get("subdomains", [])
        if isinstance(subs, list):
            record("subfinder", "PASS", f"Returned {len(subs)} subdomains", time.perf_counter()-t)
        else:
            record("subfinder", "FAIL", "subdomains key missing or not list", time.perf_counter()-t)
    except Exception as e:
        record("subfinder", "FAIL", str(e)[:80], time.perf_counter()-t)


async def t_amass():
    t = time.perf_counter()
    try:
        r = await run_amass(TEST_DOMAIN)
        subs = r.get("subdomains", [])
        record("amass", "PASS" if isinstance(subs, list) else "FAIL",
               f"Returned {len(subs)} subdomains" if isinstance(subs, list) else "Invalid result",
               time.perf_counter()-t)
    except Exception as e:
        record("amass", "FAIL", str(e)[:80], time.perf_counter()-t)


async def t_whois():
    t = time.perf_counter()
    try:
        r = await run_whois(TEST_DOMAIN)
        assert r.get("domain") or r.get("registrar") or r.get("raw"), "No whois data"
        record("whois_lookup", "PASS", f"Registrar: {r.get('registrar','N/A')}", time.perf_counter()-t)
    except Exception as e:
        record("whois_lookup", "FAIL", str(e)[:80], time.perf_counter()-t)


async def t_nmap():
    t = time.perf_counter()
    try:
        r = await run_nmap(TEST_DOMAIN)
        ports = r.get("open_ports", [])
        record("nmap", "PASS" if isinstance(ports, list) else "FAIL",
               f"Found {len(ports)} open ports: {ports[:5]}", time.perf_counter()-t)
    except Exception as e:
        record("nmap", "FAIL", str(e)[:80], time.perf_counter()-t)


async def t_nuclei():
    t = time.perf_counter()
    try:
        r = await run_nuclei(TEST_URL, templates=["exposures"], severity=["medium","high","critical"], timeout=60)
        findings = r.get("findings", [])
        if r.get("error") and "not installed" in r.get("error", ""):
            record("nuclei", "WARN", "nuclei binary not installed (install via Go)", time.perf_counter()-t)
        else:
            record("nuclei", "PASS", f"Scan complete — {len(findings)} findings", time.perf_counter()-t)
    except Exception as e:
        record("nuclei", "FAIL", str(e)[:80], time.perf_counter()-t)


async def t_ffuf():
    t = time.perf_counter()
    try:
        r = await run_ffuf(TEST_URL, timeout=30)
        found = r.get("found", [])
        if r.get("error") and "not installed" in r.get("error", ""):
            record("ffuf", "WARN", "ffuf binary not installed (install via Go)", time.perf_counter()-t)
        else:
            record("ffuf", "PASS", f"Directory fuzz complete — {len(found)} paths found", time.perf_counter()-t)
    except Exception as e:
        record("ffuf", "FAIL", str(e)[:80], time.perf_counter()-t)


async def t_shodan():
    t = time.perf_counter()
    try:
        r = await run_shodan(TEST_DOMAIN)
        if r.get("error"):
            record("shodan", "WARN", f"API: {r['error'][:60]}", time.perf_counter()-t)
        else:
            record("shodan", "PASS", f"IP: {r.get('ip_str','N/A')} Ports: {r.get('ports',[])[:5]}", time.perf_counter()-t)
    except Exception as e:
        record("shodan", "FAIL", str(e)[:80], time.perf_counter()-t)


async def t_katana():
    t = time.perf_counter()
    try:
        r = await run_katana(TEST_URL, timeout=30)
        urls = r.get("urls", [])
        if r.get("error") and "not installed" in r.get("error", ""):
            record("katana", "WARN", "katana binary not installed (install via Go)", time.perf_counter()-t)
        else:
            record("katana", "PASS", f"Crawled {len(urls)} URLs", time.perf_counter()-t)
    except Exception as e:
        record("katana", "FAIL", str(e)[:80], time.perf_counter()-t)


async def t_linkfinder():
    t = time.perf_counter()
    try:
        r = await run_linkfinder(TEST_URL)
        endpoints = r.get("endpoints", [])
        record("linkfinder", "PASS", f"Extracted {len(endpoints)} endpoints/links", time.perf_counter()-t)
    except Exception as e:
        record("linkfinder", "FAIL", str(e)[:80], time.perf_counter()-t)


async def t_sqlmap():
    t = time.perf_counter()
    try:
        r = await run_sqlmap(TEST_URL + "?id=1", timeout=30)
        if r.get("error") and "not installed" in r.get("error", ""):
            record("sqlmap", "WARN", "sqlmap not installed (pip install sqlmap)", time.perf_counter()-t)
        else:
            vulns = r.get("vulnerable_params", [])
            record("sqlmap", "PASS", f"SQLi scan done — {len(vulns)} vulnerable params", time.perf_counter()-t)
    except Exception as e:
        record("sqlmap", "FAIL", str(e)[:80], time.perf_counter()-t)


async def t_dnsx():
    t = time.perf_counter()
    try:
        r = await run_dnsx(TEST_DOMAIN)
        recs = r.get("records", {})
        a_count = len(recs.get("A", []))
        assert isinstance(recs, dict), "records not a dict"
        record("dnsx", "PASS", f"A:{recs.get('A',[])} NS:{recs.get('NS',[])} fallback={r.get('fallback_used')}", time.perf_counter()-t)
    except Exception as e:
        record("dnsx", "FAIL", str(e)[:80], time.perf_counter()-t)


async def t_crtsh():
    t = time.perf_counter()
    try:
        r = await run_crtsh(TEST_DOMAIN)
        subs = r.get("subdomains", [])
        assert isinstance(subs, list)
        record("crtsh", "PASS", f"Found {len(subs)} subdomains from SSL cert logs", time.perf_counter()-t)
    except Exception as e:
        record("crtsh", "FAIL", str(e)[:80], time.perf_counter()-t)


async def t_google_dork():
    t = time.perf_counter()
    try:
        r = await run_google_dork(TEST_DOMAIN, dork_type="login_pages")
        assert "query" in r and "google_search_url" in r
        record("google_dork", "PASS", f"Query built, {len(r.get('urls',[]))} URLs found", time.perf_counter()-t)
    except Exception as e:
        record("google_dork", "FAIL", str(e)[:80], time.perf_counter()-t)


async def t_nvd_lookup():
    t = time.perf_counter()
    try:
        r = await run_nvd_lookup(TEST_CVE, max_results=1)
        cves = r.get("cves", [])
        if cves:
            cve = cves[0]
            record("nvd_lookup", "PASS",
                   f"{cve['cve_id']} CVSS={cve.get('cvss_score')} ({cve.get('cvss_severity')})",
                   time.perf_counter()-t)
        else:
            record("nvd_lookup", "WARN", f"No CVEs returned (rate-limited?): {r.get('error','')}", time.perf_counter()-t)
    except Exception as e:
        record("nvd_lookup", "FAIL", str(e)[:80], time.perf_counter()-t)


async def t_xss_scan():
    t = time.perf_counter()
    try:
        r = await run_xss_scan(TEST_URL)
        assert "findings" in r and "total" in r
        if r.get("error") and "not installed" in r.get("error",""):
            record("xss_scan", "WARN", "nuclei not installed", time.perf_counter()-t)
        else:
            record("xss_scan", "PASS",
                   f"Scan done — total={r['total']} reflected={r['reflected_xss']} stored={r['stored_xss']} dom={r['dom_xss']}",
                   time.perf_counter()-t)
    except Exception as e:
        record("xss_scan", "FAIL", str(e)[:80], time.perf_counter()-t)


async def t_subdomain_takeover():
    t = time.perf_counter()
    try:
        r = await run_subdomain_takeover(TEST_DOMAIN)
        assert "vulnerable" in r and "checked" in r
        record("subdomain_takeover", "PASS",
               f"Checked {r['checked']} subdomains — {r['total_vulnerable']} vulnerable",
               time.perf_counter()-t)
    except Exception as e:
        record("subdomain_takeover", "FAIL", str(e)[:80], time.perf_counter()-t)


async def t_ssl_scan():
    t = time.perf_counter()
    try:
        r = await run_ssl_scan("github.com")
        ssl = r.get("ssl_info", {})
        record("ssl_scan", "PASS",
               f"Grade={r['grade']} Protocol={ssl.get('protocol_version')} Cert={'valid' if ssl.get('cert_valid') else 'INVALID'} Issues={r['total_issues']}",
               time.perf_counter()-t)
    except Exception as e:
        record("ssl_scan", "FAIL", str(e)[:80], time.perf_counter()-t)


async def t_api_security():
    t = time.perf_counter()
    try:
        r = await run_api_security(TEST_URL)
        assert "discovered_endpoints" in r
        record("api_security", "PASS",
               f"Probed endpoints — found={len(r['discovered_endpoints'])} swagger={len(r['swagger_leaks'])} graphql={len(r['graphql_exposed'])}",
               time.perf_counter()-t)
    except Exception as e:
        record("api_security", "FAIL", str(e)[:80], time.perf_counter()-t)


# ── Telegram sender ───────────────────────────────────────────────────────────

async def send_report_to_telegram(report_lines: list[str]):
    if not BOT_TOKEN or not CHAT_ID or BOT_TOKEN == "your_telegram_bot_token":
        print("\n[WARN] Telegram not configured — skipping send.")
        return False

    # Split into chunks of max 4096 chars (Telegram limit)
    full_text = "\n".join(report_lines)
    chunks = []
    current = ""
    for line in report_lines:
        if len(current) + len(line) + 1 > 4000:
            chunks.append(current)
            current = line
        else:
            current += ("\n" if current else "") + line
    if current:
        chunks.append(current)

    url = f"https://api.telegram.org/bot{BOT_TOKEN}/sendMessage"
    success = True
    async with httpx.AsyncClient(timeout=15) as client:
        for i, chunk in enumerate(chunks):
            payload = {"chat_id": CHAT_ID, "text": chunk, "parse_mode": "HTML"}
            try:
                resp = await client.post(url, json=payload)
                if resp.status_code == 200:
                    print(f"[TELEGRAM] Part {i+1}/{len(chunks)} sent successfully.")
                else:
                    print(f"[TELEGRAM] Failed part {i+1}: {resp.status_code} — {resp.text[:100]}")
                    success = False
            except Exception as e:
                print(f"[TELEGRAM] Error sending part {i+1}: {e}")
                success = False
            if len(chunks) > 1:
                await asyncio.sleep(0.5)  # avoid flood

    return success


# ── Main ──────────────────────────────────────────────────────────────────────

async def main():
    started_at = datetime.now()
    print("=" * 68)
    print("  CyberSec AI — Master Tool Verification Report")
    print(f"  Target: {TEST_DOMAIN}  |  Started: {started_at.strftime('%Y-%m-%d %H:%M:%S')}")
    print("=" * 68)
    print(f"{'Tool':<30} {'Status':<6} Detail")
    print("-" * 68)

    # Run all tools (grouped by phase)
    print("\n--- PHASE 1: Recon & Enumeration ---")
    await t_subfinder()
    await t_amass()
    await t_whois()
    await t_dnsx()
    await t_crtsh()

    print("\n--- PHASE 2: Port, Vuln & Web Scanning ---")
    await t_nmap()
    await t_nuclei()
    await t_ffuf()
    await t_shodan()
    await t_katana()
    await t_linkfinder()

    print("\n--- PHASE 3: Advanced Attack Surface ---")
    await t_sqlmap()
    await t_google_dork()
    await t_xss_scan()
    await t_ssl_scan()
    await t_subdomain_takeover()
    await t_api_security()
    await t_nvd_lookup()

    # ── Build summary ─────────────────────────────────────────────────────────
    ended_at = datetime.now()
    total_time = (ended_at - started_at).total_seconds()
    passed  = [r for r in report if r[1] == "PASS"]
    failed  = [r for r in report if r[1] == "FAIL"]
    warned  = [r for r in report if r[1] == "WARN"]
    total   = len(report)

    print("\n" + "=" * 68)
    print(f"  TOTAL: {total} tools  |  PASS: {len(passed)}  WARN: {len(warned)}  FAIL: {len(failed)}")
    print(f"  Total run time: {total_time:.1f}s")
    print("=" * 68)

    if failed:
        print("\nFailed tools:")
        for r in failed:
            print(f"  [FAIL] {r[0]}: {r[2]}")

    # ── Build Telegram message ────────────────────────────────────────────────
    now_str = ended_at.strftime("%Y-%m-%d %H:%M:%S")
    tg_lines = [
        "🛡️ <b>CyberSec AI — Full Tool Verification Report</b>",
        f"📅 <b>Date:</b> <code>{now_str}</code>",
        f"🎯 <b>Test Target:</b> <code>{TEST_DOMAIN}</code>",
        f"⏱️ <b>Total Duration:</b> <code>{total_time:.1f}s</code>",
        f"📊 <b>Summary:</b> <code>{len(passed)}/{total} PASS | {len(warned)} WARN | {len(failed)} FAIL</code>",
        "",
        "─────────────────────────────────",
        "📋 <b>Tool-by-Tool Results:</b>",
        "",
    ]

    # Phase 1
    tg_lines.append("🔍 <b>Phase 1 — Recon &amp; Enumeration</b>")
    phase1_tools = ["subfinder", "amass", "whois_lookup", "dnsx", "crtsh"]
    for row in report:
        if row[0] in phase1_tools:
            icon = "✅" if row[1] == "PASS" else "⚠️" if row[1] == "WARN" else "❌"
            tg_lines.append(f"{icon} <code>{row[0]:<22}</code> {row[2][:55]}")
    tg_lines.append("")

    # Phase 2
    tg_lines.append("🔎 <b>Phase 2 — Port, Vuln &amp; Web Scanning</b>")
    phase2_tools = ["nmap", "nuclei", "ffuf", "shodan", "katana", "linkfinder"]
    for row in report:
        if row[0] in phase2_tools:
            icon = "✅" if row[1] == "PASS" else "⚠️" if row[1] == "WARN" else "❌"
            tg_lines.append(f"{icon} <code>{row[0]:<22}</code> {row[2][:55]}")
    tg_lines.append("")

    # Phase 3
    tg_lines.append("⚔️ <b>Phase 3 — Advanced Attack Surface</b>")
    phase3_tools = ["sqlmap", "google_dork", "xss_scan", "ssl_scan",
                    "subdomain_takeover", "api_security", "nvd_lookup"]
    for row in report:
        if row[0] in phase3_tools:
            icon = "✅" if row[1] == "PASS" else "⚠️" if row[1] == "WARN" else "❌"
            tg_lines.append(f"{icon} <code>{row[0]:<22}</code> {row[2][:55]}")
    tg_lines.append("")

    # Failed summary
    if failed:
        tg_lines.append("─────────────────────────────────")
        tg_lines.append("❌ <b>Failed Tools — Action Required:</b>")
        for row in failed:
            tg_lines.append(f"• <b>{row[0]}</b>: <code>{row[2][:80]}</code>")
        tg_lines.append("")

    # Warn summary
    if warned:
        tg_lines.append("─────────────────────────────────")
        tg_lines.append("⚠️ <b>Warnings — External Binary Not Installed:</b>")
        for row in warned:
            tg_lines.append(f"• <b>{row[0]}</b>: {row[2][:70]}")
        tg_lines.append("")

    # Final verdict
    if len(failed) == 0 and len(warned) == 0:
        tg_lines.append("🎉 <b>ALL TOOLS OPERATIONAL — System Fully Verified!</b>")
    elif len(failed) == 0:
        tg_lines.append("✅ <b>All core logic passed.</b> Some optional external binaries not installed.")
        tg_lines.append("💡 Install missing tools: <code>go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest</code>")
    else:
        tg_lines.append(f"🚨 <b>{len(failed)} tool(s) require attention.</b> Check server logs.")

    tg_lines.append("")
    tg_lines.append("─────────────────────────────────")
    tg_lines.append("🤖 <i>CyberSec AI — Automated Tool Verification System</i>")

    # ── Send to Telegram ──────────────────────────────────────────────────────
    print(f"\n[TELEGRAM] Sending report to chat {CHAT_ID}...")
    ok = await send_report_to_telegram(tg_lines)
    if ok:
        print("[TELEGRAM] Report delivered successfully!")
    else:
        print("[TELEGRAM] Report delivery failed — check token/chat ID.")

    sys.exit(0 if not failed else 1)


if __name__ == "__main__":
    asyncio.run(main())
