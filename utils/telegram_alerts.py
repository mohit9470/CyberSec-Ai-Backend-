import os
import httpx

async def send_telegram_alert(target: str, scan_type: str, diff_report: dict):
    """Sends a Telegram notification when new findings are discovered on a target."""
    bot_token = os.environ.get("TELEGRAM_BOT_TOKEN")
    chat_id = os.environ.get("TELEGRAM_CHAT_ID")
    
    if not bot_token or not chat_id or bot_token == "your_telegram_bot_token":
        print("Telegram Alerts: Bot Token or Chat ID not configured. Skipping alert.")
        return False
        
    # Format message content
    lines = [
        "🔔 <b>CyberSec AI Alert — New Scan Findings!</b>",
        f"🎯 <b>Target:</b> <code>{target}</code>",
        f"🛠 <b>Scan Type:</b> <code>{scan_type}</code>",
        ""
    ]
    
    has_content = False
    
    if "new_subdomains" in diff_report and diff_report["new_subdomains"]:
        has_content = True
        lines.append("🌐 <b>New Subdomains Discovered:</b>")
        for s in diff_report["new_subdomains"][:15]:
            lines.append(f"• <code>{s}</code>")
        if len(diff_report["new_subdomains"]) > 15:
            lines.append(f"• <i>...and {len(diff_report['new_subdomains']) - 15} more</i>")
        lines.append("")
        
    if "new_open_ports" in diff_report and diff_report["new_open_ports"]:
        has_content = True
        lines.append("🔌 <b>New Open Ports Opened:</b>")
        for p in sorted(diff_report["new_open_ports"]):
            lines.append(f"• Port: <code>{p}</code>")
        lines.append("")
        
    if "new_vulnerabilities" in diff_report and diff_report["new_vulnerabilities"]:
        has_content = True
        lines.append("⚠️ <b>New Vulnerabilities Found:</b>")
        for v in diff_report["new_vulnerabilities"][:10]:
            source = v.get("source", "tool").upper()
            vuln_type = v.get("type", "finding")
            details = v.get("details", "")
            severity = v.get("severity", "medium").upper()
            
            # Format severity with colors (bolding or brackets)
            lines.append(f"• <b>[{severity}]</b> {vuln_type} via <i>{source}</i>\n  ↳ <code>{details}</code>")
        if len(diff_report["new_vulnerabilities"]) > 10:
            lines.append(f"• <i>...and {len(diff_report['new_vulnerabilities']) - 10} more</i>")
        lines.append("")
        
    if not has_content:
        return False
        
    message = "\n".join(lines)
    url = f"https://api.telegram.org/bot{bot_token}/sendMessage"
    payload = {
        "chat_id": chat_id,
        "text": message,
        "parse_mode": "HTML"
    }
    
    try:
        async with httpx.AsyncClient(timeout=10) as client:
            resp = await client.post(url, json=payload)
            if resp.status_code == 200:
                print(f"Telegram Alerts: Alert successfully dispatched to chat {chat_id}.")
                return True
            else:
                print(f"Telegram Alerts: Failed to send alert. Status: {resp.status_code}, Body: {resp.text}")
                return False
    except Exception as e:
        print(f"Telegram Alerts: Error making API request: {e}")
        return False
