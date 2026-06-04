import asyncio
import os
import httpx
import json
import traceback
from typing import Optional, List

from utils.db_manager import get_chat_history
from ai.orchestrator import orchestrate

# Global task reference and running state
telegram_task = None
is_running = False

HELP_TEXT = """*CyberSec AI Assistant — Telegram Bot* 🤖

You can send security scan requests or general security questions here.

*Available Commands:*
• `/scan <target>` - Run subdomain, whois, and port scans on target.
• `/recon <target>` - Run subdomain enumeration and WHOIS.
• `/portscan <target>` - Run nmap port scan.
• `/vulnscan <target>` - Run nuclei vulnerability scan.
• `/help` - Show this menu.

*Natural Language Inputs:*
You can type natural language questions/commands, such as:
• "Whois lookup for google.com"
• "Can you check what ports are open on scanme.nmap.org?"
• "Explain what CVE-2021-44228 is."

Only commands from your registered Telegram account are accepted.
"""

async def init_offset(client: httpx.AsyncClient, bot_token: str) -> int:
    url = f"https://api.telegram.org/bot{bot_token}/getUpdates"
    try:
        resp = await client.get(url, params={"offset": -1, "timeout": 0}, timeout=5)
        if resp.status_code == 200:
            data = resp.json()
            if data.get("ok") and data.get("result"):
                return data["result"][-1]["update_id"] + 1
    except Exception as e:
        print(f"Telegram Listener: Warning during offset initialization: {e}")
    return 0

async def delete_telegram_webhook(client: httpx.AsyncClient, bot_token: str) -> bool:
    url = f"https://api.telegram.org/bot{bot_token}/deleteWebhook"
    try:
        resp = await client.get(url, timeout=5)
        if resp.status_code == 200:
            print("Telegram Listener: Successfully deleted webhook (or no webhook was active).")
            return True
        else:
            print(f"Telegram Listener: Failed to delete webhook. Status: {resp.status_code}, Body: {resp.text}")
    except Exception as e:
        print(f"Telegram Listener: Error deleting webhook: {e}")
    return False

async def send_telegram_message(bot_token: str, chat_id: str, text: str, reply_to_message_id: int = None) -> bool:
    """
    Sends a message to the target chat_id. 
    Handles message splitting if length exceeds 4000 characters.
    Attempts to send with Markdown first, falls back to HTML, and then to plain text if parsing errors occur.
    """
    url = f"https://api.telegram.org/bot{bot_token}/sendMessage"
    
    # Split text into chunks of at most 4000 characters
    chunks = []
    while len(text) > 4000:
        split_idx = text.rfind('\n', 0, 4000)
        if split_idx == -1 or split_idx < 2000:
            split_idx = 4000
        chunks.append(text[:split_idx])
        text = text[split_idx:]
    if text:
        chunks.append(text)
        
    for chunk in chunks:
        success = False
        # Try Markdown
        try:
            async with httpx.AsyncClient(timeout=10) as client:
                payload = {
                    "chat_id": chat_id,
                    "text": chunk,
                    "parse_mode": "Markdown"
                }
                if reply_to_message_id:
                    payload["reply_to_message_id"] = reply_to_message_id
                resp = await client.post(url, json=payload)
                if resp.status_code == 200:
                    success = True
        except Exception:
            pass
            
        if not success:
            # Try HTML fallback
            try:
                async with httpx.AsyncClient(timeout=10) as client:
                    payload = {
                        "chat_id": chat_id,
                        "text": chunk,
                        "parse_mode": "HTML"
                    }
                    if reply_to_message_id:
                        payload["reply_to_message_id"] = reply_to_message_id
                    resp = await client.post(url, json=payload)
                    if resp.status_code == 200:
                        success = True
            except Exception:
                pass
                
        if not success:
            # Plain text fallback
            try:
                async with httpx.AsyncClient(timeout=10) as client:
                    payload = {
                        "chat_id": chat_id,
                        "text": chunk
                    }
                    if reply_to_message_id:
                        payload["reply_to_message_id"] = reply_to_message_id
                    resp = await client.post(url, json=payload)
                    if resp.status_code == 200:
                        success = True
            except Exception as e:
                print(f"Telegram Listener: Failed to send fallback plain text message: {e}")
                
    return True

async def send_status_message(bot_token: str, chat_id: str, text: str) -> Optional[int]:
    """Sends a status message and returns its message_id."""
    url = f"https://api.telegram.org/bot{bot_token}/sendMessage"
    try:
        async with httpx.AsyncClient(timeout=10) as client:
            payload = {
                "chat_id": chat_id,
                "text": text,
                "parse_mode": "Markdown"
            }
            resp = await client.post(url, json=payload)
            if resp.status_code == 200:
                return resp.json()["result"]["message_id"]
    except Exception as e:
        print(f"Telegram Listener: Failed to send status message: {e}")
    return None

async def edit_status_message(bot_token: str, chat_id: str, message_id: int, text: str) -> bool:
    """Edits an existing status message with fallback to plain text if Markdown parsing fails."""
    url = f"https://api.telegram.org/bot{bot_token}/editMessageText"
    # Try Markdown
    try:
        async with httpx.AsyncClient(timeout=10) as client:
            payload = {
                "chat_id": chat_id,
                "message_id": message_id,
                "text": text,
                "parse_mode": "Markdown"
            }
            resp = await client.post(url, json=payload)
            if resp.status_code == 200:
                return True
    except Exception:
        pass

    # Try HTML
    try:
        async with httpx.AsyncClient(timeout=10) as client:
            payload = {
                "chat_id": chat_id,
                "message_id": message_id,
                "text": text,
                "parse_mode": "HTML"
            }
            resp = await client.post(url, json=payload)
            if resp.status_code == 200:
                return True
    except Exception:
        pass

    # Try plain text
    try:
        async with httpx.AsyncClient(timeout=10) as client:
            payload = {
                "chat_id": chat_id,
                "message_id": message_id,
                "text": text
            }
            resp = await client.post(url, json=payload)
            return resp.status_code == 200
    except Exception as e:
        print(f"Telegram Listener: Failed to edit status message: {e}")
    return False

async def process_telegram_message(bot_token: str, chat_id: str, message: dict):
    from_chat = message.get("chat", {})
    from_chat_id = from_chat.get("id")
    message_id = message.get("message_id")
    text = message.get("text", "").strip()
    
    # 1. Whitelisting check (both as strings to handle comparisons cleanly)
    if str(from_chat_id) != str(chat_id):
        print(f"Telegram Listener: Ignoring message from unauthorized chat_id {from_chat_id} (Expected {chat_id}).")
        return
        
    if not text:
        return
        
    print(f"Telegram Listener: Processing message '{text}' from chat {from_chat_id}.")
    
    # 2. Check for commands
    if text.startswith("/start") or text.startswith("/help"):
        await send_telegram_message(bot_token, chat_id, HELP_TEXT, reply_to_message_id=message_id)
        return
        
    prompt = text
    if text.startswith("/scan "):
        target = text[6:].strip()
        prompt = f"Perform subdomain enumeration, WHOIS lookup, and port scan on target: {target}"
    elif text.startswith("/recon "):
        target = text[7:].strip()
        prompt = f"Perform subdomain enumeration and WHOIS lookup on target: {target}"
    elif text.startswith("/portscan "):
        target = text[10:].strip()
        prompt = f"Perform an nmap port scan on target: {target}"
    elif text.startswith("/vulnscan "):
        target = text[10:].strip()
        prompt = f"Perform a nuclei vulnerability scan on target: {target}"
    elif text.startswith("/"):
        await send_telegram_message(bot_token, chat_id, "❌ *Unknown command.*\nUse `/help` to see available commands.", reply_to_message_id=message_id)
        return

    # 3. Load chat history from SQLite for 'telegram' session
    history = []
    try:
        db_messages = await get_chat_history("telegram", limit=10)
        for m in db_messages:
            history.append({
                "role": m.role,
                "content": m.content
            })
    except Exception as db_err:
        print(f"Telegram Listener: Error loading history: {db_err}")

    # 4. Process prompt with Orchestrator
    status_message_id = await send_status_message(bot_token, chat_id, "🤖 *CyberSec AI is processing your request...*")
    if not status_message_id:
        status_message_id = 0

    tool_status = {}
    try:
        async for chunk in orchestrate(
            message=prompt,
            mode="recon",
            history=history,
            session_id="telegram"
        ):
            if chunk.startswith("data: "):
                data = json.loads(chunk[6:])
                payload_type = data.get("type")
                
                if payload_type == "tool_call" and status_message_id:
                    tool_name = data.get("tool")
                    tool_status[tool_name] = "running"
                    
                    status_lines = ["🤖 *CyberSec AI is processing your request...*\n"]
                    for t, st in tool_status.items():
                        if st == "running":
                            status_lines.append(f"⚙️ *Running:* `{t}`")
                        elif st == "completed":
                            status_lines.append(f"✅ *Completed:* `{t}`")
                    await edit_status_message(bot_token, chat_id, status_message_id, "\n".join(status_lines))
                    
                elif payload_type == "tool_result" and status_message_id:
                    tool_name = data.get("tool")
                    tool_status[tool_name] = "completed"
                    
                    status_lines = ["🤖 *CyberSec AI is processing your request...*\n"]
                    for t, st in tool_status.items():
                        if st == "running":
                            status_lines.append(f"⚙️ *Running:* `{t}`")
                        elif st == "completed":
                            status_lines.append(f"✅ *Completed:* `{t}`")
                    await edit_status_message(bot_token, chat_id, status_message_id, "\n".join(status_lines))
                    
                elif payload_type == "done":
                    full_response = data.get("full_response", "")
                    if status_message_id:
                        await edit_status_message(bot_token, chat_id, status_message_id, "✅ *Processing completed!*")
                    await send_telegram_message(bot_token, chat_id, full_response, reply_to_message_id=message_id)
                    
                elif payload_type == "error":
                    error_msg = data.get("content", "Unknown error")
                    await send_telegram_message(bot_token, chat_id, f"❌ *Error during execution:* {error_msg}", reply_to_message_id=message_id)
                    
    except Exception as e:
        traceback.print_exc()
        await send_telegram_message(bot_token, chat_id, f"❌ *System Error:* {str(e)}", reply_to_message_id=message_id)

async def telegram_polling_loop(bot_token: str, chat_id: str):
    global is_running
    url = f"https://api.telegram.org/bot{bot_token}/getUpdates"
    offset = 0
    
    # Fast polling at startup to clear old pending updates
    async with httpx.AsyncClient(timeout=10) as client:
        await delete_telegram_webhook(client, bot_token)
        offset = await init_offset(client, bot_token)
        print(f"Telegram Listener: Initialized offset to {offset} to clear stale queue.")

    while is_running:
        try:
            async with httpx.AsyncClient(timeout=35) as client:
                params = {
                    "offset": offset,
                    "timeout": 30,
                    "allowed_updates": json.dumps(["message"])
                }
                resp = await client.get(url, params=params)
                if resp.status_code != 200:
                    print(f"Telegram Listener: Non-200 response: {resp.status_code}. Sleeping 5s.")
                    await asyncio.sleep(5)
                    continue
                    
                data = resp.json()
                if not data.get("ok"):
                    print(f"Telegram Listener: Error in updates: {data}. Sleeping 5s.")
                    await asyncio.sleep(5)
                    continue
                    
                for update in data.get("result", []):
                    offset = update["update_id"] + 1
                    message = update.get("message")
                    if not message:
                        continue
                        
                    # Process message concurrently
                    asyncio.create_task(process_telegram_message(bot_token, chat_id, message))
                    
        except asyncio.CancelledError:
            print("Telegram Listener: Polling loop cancelled.")
            break
        except Exception as e:
            print(f"Telegram Listener: Error in loop: {e}. Retrying in 5s.")
            await asyncio.sleep(5)

async def start_telegram_listener():
    global telegram_task, is_running
    bot_token = os.environ.get("TELEGRAM_BOT_TOKEN")
    chat_id = os.environ.get("TELEGRAM_CHAT_ID")
    
    if not bot_token or not chat_id or bot_token == "your_telegram_bot_token":
        print("Telegram Listener: Bot Token or Chat ID not configured. Listener not started.")
        return
        
    if is_running:
        print("Telegram Listener: Already running.")
        return
        
    is_running = True
    telegram_task = asyncio.create_task(telegram_polling_loop(bot_token, chat_id))
    print("Telegram Listener: Background task started successfully.")

def stop_telegram_listener():
    global telegram_task, is_running
    is_running = False
    if telegram_task:
        telegram_task.cancel()
        print("Telegram Listener: Cancelled background task.")
