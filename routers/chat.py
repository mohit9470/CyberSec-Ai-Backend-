"""
/api/chat — Streaming SSE chat endpoint using Cerebras API
"""

import json
import asyncio
from fastapi import APIRouter, HTTPException, Depends
from fastapi.responses import StreamingResponse
from pydantic import BaseModel
from typing import Optional
from cerebras.cloud.sdk import AsyncCerebras
import os

from ai.orchestrator import orchestrate
from utils.security import get_current_user_or_key, UserContext

router = APIRouter()
client = AsyncCerebras(api_key=os.getenv("CEREBRAS_API_KEY"))
CEREBRAS_MODEL = os.getenv("CEREBRAS_MODEL", "gpt-oss-120b")

async def call_cerebras_with_retry(client, **kwargs):
    max_retries = 4
    delay = 2.0
    for attempt in range(max_retries):
        try:
            return await client.chat.completions.create(**kwargs)
        except Exception as e:
            is_rate_limit = "429" in str(e) or "too_many_requests" in str(e) or "rate_limit" in str(e).lower() or "queue_exceeded" in str(e).lower()
            if is_rate_limit and attempt < max_retries - 1:
                await asyncio.sleep(delay)
                delay *= 1.5
            else:
                raise e

SYSTEM_PROMPT = """You are CyberSec AI, an expert cybersecurity assistant specializing in:
- Recon & OSINT: subdomain enumeration, WHOIS, DNS, IP intelligence, Google dorking
- Vulnerability scanning: CVE lookup, nuclei templates, severity analysis, exploit intel
- Automation: Python/Bash script generation for security workflows
- General cybersecurity: concepts, tools, methodologies, CTF help

When providing tool commands, always use exact CLI syntax with realistic example output.
Format commands in code blocks. Be practical and direct. Never assist with illegal activity."""


class ChatRequest(BaseModel):
    message: str
    mode: str = "recon"           # recon | vuln | auto | chat
    active_tools: list[str] = []
    history: list[dict] = []      # [{role, content}, ...]
    is_voice: bool = False
    session_id: Optional[str] = "default-session"


async def stream_cerebras(request: ChatRequest):
    """Generator that yields SSE tokens from Cerebras streaming API."""
    mode_context = {
        "recon": "Focus on recon and OSINT techniques. Provide exact tool commands.",
        "vuln":  "Focus on vulnerability analysis. Provide CVE details and remediation.",
        "auto":  "Generate automation scripts (Python/Bash) for security workflows.",
        "chat":  "Answer cybersecurity questions clearly and thoroughly.",
    }

    system = SYSTEM_PROMPT + f"\n\nCurrent mode: {mode_context.get(request.mode, '')}"
    if request.active_tools:
        system += f"\nActive tools available: {', '.join(request.active_tools)}"
    if request.is_voice:
        system += "\nUser sent this via voice command — keep response concise and clear."

    # In Cerebras (OpenAI-compatible), system prompt is a system message
    messages = [{"role": "system", "content": system}]
    if request.history:
        messages.extend(request.history[-10:])
    messages.append({"role": "user", "content": request.message})

    try:
        response_stream = await call_cerebras_with_retry(
            client=client,
            model=CEREBRAS_MODEL,
            messages=messages,
            stream=True,
        )
        async for chunk in response_stream:
            text = chunk.choices[0].delta.content or ""
            if text:
                payload = json.dumps({"type": "token", "content": text})
                yield f"data: {payload}\n\n"
                await asyncio.sleep(0)   # yield control to event loop

        # Signal end of stream
        yield f"data: {json.dumps({'type': 'done'})}\n\n"

    except Exception as e:
        if "api key" in str(e).lower() or "authentication" in str(e).lower() or "unauthorized" in str(e).lower():
            yield f"data: {json.dumps({'type':'error','content':'Invalid CEREBRAS_API_KEY. Check your .env file.'})}\n\n"
        else:
            yield f"data: {json.dumps({'type':'error','content':str(e)})}\n\n"


@router.post("/chat")
async def chat_stream(
    request: ChatRequest,
    current_user: UserContext = Depends(get_current_user_or_key)
):
    """SSE streaming chat endpoint using Cerebras Orchestrator."""
    return StreamingResponse(
        orchestrate(
            message=request.message,
            mode=request.mode,
            history=request.history,
            active_tools=request.active_tools,
            session_id=request.session_id,
            workspace_id=current_user.workspace_id
        ),
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "X-Accel-Buffering": "no",   # disable nginx buffering
        }
    )


@router.post("/chat/sync")
async def chat_sync(
    request: ChatRequest,
    current_user: UserContext = Depends(get_current_user_or_key)
):
    """Non-streaming fallback (for testing)."""
    full_response = ""
    async for chunk in orchestrate(
        message=request.message,
        mode=request.mode,
        history=request.history,
        active_tools=request.active_tools,
        session_id=request.session_id,
        workspace_id=current_user.workspace_id
    ):
        if chunk.startswith("data: "):
            data = json.loads(chunk[6:])
            if data.get("type") == "token":
                full_response += data["content"]
    return {"response": full_response}


@router.get("/chat/history/{session_id}")
async def get_history(
    session_id: str,
    current_user: UserContext = Depends(get_current_user_or_key)
):
    """Load conversation history for a session from the database."""
    from utils.db_manager import get_chat_history
    messages = await get_chat_history(session_id, workspace_id=current_user.workspace_id)
    return {
        "history": [
            {"role": m.role, "content": m.content, "timestamp": m.timestamp.isoformat()}
            for m in messages
        ]
    }
