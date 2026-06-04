"""
/api/voice — Voice transcription endpoint using OpenAI Whisper
Browser sends audio blob → Whisper transcribes → returns text
"""

from fastapi import APIRouter, UploadFile, File, HTTPException, Depends
from pydantic import BaseModel
import tempfile, os, shutil
from utils.security import get_current_user_or_key, UserContext

router = APIRouter()

# ── Whisper setup ─────────────────────────────────────────────────────────────
# Option A: Local Whisper (free, runs on your machine)
# pip install openai-whisper
# Option B: OpenAI Whisper API (faster, needs API key)
# Set WHISPER_MODE=local or WHISPER_MODE=api in .env

WHISPER_MODE = os.getenv("WHISPER_MODE", "local")
OPENAI_API_KEY = os.getenv("OPENAI_API_KEY", "")

whisper_model = None

def load_whisper():
    """Lazy-load local Whisper model to avoid slow startup."""
    global whisper_model
    if whisper_model is None:
        try:
            import whisper
            model_size = os.getenv("WHISPER_MODEL", "base")  # tiny|base|small|medium|large
            whisper_model = whisper.load_model(model_size)
        except ImportError:
            raise HTTPException(
                status_code=503,
                detail="Whisper not installed. Run: pip install openai-whisper"
            )
    return whisper_model


class TranscriptResponse(BaseModel):
    transcript: str
    language: str
    confidence: float = 1.0
    duration_seconds: float = 0.0


@router.post("/voice/transcribe", response_model=TranscriptResponse)
async def transcribe_audio(
    audio: UploadFile = File(...),
    current_user: UserContext = Depends(get_current_user_or_key)
):
    """
    Transcribe audio file to text using Whisper.

    Accepts: webm, wav, mp3, ogg, m4a (any format ffmpeg supports)
    Returns: transcript text + detected language

    Frontend sends audio as multipart/form-data with field name 'audio'.
    """
    # Validate file type
    allowed_types = {"audio/webm", "audio/wav", "audio/mpeg", "audio/ogg",
                     "audio/mp4", "audio/x-m4a", "video/webm"}
    if audio.content_type and audio.content_type not in allowed_types:
        raise HTTPException(
            status_code=400,
            detail=f"Unsupported audio type: {audio.content_type}"
        )

    # Save to temp file (Whisper needs a file path)
    suffix = ".webm"  # browser MediaRecorder default
    if audio.filename:
        suffix = os.path.splitext(audio.filename)[1] or suffix

    with tempfile.NamedTemporaryFile(suffix=suffix, delete=False) as tmp:
        shutil.copyfileobj(audio.file, tmp)
        tmp_path = tmp.name

    try:
        if WHISPER_MODE == "api" and OPENAI_API_KEY:
            return await _transcribe_via_api(tmp_path)
        else:
            return await _transcribe_local(tmp_path)
    finally:
        os.unlink(tmp_path)  # always clean up temp file


async def _transcribe_local(audio_path: str) -> TranscriptResponse:
    """Transcribe using local Whisper model (runs on CPU/GPU)."""
    import asyncio

    model = load_whisper()

    # Run in thread pool (Whisper is blocking)
    loop = asyncio.get_event_loop()
    result = await loop.run_in_executor(
        None,
        lambda: model.transcribe(
            audio_path,
            language=None,          # auto-detect language
            task="transcribe",
            fp16=False,             # set True if CUDA available
        )
    )

    return TranscriptResponse(
        transcript=result["text"].strip(),
        language=result.get("language", "en"),
        duration_seconds=round(
            sum(s["end"] - s["start"] for s in result.get("segments", [])), 2
        ),
    )


async def _transcribe_via_api(audio_path: str) -> TranscriptResponse:
    """Transcribe using OpenAI Whisper API (faster, needs key)."""
    import httpx

    async with httpx.AsyncClient(timeout=30) as client:
        with open(audio_path, "rb") as f:
            resp = await client.post(
                "https://api.openai.com/v1/audio/transcriptions",
                headers={"Authorization": f"Bearer {OPENAI_API_KEY}"},
                files={"file": (os.path.basename(audio_path), f, "audio/webm")},
                data={"model": "whisper-1", "response_format": "verbose_json"},
            )

    if resp.status_code != 200:
        raise HTTPException(status_code=502, detail="OpenAI Whisper API error")

    data = resp.json()
    return TranscriptResponse(
        transcript=data.get("text", "").strip(),
        language=data.get("language", "en"),
        duration_seconds=round(data.get("duration", 0), 2),
    )


@router.get("/voice/models")
async def list_whisper_models(current_user: UserContext = Depends(get_current_user_or_key)):
    """List available Whisper model sizes and their trade-offs."""
    return {
        "current_mode": WHISPER_MODE,
        "current_model": os.getenv("WHISPER_MODEL", "base"),
        "models": [
            {"name": "tiny",   "params": "39M",  "speed": "32x", "vram": "1GB",  "accuracy": "Good for English"},
            {"name": "base",   "params": "74M",  "speed": "16x", "vram": "1GB",  "accuracy": "Good balance (recommended)"},
            {"name": "small",  "params": "244M", "speed": "6x",  "vram": "2GB",  "accuracy": "Better multilingual"},
            {"name": "medium", "params": "769M", "speed": "2x",  "vram": "5GB",  "accuracy": "High accuracy"},
            {"name": "large",  "params": "1.5B", "speed": "1x",  "vram": "10GB", "accuracy": "Best accuracy"},
        ],
        "tip": "Set WHISPER_MODEL=base in .env for best speed/accuracy balance on CPU"
    }
