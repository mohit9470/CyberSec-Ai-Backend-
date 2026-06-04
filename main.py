"""
CyberSec AI Assistant — FastAPI Backend
Entry point. Run with: uvicorn main:app --reload --port 8000
"""

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles
from fastapi.responses import FileResponse
import os

# Load .env file manually if it exists
env_path = os.path.join(os.path.dirname(__file__), "..", ".env")
if os.path.exists(env_path):
    with open(env_path, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if line and not line.startswith("#") and "=" in line:
                key, val = line.split("=", 1)
                os.environ[key.strip()] = val.strip()

from routers import chat, recon, vuln, voice, schedule, bounty, auth
from prometheus_fastapi_instrumentator import Instrumentator


app = FastAPI(
    title="CyberSec AI Assistant",
    description="AI-powered cybersecurity assistant with recon, OSINT, vuln scanning, and voice",
    version="1.0.0"
)

# Initialize Prometheus instrumentation
Instrumentator().instrument(app).expose(app)

@app.on_event("startup")
async def startup_event():
    from utils.db_manager import init_db
    from utils.scheduler import start_scheduler, load_schedules_from_db
    from utils.telegram_listener import start_telegram_listener
    
    # Initialize DB tables
    await init_db()
    
    # Start background scheduler and load scheduled jobs
    start_scheduler()
    await load_schedules_from_db()
    
    # Start Telegram command listener
    await start_telegram_listener()

@app.on_event("shutdown")
async def shutdown_event():
    from utils.scheduler import shutdown_scheduler
    from utils.telegram_listener import stop_telegram_listener
    
    shutdown_scheduler()
    stop_telegram_listener()


# ── CORS ──────────────────────────────────────────────────────────────────────
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],          # Lock to your domain in production
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# ── Routers ───────────────────────────────────────────────────────────────────
app.include_router(chat.router,  prefix="/api", tags=["Chat"])
app.include_router(recon.router, prefix="/api", tags=["Recon"])
app.include_router(vuln.router,  prefix="/api", tags=["Vuln"])
app.include_router(voice.router, prefix="/api", tags=["Voice"])
app.include_router(schedule.router, prefix="/api", tags=["Schedule"])
app.include_router(bounty.router, prefix="/api", tags=["Bounty"])
app.include_router(auth.router, prefix="/api")


# ── Serve frontend ────────────────────────────────────────────────────────────
frontend_path = os.path.join(os.path.dirname(__file__), "..", "frontend")
if os.path.exists(frontend_path):
    app.mount("/static", StaticFiles(directory=frontend_path), name="static")

@app.get("/")
async def root():
    index = os.path.join(frontend_path, "index.html")
    if os.path.exists(index):
        return FileResponse(index)
    return {"status": "CyberSec AI backend running", "docs": "/docs"}

@app.get("/health")
async def health():
    return {"status": "ok", "version": "1.0.0"}
