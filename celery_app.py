import os
import socket
from urllib.parse import urlparse
from celery import Celery

REDIS_URL = os.environ.get("REDIS_URL", "redis://127.0.0.1:6379")

celery_app = Celery(
    "cybersec_tasks",
    broker=REDIS_URL,
    backend=REDIS_URL
)

celery_app.conf.update(
    task_serializer="json",
    accept_content=["json"],
    result_serializer="json",
    timezone="UTC",
    enable_utc=True,
    broker_connection_retry_on_startup=True
)

# Test if Redis broker is reachable. If not, enable task_always_eager.
redis_available = False
try:
    parsed = urlparse(REDIS_URL)
    host = parsed.hostname or "127.0.0.1"
    port = parsed.port or 6379
    # Run a quick socket connection check
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(1.0)
    s.connect((host, port))
    s.close()
    redis_available = True
    print(f"Connected to Celery Redis broker at {host}:{port}")
except Exception:
    redis_available = False

if not redis_available:
    print("Warning: Redis broker not reachable. Enabling Celery Eager Mode (tasks run in-process).")
    celery_app.conf.task_always_eager = True

# Import tasks module to register Celery tasks
import tasks
