import os
import json
import logging
from typing import Optional

logger = logging.getLogger("cybersec-ai.cache")

# Global in-memory fallback cache
_in_memory_cache = {}

# Check if Redis is enabled and configured
redis_client = None
REDIS_URL = os.getenv("REDIS_URL")

try:
    import redis
    if REDIS_URL:
        redis_client = redis.Redis.from_url(REDIS_URL, decode_responses=True, socket_connect_timeout=1.0, socket_timeout=1.0, retry_on_timeout=False)
    else:
        # Try local default Redis on 127.0.0.1:6379 (avoid localhost DNS lookup delays)
        redis_client = redis.Redis(host="127.0.0.1", port=6379, decode_responses=True, socket_connect_timeout=1.0, socket_timeout=1.0, retry_on_timeout=False)
    # Ping immediately to check connectivity. If it fails, fallback to in-memory cache.
    redis_client.ping()
    print("Successfully connected to Redis. Caching enabled.")
except ImportError:
    print("Warning: 'redis' package is not installed. Falling back to in-memory cache.")
    redis_client = None
except Exception as e:
    print(f"Warning: Redis is not available ({e}). Falling back to in-memory cache.")
    redis_client = None

DEFAULT_TTL = int(os.getenv("CACHE_TTL", 86400))  # Default 24 hours

def get_cached_result(key: str) -> Optional[dict]:
    """Retrieve cached JSON result if available."""
    if redis_client:
        try:
            val = redis_client.get(key)
            if val:
                return json.loads(val)
        except Exception as e:
            logger.error(f"Redis get error: {e}")
            print(f"Redis cache read error: {e}")
    
    # Fallback to in-memory
    return _in_memory_cache.get(key)

def set_cached_result(key: str, val: dict, ttl: int = DEFAULT_TTL) -> None:
    """Cache JSON result with an expiration TTL."""
    if redis_client:
        try:
            redis_client.set(key, json.dumps(val), ex=ttl)
            return
        except Exception as e:
            logger.error(f"Redis set error: {e}")
            print(f"Redis cache write error: {e}")
            
    # Fallback to in-memory
    _in_memory_cache[key] = val
