"""
Security and Authentication Helpers
Implements password hashing, JWT operations, and FastAPI security dependencies.
"""

import os
import jwt
import hashlib
import secrets
from datetime import datetime, timedelta
from typing import Optional, Union
from fastapi import Depends, HTTPException, Security, status, Header
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from passlib.context import CryptContext
from sqlalchemy import select

from models.database import User, ApiKey
from utils.db_manager import async_session

# Configuration
JWT_SECRET = os.getenv("JWT_SECRET", "cybersec_ai_jwt_super_secret_key_2026_salt")
JWT_ALGORITHM = "HS256"
TOKEN_EXPIRE_HOURS = 24

# Password Hashing context (PBKDF2 is pure-python, bcrypt is fallback)
pwd_context = CryptContext(schemes=["pbkdf2_sha256", "bcrypt"], deprecated="auto")

# FastAPI security scheme for parsing Authorization headers
reusable_oauth2 = HTTPBearer(auto_error=False)


# --- Password Management ---

def get_password_hash(password: str) -> str:
    """Hashes a plain text password."""
    return pwd_context.hash(password)


def verify_password(plain_password: str, hashed_password: str) -> bool:
    """Verifies a plain text password against a hash."""
    return pwd_context.verify(plain_password, hashed_password)


# --- JWT Token Management ---

def create_access_token(user_id: int, role: str, workspace_id: int) -> str:
    """Generates a JWT access token for a user session."""
    expire = datetime.utcnow() + timedelta(hours=TOKEN_EXPIRE_HOURS)
    payload = {
        "sub": str(user_id),
        "role": role,
        "workspace_id": workspace_id,
        "exp": expire
    }
    return jwt.encode(payload, JWT_SECRET, algorithm=JWT_ALGORITHM)


def decode_access_token(token: str) -> Optional[dict]:
    """Decodes and validates a JWT access token."""
    try:
        payload = jwt.decode(token, JWT_SECRET, algorithms=[JWT_ALGORITHM])
        return payload
    except jwt.PyJWTError:
        return None


# --- API Key Cryptography ---

def generate_api_key() -> tuple[str, str, str]:
    """
    Generates a developer API Key.
    Returns: (raw_key, prefix, hashed_key)
    Format: cs_[prefix:8chars]_[secret:24chars]
    """
    prefix = secrets.token_hex(4)  # 8 hex characters
    secret = secrets.token_hex(12)  # 24 hex characters
    raw_key = f"cs_{prefix}_{secret}"
    key_prefix = f"cs_{prefix}"
    hashed_key = hashlib.sha256(raw_key.encode()).hexdigest()
    return raw_key, key_prefix, hashed_key


def hash_api_key(raw_key: str) -> str:
    """Computes SHA-256 hash of a raw API key."""
    return hashlib.sha256(raw_key.encode()).hexdigest()


# --- Security Context dependencies ---

class UserContext:
    """DTI carrying authenticated user context information."""
    def __init__(self, user_id: Optional[int], workspace_id: int, role: str, is_api_key: bool = False):
        self.user_id = user_id
        self.workspace_id = workspace_id
        self.role = role
        self.is_api_key = is_api_key


async def get_current_user_or_key(
    auth: Optional[HTTPAuthorizationCredentials] = Depends(reusable_oauth2),
    x_api_key: Optional[str] = Header(None, alias="X-API-Key")
) -> UserContext:
    """
    Global authentication dependency.
    Validates either standard JWT Bearer tokens or developer X-API-Key header credentials.
    """
    # 1. Attempt JWT Auth
    if auth and auth.credentials:
        payload = decode_access_token(auth.credentials)
        if payload:
            try:
                user_id = int(payload.get("sub"))
                role = payload.get("role", "analyst")
                workspace_id = int(payload.get("workspace_id", 1))
                return UserContext(user_id=user_id, workspace_id=workspace_id, role=role, is_api_key=False)
            except (ValueError, TypeError):
                pass

    # 2. Attempt API Key Auth (support header X-API-Key or Bearer token fallback checking)
    api_key_candidate = None
    if x_api_key and isinstance(x_api_key, str):
         api_key_candidate = x_api_key.strip()
    elif auth and auth.credentials and auth.credentials.startswith("cs_"):
         api_key_candidate = auth.credentials.strip()
         
    if api_key_candidate:
        # Expected format: cs_prefix_secret
        parts = api_key_candidate.split("_")
        if len(parts) == 3 and parts[0] == "cs":
            prefix = f"cs_{parts[1]}"
            hashed_candidate = hash_api_key(api_key_candidate)
            
            async with async_session() as session:
                stmt = select(ApiKey).where(ApiKey.key_prefix == prefix, ApiKey.is_active == True)
                result = await session.execute(stmt)
                keys = result.scalars().all()
                
                # Secure comparison
                for k in keys:
                    if secrets.compare_digest(k.hashed_key, hashed_candidate):
                        return UserContext(
                            user_id=None,
                            workspace_id=k.workspace_id,
                            role=k.role,
                            is_api_key=True
                        )

    # 3. Deny Access
    raise HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Could not validate credentials. Please sign in or provide a valid API Key.",
        headers={"WWW-Authenticate": "Bearer"}
    )


def require_role(allowed_roles: list[str]):
    """Role enforcement dependency decorator."""
    def dependency(current_user: UserContext = Depends(get_current_user_or_key)) -> UserContext:
        if current_user.role not in allowed_roles:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Operation forbidden. Required roles: {allowed_roles}"
            )
        return current_user
    return dependency
