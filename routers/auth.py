"""
FastAPI Authentication Router
Endpoints: /api/auth/register, /api/auth/login, /api/auth/workspaces, /api/auth/keys
"""

import os
from typing import List, Optional
from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel, EmailStr
from sqlalchemy import select, update, delete
from models.database import User, Workspace, ApiKey
from utils.db_manager import async_session
from utils.security import (
    get_password_hash,
    verify_password,
    create_access_token,
    generate_api_key,
    get_current_user_or_key,
    UserContext,
    require_role
)

router = APIRouter(prefix="/auth", tags=["Authentication"])


# --- Schemas ---

class RegisterRequest(BaseModel):
    email: EmailStr
    password: str
    workspace_name: Optional[str] = None


class LoginRequest(BaseModel):
    email: EmailStr
    password: str


class AuthResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    email: str
    role: str
    workspace_id: int


class WorkspaceCreateRequest(BaseModel):
    name: str


class WorkspaceResponse(BaseModel):
    id: int
    name: str
    owner_id: Optional[int] = None


class ApiKeyCreateRequest(BaseModel):
    label: str
    role: Optional[str] = "analyst"


class ApiKeyCreateResponse(BaseModel):
    id: int
    label: Optional[str]
    prefix: str
    raw_key: str
    role: str


class ApiKeyResponse(BaseModel):
    id: int
    label: Optional[str]
    prefix: str
    role: str
    is_active: bool
    created_at: str


# --- Endpoints ---

@router.post("/register", response_model=AuthResponse)
async def register(request: RegisterRequest):
    """Registers a new user and automatically configures a default workspace."""
    async with async_session() as session:
        async with session.begin():
            # Check if user already exists
            stmt = select(User).where(User.email == request.email)
            result = await session.execute(stmt)
            if result.scalar_one_or_none():
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail="Email address is already registered."
                )
                
            # 1. Create a workspace first
            ws_name = request.workspace_name or f"Workspace for {request.email.split('@')[0]}"
            workspace = Workspace(name=ws_name)
            session.add(workspace)
            await session.flush()  # populate workspace.id
            
            # 2. Hash password and create user
            hashed_pwd = get_password_hash(request.password)
            user = User(
                email=request.email,
                password_hash=hashed_pwd,
                role="admin",  # First user registering is admin of this workspace
                workspace_id=workspace.id
            )
            session.add(user)
            await session.flush()  # populate user.id
            
            # 3. Associate workspace owner
            workspace.owner_id = user.id
            
        token = create_access_token(user_id=user.id, role=user.role, workspace_id=workspace.id)
        return AuthResponse(
            access_token=token,
            email=user.email,
            role=user.role,
            workspace_id=workspace.id
        )


@router.post("/login", response_model=AuthResponse)
async def login(request: LoginRequest):
    """Logs in an existing user, returning a JWT access token."""
    async with async_session() as session:
        stmt = select(User).where(User.email == request.email)
        result = await session.execute(stmt)
        user = result.scalar_one_or_none()
        
        if not user or not verify_password(request.password, user.password_hash):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Incorrect email address or password."
            )
            
        token = create_access_token(user_id=user.id, role=user.role, workspace_id=user.workspace_id)
        return AuthResponse(
            access_token=token,
            email=user.email,
            role=user.role,
            workspace_id=user.workspace_id
        )


@router.get("/workspaces", response_model=List[WorkspaceResponse])
async def list_workspaces(current_user: UserContext = Depends(get_current_user_or_key)):
    """Retrieves all workspaces the current user is associated with (admin lists all)."""
    async with async_session() as session:
        if current_user.role == "admin":
            stmt = select(Workspace)
        else:
            stmt = select(Workspace).where(Workspace.id == current_user.workspace_id)
            
        result = await session.execute(stmt)
        workspaces = result.scalars().all()
        return [
            WorkspaceResponse(id=w.id, name=w.name, owner_id=w.owner_id)
            for w in workspaces
        ]


@router.post("/workspaces", response_model=WorkspaceResponse)
async def create_workspace(
    request: WorkspaceCreateRequest,
    current_user: UserContext = Depends(require_role(["admin"]))
):
    """Creates a new workspace."""
    async with async_session() as session:
        async with session.begin():
            workspace = Workspace(name=request.name, owner_id=current_user.user_id)
            session.add(workspace)
            await session.flush()
            
        return WorkspaceResponse(id=workspace.id, name=workspace.name, owner_id=workspace.owner_id)


# --- Developer API Key Endpoints ---

@router.post("/keys", response_model=ApiKeyCreateResponse)
async def create_key(
    request: ApiKeyCreateRequest,
    current_user: UserContext = Depends(require_role(["admin", "analyst"]))
):
    """Generates a developer API Key for the active workspace."""
    if request.role not in ("admin", "analyst", "viewer"):
         raise HTTPException(status_code=400, detail="Invalid API Key role assignment.")
         
    raw_key, prefix, hashed_key = generate_api_key()
    
    async with async_session() as session:
        async with session.begin():
            api_key = ApiKey(
                key_prefix=prefix,
                hashed_key=hashed_key,
                workspace_id=current_user.workspace_id,
                role=request.role,
                label=request.label,
                is_active=True
            )
            session.add(api_key)
            await session.flush()
            
        return ApiKeyCreateResponse(
            id=api_key.id,
            label=api_key.label,
            prefix=api_key.key_prefix,
            raw_key=raw_key,
            role=api_key.role
        )


@router.get("/keys", response_model=List[ApiKeyResponse])
async def list_keys(current_user: UserContext = Depends(get_current_user_or_key)):
    """Lists all active API keys for the current workspace."""
    async with async_session() as session:
        stmt = select(ApiKey).where(ApiKey.workspace_id == current_user.workspace_id)
        result = await session.execute(stmt)
        keys = result.scalars().all()
        return [
            ApiKeyResponse(
                id=k.id,
                label=k.label,
                prefix=k.key_prefix,
                role=k.role,
                is_active=k.is_active,
                created_at=k.created_at.isoformat()
            )
            for k in keys
        ]


@router.delete("/keys/{key_id}")
async def revoke_key(
    key_id: int,
    current_user: UserContext = Depends(require_role(["admin", "analyst"]))
):
    """Revokes / deletes an API Key."""
    async with async_session() as session:
        async with session.begin():
            # Restrict deletion to keys inside current workspace context
            stmt = delete(ApiKey).where(
                ApiKey.id == key_id,
                ApiKey.workspace_id == current_user.workspace_id
            )
            res = await session.execute(stmt)
            if res.rowcount == 0:
                 raise HTTPException(status_code=404, detail="API Key not found in this workspace context.")
                 
        return {"status": "success", "message": "API key has been successfully revoked."}


@router.post("/workspaces/{ws_id}/switch", response_model=AuthResponse)
async def switch_workspace(
    ws_id: int,
    current_user: UserContext = Depends(get_current_user_or_key)
):
    """Switches the user's active workspace and issues a new JWT token."""
    if current_user.is_api_key:
         raise HTTPException(status_code=400, detail="API Keys cannot switch workspaces.")
         
    async with async_session() as session:
        async with session.begin():
            # Check if workspace exists
            stmt = select(Workspace).where(Workspace.id == ws_id)
            result = await session.execute(stmt)
            ws = result.scalar_one_or_none()
            if not ws:
                 raise HTTPException(status_code=404, detail="Workspace not found")
                 
            # Check if user is owner of the workspace, or is admin
            if current_user.role != "admin" and ws.owner_id != current_user.user_id:
                 raise HTTPException(status_code=403, detail="Forbidden. Not a member/owner of this workspace.")
            
            # Update active workspace in user table
            stmt_user = select(User).where(User.id == current_user.user_id)
            res_user = await session.execute(stmt_user)
            user = res_user.scalar_one_or_none()
            
            if not user:
                 raise HTTPException(status_code=404, detail="User not found")
                 
            user.workspace_id = ws_id
            
        token = create_access_token(user_id=user.id, role=user.role, workspace_id=ws_id)
        return AuthResponse(
            access_token=token,
            email=user.email,
            role=user.role,
            workspace_id=ws_id
        )
