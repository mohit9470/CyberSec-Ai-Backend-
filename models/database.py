from datetime import datetime
import json
from sqlalchemy import Column, Integer, String, DateTime, JSON, Text, TypeDecorator, Boolean
from sqlalchemy.orm import declarative_base

Base = declarative_base()

class VectorType(TypeDecorator):
    """
    Custom SQLAlchemy type to support 1536-dimensional float vectors.
    Uses native pgvector (Vector(1536)) if on PostgreSQL.
    Falls back to a JSON-serialized Text field if on SQLite.
    """
    impl = Text
    cache_ok = True
    
    def load_dialect_impl(self, dialect):
        if dialect.name == 'postgresql':
            try:
                from pgvector.sqlalchemy import Vector
                return dialect.type_descriptor(Vector(1536))
            except ImportError:
                # Custom UserDefinedType for postgresql vector if pgvector is not python-installed
                from sqlalchemy.types import UserDefinedType
                class PGVector(UserDefinedType):
                    def get_col_spec(self, **kw):
                        return "vector(1536)"
                return dialect.type_descriptor(PGVector())
        else:
            return dialect.type_descriptor(Text())
            
    def process_bind_param(self, value, dialect):
        if value is None:
            return None
        if dialect.name == 'postgresql':
            try:
                # If pgvector library is available, it accepts lists/tuples.
                import pgvector.sqlalchemy
                return value
            except ImportError:
                # Fallback format for postgres copy/insert as string
                return "[" + ",".join(map(str, value)) + "]"
        else:
            return json.dumps(value)
            
    def process_result_value(self, value, dialect):
        if value is None:
            return None
        if dialect.name == 'postgresql':
            if isinstance(value, str):
                return [float(x) for x in value.strip('[]').split(',') if x]
            # If pgvector returned as list or memoryview
            if hasattr(value, 'tolist'):
                return value.tolist()
            return list(value)
        else:
            try:
                return json.loads(value)
            except Exception:
                return []

class ScanHistory(Base):
    __tablename__ = 'scan_history'
    
    id = Column(Integer, primary_key=True, autoincrement=True)
    workspace_id = Column(Integer, nullable=True, index=True)
    target = Column(String, nullable=False, index=True)
    scan_type = Column(String, nullable=False)
    start_time = Column(DateTime, default=datetime.utcnow)
    end_time = Column(DateTime, default=datetime.utcnow)
    results = Column(JSON, nullable=True)

class TargetProfile(Base):
    __tablename__ = 'target_profiles'
    
    target = Column(String, primary_key=True)
    workspace_id = Column(Integer, primary_key=True, default=1)
    subdomains = Column(JSON, default=list)
    open_ports = Column(JSON, default=list)
    vulnerabilities = Column(JSON, default=list)
    whois_info = Column(JSON, default=dict)
    last_scanned_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)

class ChatMessage(Base):
    __tablename__ = 'chat_messages'
    
    id = Column(Integer, primary_key=True, autoincrement=True)
    session_id = Column(String, nullable=False, index=True)
    workspace_id = Column(Integer, nullable=True, index=True)
    role = Column(String, nullable=False)
    content = Column(Text, nullable=False)
    timestamp = Column(DateTime, default=datetime.utcnow)

class ScanEmbedding(Base):
    __tablename__ = 'scan_embeddings'
    
    id = Column(Integer, primary_key=True, autoincrement=True)
    workspace_id = Column(Integer, nullable=True, index=True)
    target = Column(String, nullable=False, index=True)
    chunk_text = Column(Text, nullable=False)
    embedding = Column(VectorType, nullable=False)

class ScanSchedule(Base):
    __tablename__ = 'scan_schedules'
    
    id = Column(Integer, primary_key=True, autoincrement=True)
    workspace_id = Column(Integer, nullable=True, index=True)
    target = Column(String, nullable=False, index=True)
    scan_type = Column(String, nullable=False)
    frequency = Column(String, nullable=False)  # 'daily' | 'weekly'
    is_active = Column(Boolean, default=True)
    created_at = Column(DateTime, default=datetime.utcnow)
    last_run_at = Column(DateTime, nullable=True)

class BugSubmission(Base):
    __tablename__ = 'bug_submissions'
    
    id = Column(Integer, primary_key=True, autoincrement=True)
    workspace_id = Column(Integer, nullable=True, index=True)
    program_name = Column(String, nullable=False)
    target = Column(String, nullable=False, index=True)
    title = Column(String, nullable=False)
    severity = Column(String, nullable=False)  # 'critical' | 'high' | 'medium' | 'low'
    cvss_score = Column(String, nullable=True)
    cvss_vector = Column(String, nullable=True)
    status = Column(String, nullable=False, default='draft')  # 'draft'|'submitted'|'triaged'|'bounty_paid'|'resolved'|'duplicate'|'informative'|'na'
    bounty_amount = Column(Integer, nullable=True, default=0)
    report_markdown = Column(Text, nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)


# --- New Multi-Tenant Tables ---

class Workspace(Base):
    __tablename__ = 'workspaces'
    
    id = Column(Integer, primary_key=True, autoincrement=True)
    name = Column(String, nullable=False)
    owner_id = Column(Integer, nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow)


class User(Base):
    __tablename__ = 'users'
    
    id = Column(Integer, primary_key=True, autoincrement=True)
    email = Column(String, nullable=False, unique=True, index=True)
    password_hash = Column(String, nullable=False)
    role = Column(String, nullable=False, default='analyst') # 'admin' | 'analyst' | 'viewer'
    workspace_id = Column(Integer, nullable=True) # current active workspace
    created_at = Column(DateTime, default=datetime.utcnow)


class ApiKey(Base):
    __tablename__ = 'api_keys'
    
    id = Column(Integer, primary_key=True, autoincrement=True)
    key_prefix = Column(String, nullable=False, index=True)
    hashed_key = Column(String, nullable=False)
    workspace_id = Column(Integer, nullable=False)
    role = Column(String, nullable=False, default='analyst')
    label = Column(String, nullable=True)
    is_active = Column(Boolean, default=True)
    created_at = Column(DateTime, default=datetime.utcnow)


