import os
import json
from datetime import datetime
from typing import List, Dict, Any, Optional, Tuple
from sqlalchemy import select, text, update
from sqlalchemy.ext.asyncio import create_async_engine, AsyncSession, async_sessionmaker

from models.database import Base, ScanHistory, TargetProfile, ChatMessage, ScanEmbedding, ScanSchedule, BugSubmission

DATABASE_URL = os.environ.get("DATABASE_URL", "sqlite+aiosqlite:///cybersec.db")

# Automatically format standard sqlite to aiosqlite for async compatibility
if DATABASE_URL.startswith("sqlite://") and not DATABASE_URL.startswith("sqlite+aiosqlite://"):
    DATABASE_URL = DATABASE_URL.replace("sqlite://", "sqlite+aiosqlite://")

# Create engine and sessionmaker
engine = create_async_engine(DATABASE_URL, echo=False)
async_session = async_sessionmaker(engine, expire_on_commit=False, class_=AsyncSession)

async def init_db():
    """Initializes the database, creating the vector extension if Postgres, and setting up tables."""
    async with engine.begin() as conn:
        if conn.dialect.name == "postgresql":
            # Enable vector extension for pgvector
            await conn.execute(text("CREATE EXTENSION IF NOT EXISTS vector;"))
        # Create all tables defined in Base
        await conn.run_sync(Base.metadata.create_all)

async def get_db_session():
    """Dependency provider for DB sessions."""
    async with async_session() as session:
        try:
            yield session
        finally:
            await session.close()

# --- Scan History CRUD ---

async def save_scan_history(target: str, scan_type: str, start_time: datetime, end_time: datetime, results: Any, workspace_id: int = 1) -> ScanHistory:
    """Saves a scan's metadata and outputs to history."""
    async with async_session() as session:
        async with session.begin():
            history = ScanHistory(
                workspace_id=workspace_id,
                target=target,
                scan_type=scan_type,
                start_time=start_time,
                end_time=end_time,
                results=results
            )
            session.add(history)
            await session.flush()
            # Also ensure profile exists or is updated
            await update_target_profile_from_scan(session, target, scan_type, results, workspace_id)
            await session.commit()
            return history

async def get_scan_histories(target: str, workspace_id: int = 1) -> List[ScanHistory]:
    """Retrieves all scan history for a target."""
    async with async_session() as session:
        stmt = select(ScanHistory).where(ScanHistory.target == target, ScanHistory.workspace_id == workspace_id).order_by(ScanHistory.start_time.desc())
        result = await session.execute(stmt)
        return list(result.scalars().all())

# --- Target Profile CRUD & Auto-aggregation ---

async def get_target_profile(target: str, workspace_id: int = 1) -> Optional[TargetProfile]:
    """Retrieves the aggregated profile for a target."""
    async with async_session() as session:
        stmt = select(TargetProfile).where(TargetProfile.target == target, TargetProfile.workspace_id == workspace_id)
        result = await session.execute(stmt)
        return result.scalar_one_or_none()

async def get_all_target_profiles(workspace_id: int = 1) -> List[TargetProfile]:
    """Retrieves all target profiles."""
    async with async_session() as session:
        stmt = select(TargetProfile).where(TargetProfile.workspace_id == workspace_id).order_by(TargetProfile.last_scanned_at.desc())
        result = await session.execute(stmt)
        return list(result.scalars().all())

async def update_target_profile(target: str, subdomains: List[str] = None, open_ports: List[int] = None, vulnerabilities: List[Dict[str, Any]] = None, whois_info: Dict[str, Any] = None, workspace_id: int = 1):
    """Directly updates or creates a TargetProfile, deduplicating subdomains, ports, and vulns."""
    async with async_session() as session:
        async with session.begin():
            stmt = select(TargetProfile).where(TargetProfile.target == target, TargetProfile.workspace_id == workspace_id)
            result = await session.execute(stmt)
            profile = result.scalar_one_or_none()
            
            if not profile:
                profile = TargetProfile(
                    target=target,
                    workspace_id=workspace_id,
                    subdomains=subdomains or [],
                    open_ports=open_ports or [],
                    vulnerabilities=vulnerabilities or [],
                    whois_info=whois_info or {}
                )
                session.add(profile)
            else:
                if subdomains:
                    profile.subdomains = list(set((profile.subdomains or []) + subdomains))
                if open_ports:
                    profile.open_ports = list(set((profile.open_ports or []) + open_ports))
                if vulnerabilities:
                    merged = (profile.vulnerabilities or []) + vulnerabilities
                    seen = set()
                    deduped = []
                    for v in merged:
                        v_str = json.dumps(v, sort_keys=True)
                        if v_str not in seen:
                            seen.add(v_str)
                            deduped.append(v)
                    profile.vulnerabilities = deduped
                if whois_info:
                    existing = dict(profile.whois_info or {})
                    existing.update(whois_info)
                    profile.whois_info = existing
                profile.last_scanned_at = datetime.utcnow()
            await session.commit()

async def update_target_profile_from_scan(session: AsyncSession, target: str, scan_type: str, results: Any, workspace_id: int = 1):
    """Helper to parse raw tool outputs and update a target profile automatically."""
    stmt = select(TargetProfile).where(TargetProfile.target == target, TargetProfile.workspace_id == workspace_id)
    result = await session.execute(stmt)
    profile = result.scalar_one_or_none()
    
    if not profile:
        profile = TargetProfile(target=target, workspace_id=workspace_id, subdomains=[], open_ports=[], vulnerabilities=[], whois_info={})
        session.add(profile)
        
    profile.last_scanned_at = datetime.utcnow()
    
    if not results:
        return
        
    # Parser logic based on scan types
    subdomains = []
    open_ports = []
    vulnerabilities = []
    whois_info = {}

    def parse_tool_data(tool_name: str, tool_res: Any):
        if not tool_res:
            return
            
        if tool_name == "subfinder":
            if isinstance(tool_res, dict):
                subs = tool_res.get("subdomains", [])
                if isinstance(subs, list):
                    subdomains.extend(subs)
                
        elif tool_name == "amass":
            if isinstance(tool_res, dict):
                subs = tool_res.get("subdomains", [])
                if isinstance(subs, list):
                    subdomains.extend(subs)

        elif tool_name == "nmap":
            if isinstance(tool_res, dict):
                ports = tool_res.get("open_ports", [])
                if isinstance(ports, list):
                    open_ports.extend(ports)

        elif tool_name == "whois":
            if isinstance(tool_res, dict):
                for key in ["registrar", "org", "emails", "creation_date", "expiration_date", "country"]:
                    if key in tool_res:
                        whois_info[key] = tool_res[key]

        elif tool_name == "shodan":
            if isinstance(tool_res, dict):
                shodan_data = tool_res.get("results", {}) if "results" in tool_res else tool_res
                if isinstance(shodan_data, dict):
                    ports = shodan_data.get("ports", [])
                    if isinstance(ports, list):
                        open_ports.extend(ports)
                    hostnames = shodan_data.get("hostnames", [])
                    if isinstance(hostnames, list):
                        subdomains.extend(hostnames)
                    for key in ["org", "isp", "asn", "country_name"]:
                        if key in shodan_data:
                            whois_info[key] = shodan_data[key]
                for key in ["org", "isp", "asn", "country_name", "hostnames", "ports"]:
                    if key in tool_res:
                        if key == "ports" and isinstance(tool_res[key], list):
                            open_ports.extend(tool_res[key])
                        elif key == "hostnames" and isinstance(tool_res[key], list):
                            subdomains.extend(tool_res[key])
                        elif key not in ("ports", "hostnames"):
                            whois_info[key] = tool_res[key]

        elif tool_name == "katana":
            if isinstance(tool_res, dict):
                urls = tool_res.get("crawled_urls", [])
                from urllib.parse import urlparse
                for url in urls:
                    try:
                        parsed = urlparse(url)
                        if parsed.hostname and parsed.hostname != target:
                            subdomains.append(parsed.hostname)
                    except Exception:
                        pass

        elif tool_name == "ffuf":
            if isinstance(tool_res, dict):
                results_list = tool_res.get("results", [])
                if isinstance(results_list, list):
                    for r in results_list:
                        if isinstance(r, dict):
                            path = r.get("url", "")
                            status = r.get("status", 0)
                            if status in [200, 301, 403]:
                                path_lower = path.lower()
                                if any(x in path_lower for x in ["admin", "config", "backup", "db", "env", ".git", "wp-"]):
                                    vulnerabilities.append({
                                        "type": "Sensitive Directory Discovered",
                                        "details": f"Path: {path} (Status: {status})",
                                        "source": "ffuf"
                                    })

        elif tool_name in ("nuclei", "vuln"):
            findings = []
            if isinstance(tool_res, dict):
                findings = tool_res.get("findings", [])
            elif isinstance(tool_res, list):
                findings = tool_res
            if not isinstance(findings, list):
                findings = []
            for f in findings:
                if isinstance(f, dict):
                    info = f.get("info", {})
                    vulnerabilities.append({
                        "type": f.get("template-id", "nuclei-finding"),
                        "severity": info.get("severity", "medium") if isinstance(info, dict) else "medium",
                        "details": f.get("matched-at", "") or (info.get("description", "") if isinstance(info, dict) else ""),
                        "source": "nuclei"
                    })

        elif tool_name == "linkfinder":
            if isinstance(tool_res, dict):
                endpoints = tool_res.get("endpoints", [])
                from urllib.parse import urlparse
                for ep in endpoints:
                    if ep.startswith("http://") or ep.startswith("https://") or ep.startswith("//"):
                        if ep.startswith("//"):
                            ep = "http:" + ep
                        try:
                            parsed = urlparse(ep)
                            if parsed.hostname and parsed.hostname != target:
                                subdomains.append(parsed.hostname)
                        except Exception:
                            pass

        elif tool_name == "sqlmap":
            if isinstance(tool_res, dict):
                vulns_list = tool_res.get("vulnerabilities", [])
                if isinstance(vulns_list, list):
                    for v in vulns_list:
                        if isinstance(v, dict):
                            vulnerabilities.append({
                                "type": v.get("type", "SQL Injection"),
                                "severity": v.get("severity", "critical"),
                                "details": v.get("details", ""),
                                "source": "sqlmap"
                            })

        elif tool_name == "dnsx":
            if isinstance(tool_res, dict):
                records = tool_res.get("records", {})
                if isinstance(records, dict):
                    for rtype, vals in records.items():
                        if vals:
                            whois_info[f"dns_record_{rtype}"] = vals
                            if rtype in ["CNAME", "MX", "NS"]:
                                for val in vals:
                                    val_cleaned = val.strip().lower()
                                    if rtype == "MX" and " " in val_cleaned:
                                        val_cleaned = val_cleaned.split(" ", 1)[-1]
                                    if val_cleaned.endswith(f".{target}") or val_cleaned == target:
                                        subdomains.append(val_cleaned)

        elif tool_name in ("crtsh", "crt_sh_lookup"):
            if isinstance(tool_res, dict):
                subs = tool_res.get("subdomains", [])
                if isinstance(subs, list):
                    subdomains.extend(subs)

        elif tool_name in ("google_dork", "google_dork_search"):
            if isinstance(tool_res, dict):
                urls_list = tool_res.get("urls", [])
                dtype = tool_res.get("dork_type", "dork")
                query = tool_res.get("query", "")
                if isinstance(urls_list, list):
                    for url in urls_list:
                        vulnerabilities.append({
                            "type": "Exposed Sensitive File/Directory",
                            "severity": "high" if dtype == "exposed_env" else "medium",
                            "details": f"Discovered via Dork '{dtype}' (Query: {query}) -> {url}",
                            "source": "google_dork"
                        })

        elif tool_name in ("nvd_lookup", "cve_lookup"):
            if isinstance(tool_res, dict):
                for cve in tool_res.get("cves", []):
                    cve_id = cve.get("cve_id", "")
                    score = cve.get("cvss_score")
                    severity = (cve.get("cvss_severity") or "medium").lower()
                    desc = cve.get("description", "")[:200]
                    vulnerabilities.append({
                        "type": f"CVE: {cve_id}",
                        "severity": severity if severity in ["critical", "high", "medium", "low"] else "medium",
                        "details": f"CVSS {score} — {desc}",
                        "source": "nvd"
                    })

        elif tool_name in ("xss_scan",):
            if isinstance(tool_res, dict):
                for f in tool_res.get("findings", []):
                    vulnerabilities.append({
                        "type": f"XSS: {f.get('name', 'Cross-Site Scripting')}",
                        "severity": f.get("severity", "medium"),
                        "details": f"Matched at: {f.get('matched_at', '')}",
                        "source": "xss_scan"
                    })

        elif tool_name in ("subdomain_takeover", "subdomain_takeover_check"):
            if isinstance(tool_res, dict):
                for v in tool_res.get("vulnerable", []):
                    sub = v.get("subdomain") or v.get("matched_at", "")
                    service = v.get("service", v.get("name", "cloud service"))
                    if sub:
                        subdomains.append(sub)
                    vulnerabilities.append({
                        "type": "Subdomain Takeover",
                        "severity": "critical",
                        "details": f"{sub} -> unclaimed {service} resource",
                        "source": "subdomain_takeover"
                    })

        elif tool_name in ("ssl_scan", "ssl_tls_analysis"):
            if isinstance(tool_res, dict):
                for issue in tool_res.get("issues", []):
                    vulnerabilities.append({
                        "type": f"SSL/TLS: {issue.get('type', 'SSL Issue')}",
                        "severity": issue.get("severity", "medium"),
                        "details": issue.get("detail", ""),
                        "source": "ssl_scan"
                    })
                ssl_info_data = tool_res.get("ssl_info", {})
                if ssl_info_data:
                    whois_info["ssl_grade"] = tool_res.get("grade", "N/A")
                    whois_info["ssl_protocol"] = ssl_info_data.get("protocol_version")
                    whois_info["ssl_cert_expiry"] = ssl_info_data.get("cert_expiry")
                    whois_info["ssl_issuer"] = ssl_info_data.get("cert_issuer")

        elif tool_name in ("api_security", "api_security_test"):
            if isinstance(tool_res, dict):
                for ep in tool_res.get("discovered_endpoints", []):
                    sev = ep.get("severity", "info")
                    if sev in ["critical", "high", "medium"]:
                        vulnerabilities.append({
                            "type": f"API Exposure: {ep.get('endpoint', '')}",
                            "severity": sev,
                            "details": f"[{ep.get('status_code')}] {ep.get('url', '')} — {ep.get('body_preview', '')[:80]}",
                            "source": "api_security"
                        })
                for f in tool_res.get("nuclei_findings", []):
                    vulnerabilities.append({
                        "type": f"API: {f.get('name', 'API Security Issue')}",
                        "severity": f.get("severity", "medium"),
                        "details": f.get("matched_at", ""),
                        "source": "api_security"
                    })

    # Execute parser
    known_tools = [
        "subfinder", "amass", "nmap", "whois", "shodan", "katana", "ffuf",
        "nuclei", "vuln", "linkfinder", "sqlmap", "dnsx", "crtsh", "crt_sh_lookup",
        "google_dork", "google_dork_search", "nvd_lookup", "cve_lookup",
        "xss_scan", "subdomain_takeover", "subdomain_takeover_check",
        "ssl_scan", "ssl_tls_analysis", "api_security", "api_security_test",
    ]
    
    # 1. If it's a dict containing individual tool results
    parsed_any = False
    if isinstance(results, dict):
        for tool in known_tools:
            if tool in results:
                parse_tool_data(tool, results[tool])
                parsed_any = True
                
    # 2. Otherwise/Fallback: Parse the whole results object as the scan_type tool
    if not parsed_any:
        parse_tool_data(scan_type, results)

    # Now apply the gathered findings to the profile
    if subdomains:
        profile.subdomains = list(set((profile.subdomains or []) + subdomains))
    if open_ports:
        profile.open_ports = list(set((profile.open_ports or []) + [int(p) for p in open_ports]))
    if whois_info:
        existing = dict(profile.whois_info or {})
        existing.update(whois_info)
        profile.whois_info = existing
    if vulnerabilities:
        merged = (profile.vulnerabilities or []) + vulnerabilities
        seen = set()
        deduped = []
        for v in merged:
            v_str = json.dumps(v, sort_keys=True)
            if v_str not in seen:
                seen.add(v_str)
                deduped.append(v)
        profile.vulnerabilities = deduped

# --- Chat History CRUD ---

async def save_chat_message(session_id: str, role: str, content: str, workspace_id: int = 1) -> ChatMessage:
    """Saves a single chat message turn to DB."""
    async with async_session() as session:
        async with session.begin():
            msg = ChatMessage(
                session_id=session_id,
                workspace_id=workspace_id,
                role=role,
                content=content
            )
            session.add(msg)
            await session.commit()
            return msg

async def get_chat_history(session_id: str, workspace_id: int = 1, limit: int = 50) -> List[ChatMessage]:
    """Retrieves conversation history for a given session."""
    async with async_session() as session:
        stmt = select(ChatMessage).where(ChatMessage.session_id == session_id, ChatMessage.workspace_id == workspace_id).order_by(ChatMessage.timestamp.asc()).limit(limit)
        result = await session.execute(stmt)
        return list(result.scalars().all())

# --- Vector Embedding CRUD & Search ---

async def save_scan_embedding(target: str, chunk_text: str, embedding: List[float], workspace_id: int = 1):
    """Saves a text chunk and its generated embedding vector."""
    async with async_session() as session:
        async with session.begin():
            item = ScanEmbedding(
                target=target,
                workspace_id=workspace_id,
                chunk_text=chunk_text,
                embedding=embedding
            )
            session.add(item)
            await session.commit()

def cosine_similarity(v1: List[float], v2: List[float]) -> float:
    """Calculates cosine similarity between two float vectors."""
    if not v1 or not v2 or len(v1) != len(v2):
        return 0.0
    dot_prod = sum(x * y for x, y in zip(v1, v2))
    norm1 = sum(x * x for x in v1) ** 0.5
    norm2 = sum(x * x for x in v2) ** 0.5
    if norm1 > 0 and norm2 > 0:
        return dot_prod / (norm1 * norm2)
    return 0.0

async def search_similar_embeddings(query_embedding: List[float], target: str = None, workspace_id: int = 1, limit: int = 5) -> List[Tuple[str, str, float]]:
    """
    Performs vector similarity search.
    On PostgreSQL: Runs native pgvector L2/cosine distance queries.
    On SQLite: Fetches target records and performs standard Python cosine similarity sorting.
    Returns: List of tuples (target, chunk_text, similarity_score).
    """
    async with async_session() as session:
        if engine.dialect.name == "postgresql":
            # pgvector distance operator <=> is cosine distance. Cosine Similarity is 1 - Cosine Distance.
            stmt = text("""
                SELECT target, chunk_text, (1.0 - (embedding <=> :embedding::vector)) as similarity
                FROM scan_embeddings
                WHERE (:target IS NULL OR target = :target)
                  AND (workspace_id = :workspace_id)
                ORDER BY embedding <=> :embedding::vector
                LIMIT :limit
            """)
            # pgvector accepts vector values formatted as string "[v1, v2, ...]"
            result = await session.execute(stmt, {
                "embedding": "[" + ",".join(map(str, query_embedding)) + "]",
                "target": target,
                "workspace_id": workspace_id,
                "limit": limit
            })
            similar_items = []
            for row in result:
                similar_items.append((row[0], row[1], float(row[2] if row[2] is not None else 0.0)))
            return similar_items
        else:
            # SQLite fallback path
            stmt = select(ScanEmbedding).where(ScanEmbedding.workspace_id == workspace_id)
            if target:
                stmt = stmt.where(ScanEmbedding.target == target)
            result = await session.execute(stmt)
            embeddings = result.scalars().all()
            
            scored = []
            for emb in embeddings:
                # emb.embedding is deserialized from JSON to list[float] by our VectorType decorator
                sim = cosine_similarity(query_embedding, emb.embedding)
                scored.append((emb.target, emb.chunk_text, sim))
            
            scored.sort(key=lambda x: x[2], reverse=True)
            return scored[:limit]

# --- Scan Schedules CRUD ---

async def save_scan_schedule(target: str, scan_type: str, frequency: str, workspace_id: int = 1) -> ScanSchedule:
    """Creates a new scan schedule or updates an existing one for a target/type."""
    async with async_session() as session:
        async with session.begin():
            stmt = select(ScanSchedule).where(ScanSchedule.target == target, ScanSchedule.scan_type == scan_type, ScanSchedule.workspace_id == workspace_id)
            result = await session.execute(stmt)
            schedule = result.scalar_one_or_none()
            
            if not schedule:
                schedule = ScanSchedule(
                    target=target,
                    scan_type=scan_type,
                    frequency=frequency,
                    workspace_id=workspace_id,
                    is_active=True
                )
                session.add(schedule)
            else:
                schedule.frequency = frequency
                schedule.is_active = True
                
            await session.commit()
            return schedule

async def get_scan_schedules(workspace_id: int = 1) -> List[ScanSchedule]:
    """Retrieves all scan schedules."""
    async with async_session() as session:
        stmt = select(ScanSchedule).where(ScanSchedule.workspace_id == workspace_id).order_by(ScanSchedule.created_at.desc())
        result = await session.execute(stmt)
        return list(result.scalars().all())

async def get_active_scan_schedules(workspace_id: Optional[int] = None) -> List[ScanSchedule]:
    """Retrieves all active scan schedules."""
    async with async_session() as session:
        stmt = select(ScanSchedule).where(ScanSchedule.is_active == True)
        if workspace_id is not None:
             stmt = stmt.where(ScanSchedule.workspace_id == workspace_id)
        result = await session.execute(stmt)
        return list(result.scalars().all())

async def delete_scan_schedule(schedule_id: int, workspace_id: int = 1) -> bool:
    """Deletes/Removes a scan schedule by ID."""
    async with async_session() as session:
        async with session.begin():
            stmt = select(ScanSchedule).where(ScanSchedule.id == schedule_id, ScanSchedule.workspace_id == workspace_id)
            result = await session.execute(stmt)
            schedule = result.scalar_one_or_none()
            if schedule:
                await session.delete(schedule)
                await session.commit()
                return True
            return False

async def update_schedule_last_run(schedule_id: int):
    """Updates the last_run_at timestamp for a schedule."""
    async with async_session() as session:
        async with session.begin():
            stmt = select(ScanSchedule).where(ScanSchedule.id == schedule_id)
            result = await session.execute(stmt)
            schedule = result.scalar_one_or_none()
            if schedule:
                schedule.last_run_at = datetime.utcnow()
                await session.commit()

# --- Bug Submissions CRUD ---

async def save_bug_submission(
    program_name: str,
    target: str,
    title: str,
    severity: str,
    cvss_score: str = None,
    cvss_vector: str = None,
    report_markdown: str = None,
    bounty_amount: int = 0,
    workspace_id: int = 1
) -> BugSubmission:
    """Saves a new bug submission to the database."""
    async with async_session() as session:
        async with session.begin():
            submission = BugSubmission(
                program_name=program_name,
                target=target,
                title=title,
                severity=severity,
                cvss_score=cvss_score,
                cvss_vector=cvss_vector,
                report_markdown=report_markdown,
                bounty_amount=bounty_amount,
                workspace_id=workspace_id,
                status='draft'
            )
            session.add(submission)
            await session.flush()
            await session.commit()
            return submission

async def get_bug_submissions(workspace_id: int = 1) -> List[BugSubmission]:
    """Retrieves all bug submissions from database."""
    async with async_session() as session:
        stmt = select(BugSubmission).where(BugSubmission.workspace_id == workspace_id).order_by(BugSubmission.created_at.desc())
        result = await session.execute(stmt)
        return list(result.scalars().all())

async def update_submission_status(submission_id: int, status: str, bounty_amount: int = 0, workspace_id: int = 1) -> bool:
    """Updates the status and optional bounty reward for a bug submission."""
    async with async_session() as session:
        async with session.begin():
            stmt = select(BugSubmission).where(BugSubmission.id == submission_id, BugSubmission.workspace_id == workspace_id)
            result = await session.execute(stmt)
            sub = result.scalar_one_or_none()
            if sub:
                sub.status = status
                if bounty_amount > 0:
                    sub.bounty_amount = bounty_amount
                sub.updated_at = datetime.utcnow()
                await session.commit()
                return True
            return False

async def delete_bug_submission(submission_id: int, workspace_id: int = 1) -> bool:
    """Deletes a bug submission by ID."""
    async with async_session() as session:
        async with session.begin():
            stmt = select(BugSubmission).where(BugSubmission.id == submission_id, BugSubmission.workspace_id == workspace_id)
            result = await session.execute(stmt)
            sub = result.scalar_one_or_none()
            if sub:
                await session.delete(sub)
                await session.commit()
                return True
            return False


