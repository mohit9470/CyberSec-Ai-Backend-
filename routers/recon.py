"""
/api/recon — Recon & OSINT endpoints
Wraps: subfinder, amass, whois, nmap
"""

from fastapi import APIRouter, HTTPException, BackgroundTasks, Depends
from pydantic import BaseModel
from typing import Optional
import asyncio, json, uuid
from datetime import datetime

from tools.subfinder import run_subfinder
from tools.amass import run_amass
from tools.whois_lookup import run_whois
from tools.nmap import run_nmap
from utils.security import get_current_user_or_key, UserContext

router = APIRouter()

# In-memory scan store (use Redis in production)
scan_store: dict[str, dict] = {}


class ReconRequest(BaseModel):
    target: str                         # domain or IP
    scan_type: str = "subdomain"        # subdomain | whois | portscan | full
    tools: list[str] = ["subfinder"]    # which tools to run
    options: dict = {}                  # extra options per tool


class ScanStatus(BaseModel):
    scan_id: str
    status: str                         # queued | running | done | error
    result: Optional[dict] = None
    started_at: Optional[str] = None
    completed_at: Optional[str] = None


async def run_scan_background(scan_id: str, request: ReconRequest, workspace_id: int):
    """Run recon tools async and store results."""
    scan_store[scan_id]["status"] = "running"
    scan_store[scan_id]["started_at"] = datetime.utcnow().isoformat()
    results = {}
    start_time = datetime.utcnow()

    try:
        tasks = []

        if request.scan_type in ("subdomain", "full"):
            if "subfinder" in request.tools:
                tasks.append(("subfinder", run_subfinder(request.target)))
            if "amass" in request.tools:
                tasks.append(("amass", run_amass(request.target)))

        if request.scan_type in ("whois", "full"):
            if "whois" in request.tools or "whois" not in request.tools:
                tasks.append(("whois", run_whois(request.target)))

        if request.scan_type in ("portscan", "full"):
            if "nmap" in request.tools:
                tasks.append(("nmap", run_nmap(
                    request.target,
                    ports=request.options.get("ports", "80,443,22,21,8080,8443")
                )))

        # Run all tools concurrently
        tool_results = await asyncio.gather(
            *[coro for _, coro in tasks],
            return_exceptions=True
        )

        for (tool_name, _), result in zip(tasks, tool_results):
            if isinstance(result, Exception):
                results[tool_name] = {"error": str(result)}
            else:
                results[tool_name] = result

        end_time = datetime.utcnow()
        scan_store[scan_id].update({
            "status": "done",
            "result": results,
            "completed_at": end_time.isoformat(),
        })

        # Save to DB history
        from utils.db_manager import save_scan_history
        db_history = await save_scan_history(
            target=request.target,
            scan_type=request.scan_type,
            start_time=start_time,
            end_time=end_time,
            results=results,
            workspace_id=workspace_id
        )
        # Update scan_store to map scan_id to the DB record id for persistence lookup
        scan_store[scan_id]["db_id"] = db_history.id

    except Exception as e:
        end_time = datetime.utcnow()
        scan_store[scan_id].update({
            "status": "error",
            "result": {"error": str(e)},
            "completed_at": end_time.isoformat(),
        })
        from utils.db_manager import save_scan_history
        await save_scan_history(
            target=request.target,
            scan_type=request.scan_type,
            start_time=start_time,
            end_time=end_time,
            results={"error": str(e)},
            workspace_id=workspace_id
        )


@router.post("/recon/start")
async def start_recon(
    request: ReconRequest,
    background_tasks: BackgroundTasks,
    current_user: UserContext = Depends(get_current_user_or_key)
):
    """Start a recon scan. Returns scan_id immediately."""
    scan_id = str(uuid.uuid4())
    scan_store[scan_id] = {
        "scan_id": scan_id,
        "status": "queued",
        "target": request.target,
        "scan_type": request.scan_type,
        "result": None,
        "started_at": None,
        "completed_at": None,
        "workspace_id": current_user.workspace_id,
    }
    background_tasks.add_task(run_scan_background, scan_id, request, current_user.workspace_id)
    return {"scan_id": scan_id, "status": "queued", "message": f"Scan started for {request.target}"}


@router.get("/recon/status/{scan_id}")
async def get_scan_status(
    scan_id: str,
    current_user: UserContext = Depends(get_current_user_or_key)
):
    """Poll scan status and results."""
    if scan_id in scan_store:
        if scan_store[scan_id].get("workspace_id") == current_user.workspace_id:
            return scan_store[scan_id]
        else:
            raise HTTPException(status_code=403, detail="Access denied to scan results")

    # Try finding in database
    from utils.db_manager import async_session
    from models.database import ScanHistory
    from sqlalchemy import select
    
    # Try parsing scan_id as database integer id or checking if scan_store has db_id mapping
    db_id = None
    try:
        db_id = int(scan_id)
    except ValueError:
        # Check if scan_store maps scan_id to db_id
        for s_val in scan_store.values():
            if s_val.get("scan_id") == scan_id and "db_id" in s_val:
                db_id = s_val["db_id"]
                break

    if db_id is not None:
        async with async_session() as session:
            stmt = select(ScanHistory).where(ScanHistory.id == db_id, ScanHistory.workspace_id == current_user.workspace_id)
            result = await session.execute(stmt)
            s = result.scalar_one_or_none()
            if s:
                return {
                    "scan_id": scan_id,
                    "status": "done",
                    "target": s.target,
                    "scan_type": s.scan_type,
                    "result": s.results,
                    "started_at": s.start_time.isoformat(),
                    "completed_at": s.end_time.isoformat()
                }

    raise HTTPException(status_code=404, detail="Scan not found")


@router.get("/recon/export/{scan_id}")
async def export_scan_json(
    scan_id: str,
    current_user: UserContext = Depends(get_current_user_or_key)
):
    """Export scan results as JSON report."""
    scan = None
    if scan_id in scan_store:
        if scan_store[scan_id].get("workspace_id") == current_user.workspace_id:
            scan = scan_store[scan_id]
        else:
            raise HTTPException(status_code=403, detail="Access denied to scan results")
    else:
        # Try finding in database
        from utils.db_manager import async_session
        from models.database import ScanHistory
        from sqlalchemy import select
        
        db_id = None
        try:
            db_id = int(scan_id)
        except ValueError:
            for s_val in scan_store.values():
                if s_val.get("scan_id") == scan_id and "db_id" in s_val:
                    db_id = s_val["db_id"]
                    break
        
        if db_id is not None:
            async with async_session() as session:
                stmt = select(ScanHistory).where(ScanHistory.id == db_id, ScanHistory.workspace_id == current_user.workspace_id)
                result = await session.execute(stmt)
                s = result.scalar_one_or_none()
                if s:
                    scan = {
                        "scan_id": scan_id,
                        "status": "done",
                        "target": s.target,
                        "scan_type": s.scan_type,
                        "result": s.results,
                        "started_at": s.start_time.isoformat(),
                        "completed_at": s.end_time.isoformat()
                    }

    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found")
    if scan["status"] != "done":
        raise HTTPException(status_code=400, detail=f"Scan not complete. Status: {scan['status']}")

    report = {
        "report_id": scan_id,
        "generated_at": datetime.utcnow().isoformat(),
        "target": scan.get("target"),
        "scan_type": scan.get("scan_type"),
        "started_at": scan.get("started_at"),
        "completed_at": scan.get("completed_at"),
        "results": scan.get("result", {}),
        "summary": _build_summary(scan.get("result", {})),
    }
    return report


def _build_summary(results: dict) -> dict:
    summary = {}
    if not results:
        return summary
    if "subfinder" in results:
        subs = results["subfinder"].get("subdomains", []) if isinstance(results["subfinder"], dict) else []
        summary["subdomains_found"] = len(subs)
    if "nmap" in results:
        ports = results["nmap"].get("open_ports", []) if isinstance(results["nmap"], dict) else []
        summary["open_ports"] = len(ports)
    if "whois" in results:
        summary["whois_available"] = "error" not in results["whois"] if isinstance(results["whois"], dict) else False
    return summary


@router.get("/recon/history")
async def get_scan_history(current_user: UserContext = Depends(get_current_user_or_key)):
    """List all scans from database (last 50)."""
    from utils.db_manager import async_session
    from models.database import ScanHistory
    from sqlalchemy import select

    scans_list = []
    async with async_session() as session:
        stmt = select(ScanHistory).where(ScanHistory.workspace_id == current_user.workspace_id).order_by(ScanHistory.start_time.desc()).limit(50)
        result = await session.execute(stmt)
        db_scans = result.scalars().all()
        for s in db_scans:
            scans_list.append({
                "scan_id": str(s.id),
                "status": "done",
                "target": s.target,
                "scan_type": s.scan_type,
                "result": s.results,
                "started_at": s.start_time.isoformat(),
                "completed_at": s.end_time.isoformat()
            })

    # Merge active in-memory scans
    for s_id, s in scan_store.items():
        if s.get("workspace_id") == current_user.workspace_id and s["status"] in ("queued", "running"):
            scans_list.insert(0, s)

    return {"scans": scans_list, "total": len(scans_list)}


@router.get("/targets")
async def list_targets(current_user: UserContext = Depends(get_current_user_or_key)):
    """List all targets and their aggregated intelligence profiles."""
    from utils.db_manager import get_all_target_profiles
    profiles = await get_all_target_profiles(workspace_id=current_user.workspace_id)
    return {
        "targets": [
            {
                "target": p.target,
                "subdomains": p.subdomains,
                "open_ports": p.open_ports,
                "vulnerabilities": p.vulnerabilities,
                "whois_info": p.whois_info,
                "last_scanned_at": p.last_scanned_at.isoformat() if p.last_scanned_at else None
            }
            for p in profiles
        ]
    }
