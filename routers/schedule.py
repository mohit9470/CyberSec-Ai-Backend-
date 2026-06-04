from fastapi import APIRouter, HTTPException, Response, Depends
from pydantic import BaseModel
from typing import List, Optional
from datetime import datetime

from utils.db_manager import (
    save_scan_schedule,
    get_scan_schedules,
    delete_scan_schedule
)
from utils.scheduler import add_schedule_job, remove_schedule_job
from utils.report_generator import generate_markdown_report, generate_ai_pentest_narrative
from utils.security import get_current_user_or_key, UserContext

router = APIRouter()

class ScheduleRequest(BaseModel):
    target: str
    scan_type: str                  # subdomain | whois | portscan | full | nuclei
    frequency: str                  # daily | weekly | test_1min

class ScheduleResponse(BaseModel):
    id: int
    target: str
    scan_type: str
    frequency: str
    is_active: bool
    created_at: str
    last_run_at: Optional[str] = None

@router.post("/schedule", response_model=ScheduleResponse)
async def create_schedule(
    request: ScheduleRequest,
    current_user: UserContext = Depends(get_current_user_or_key)
):
    """Creates a new automated scanning schedule or updates an existing one."""
    if request.frequency not in ("daily", "weekly", "test_1min"):
        raise HTTPException(status_code=400, detail="Invalid frequency. Must be 'daily', 'weekly', or 'test_1min'")
        
    try:
        # Save to DB
        schedule = await save_scan_schedule(
            target=request.target,
            scan_type=request.scan_type,
            frequency=request.frequency,
            workspace_id=current_user.workspace_id
        )
        # Register in active APScheduler
        add_schedule_job(schedule)
        
        return ScheduleResponse(
            id=schedule.id,
            target=schedule.target,
            scan_type=schedule.scan_type,
            frequency=schedule.frequency,
            is_active=schedule.is_active,
            created_at=schedule.created_at.isoformat(),
            last_run_at=schedule.last_run_at.isoformat() if schedule.last_run_at else None
        )
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Failed to create schedule: {str(e)}")

@router.get("/schedule")
async def list_schedules(current_user: UserContext = Depends(get_current_user_or_key)):
    """Lists all configured scan schedules."""
    try:
        schedules = await get_scan_schedules(workspace_id=current_user.workspace_id)
        return {
            "schedules": [
                {
                    "id": s.id,
                    "target": s.target,
                    "scan_type": s.scan_type,
                    "frequency": s.frequency,
                    "is_active": s.is_active,
                    "created_at": s.created_at.isoformat(),
                    "last_run_at": s.last_run_at.isoformat() if s.last_run_at else None
                }
                for s in schedules
            ]
        }
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))

@router.delete("/schedule/{schedule_id}")
async def remove_schedule(
    schedule_id: int,
    current_user: UserContext = Depends(get_current_user_or_key)
):
    """Deletes an active scan schedule and removes its background job."""
    try:
        success = await delete_scan_schedule(schedule_id, workspace_id=current_user.workspace_id)
        if success:
            remove_schedule_job(schedule_id)
            return {"status": "success", "message": f"Schedule {schedule_id} successfully deleted."}
        raise HTTPException(status_code=404, detail="Schedule not found")
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))

@router.get("/export/markdown/{scan_id}")
async def export_markdown(
    scan_id: int,
    current_user: UserContext = Depends(get_current_user_or_key)
):
    """Generates and exports a clean markdown pentest report for a past scan."""
    try:
        from utils.db_manager import async_session
        from models.database import ScanHistory
        from sqlalchemy import select
        async with async_session() as session:
             stmt = select(ScanHistory).where(ScanHistory.id == scan_id)
             res = await session.execute(stmt)
             scan = res.scalar_one_or_none()
             if not scan or scan.workspace_id != current_user.workspace_id:
                  raise HTTPException(status_code=404, detail="Scan history not found in this workspace context.")
                  
        report = await generate_markdown_report(scan_id)
        # Return as plain text response or download header
        return Response(
            content=report,
            media_type="text/markdown",
            headers={"Content-Disposition": f"attachment; filename=scan-report-{scan_id}.md"}
        )
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))

@router.get("/export/narrative/{scan_id}")
async def export_narrative(
    scan_id: int,
    current_user: UserContext = Depends(get_current_user_or_key)
):
    """Generates an LLM narrative executive pentest summary report of the scan."""
    try:
        from utils.db_manager import async_session
        from models.database import ScanHistory
        from sqlalchemy import select
        async with async_session() as session:
             stmt = select(ScanHistory).where(ScanHistory.id == scan_id)
             res = await session.execute(stmt)
             scan = res.scalar_one_or_none()
             if not scan or scan.workspace_id != current_user.workspace_id:
                  raise HTTPException(status_code=404, detail="Scan history not found in this workspace context.")
                  
        narrative = await generate_ai_pentest_narrative(scan_id)
        return {"scan_id": scan_id, "narrative": narrative}
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))
