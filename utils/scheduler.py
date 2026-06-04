from apscheduler.schedulers.background import BackgroundScheduler
from tasks import run_recon_task, run_vuln_task

# Global scheduler instance
scheduler = BackgroundScheduler()

def start_scheduler():
    if not scheduler.running:
        scheduler.start()
        print("APScheduler background manager started.")

def shutdown_scheduler():
    if scheduler.running:
        scheduler.shutdown()
        print("APScheduler background manager stopped.")

def _get_interval_minutes(frequency: str) -> int:
    """Helper to map frequency to minutes for testability and scheduling."""
    if frequency == "daily":
        return 24 * 60
    elif frequency == "weekly":
        return 24 * 7 * 60
    elif frequency == "test_1min":
        return 1
    return 24 * 60

def add_schedule_job(schedule):
    """Schedules a Celery job to run at the configured interval."""
    job_id = f"scan_job_{schedule.id}"
    minutes = _get_interval_minutes(schedule.frequency)
    
    if schedule.scan_type == "nuclei":
        def trigger_vuln_job():
            print(f"APScheduler: Dispatching nuclei job for {schedule.target}")
            run_vuln_task.delay(
                target=schedule.target,
                templates=["cves", "exposures", "misconfiguration"],
                severity=["critical", "high", "medium"],
                options={},
                schedule_id=schedule.id
            )
        scheduler.add_job(
            trigger_vuln_job,
            "interval",
            minutes=minutes,
            id=job_id,
            replace_existing=True
        )
    else:
        def trigger_recon_job():
            print(f"APScheduler: Dispatching recon job ({schedule.scan_type}) for {schedule.target}")
            tools = ["subfinder", "whois", "nmap"]
            run_recon_task.delay(
                target=schedule.target,
                scan_type=schedule.scan_type,
                tools=tools,
                options={},
                schedule_id=schedule.id
            )
        scheduler.add_job(
            trigger_recon_job,
            "interval",
            minutes=minutes,
            id=job_id,
            replace_existing=True
        )
    print(f"Scheduled scan job: {job_id} -> target={schedule.target}, interval={minutes} min")

def remove_schedule_job(schedule_id: int):
    job_id = f"scan_job_{schedule_id}"
    try:
        scheduler.remove_job(job_id)
        print(f"Removed scheduled job: {job_id}")
    except Exception:
        pass

async def load_schedules_from_db():
    """Loads all active schedules from the database into the running scheduler."""
    from utils.db_manager import get_active_scan_schedules
    
    # Remove existing scan jobs
    for job in list(scheduler.get_jobs()):
        if job.id.startswith("scan_job_"):
            scheduler.remove_job(job.id)
            
    try:
        active_schedules = await get_active_scan_schedules()
        for s in active_schedules:
            add_schedule_job(s)
        print(f"Loaded {len(active_schedules)} active schedules from database.")
    except Exception as e:
        print(f"Error loading schedules from database: {e}")
