import os
import asyncio
from utils.db_manager import init_db, engine

async def reset():
    # Close any active connections
    await engine.dispose()
    
    # Paths of possible SQLite db files
    db_paths = [
        "cybersec.db",
        "../cybersec.db",
        "backend/cybersec.db"
    ]
    for path in db_paths:
        if os.path.exists(path):
            try:
                os.remove(path)
                print(f"Deleted database file: {path}")
            except Exception as e:
                print(f"Could not delete {path}: {e}")
                
    # Initialize DB fresh
    await init_db()
    print("Database tables initialized successfully.")

if __name__ == "__main__":
    asyncio.run(reset())
