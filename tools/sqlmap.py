"""
sqlmap wrapper — query target parameters for SQL Injection vulnerabilities.
Calls sqlmap binary or falls back to installation instructions if not available.
"""

import asyncio
import os
import shutil
from datetime import datetime

async def run_sqlmap(target_url: str, batch: bool = True, risk: int = 1, level: int = 1, timeout: int = 120) -> dict:
    """
    Scan a target URL using sqlmap.
    Batch mode (--batch) runs in non-interactive mode.
    """
    import sys
    # 1. Locate sqlmap executable or script
    sqlmap_executable = shutil.which("sqlmap")
    if not sqlmap_executable:
        sys_dir = os.path.dirname(sys.executable)
        scripts_path = os.path.join(sys_dir, "Scripts", "sqlmap.exe")
        if os.path.exists(scripts_path):
            sqlmap_executable = scripts_path
    
    # Fallback to python command running sqlmap module if script is not directly in PATH
    sqlmap_cmd = []
    if sqlmap_executable:
        sqlmap_cmd = [sqlmap_executable]
    else:
        # Check if sqlmap can be executed via python module
        try:
            proc = await asyncio.create_subprocess_exec(
                "python", "-m", "sqlmap.sqlmap", "--version", "--batch",
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE
            )
            stdout, _ = await asyncio.wait_for(proc.communicate(), timeout=5.0)
            if proc.returncode == 0 or b"1.10.6" in stdout:
                sqlmap_cmd = ["python", "-m", "sqlmap.sqlmap"]
        except Exception:
            pass

    if not sqlmap_cmd:
        return {
            "error": "sqlmap is not installed or configured in PATH",
            "install": "pip install sqlmap",
            "results": {}
        }

    # 2. Build sqlmap arguments
    # --batch runs automatically with default options
    # --random-agent randomizes User-Agent headers
    cmd = sqlmap_cmd + [
        "-u", target_url,
        "--batch",
        "--random-agent",
        f"--risk={risk}",
        f"--level={level}"
    ]

    results = {
        "tool": "sqlmap",
        "target": target_url,
        "scanned_at": datetime.utcnow().isoformat(),
        "command": " ".join(cmd),
        "is_vulnerable": False,
        "vulnerabilities": []
    }

    try:
        # Run subprocess with a timeout of 120 seconds to prevent hanging scans
        proc = await asyncio.create_subprocess_exec(
            *cmd,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE
        )
        
        try:
            stdout_bytes, stderr_bytes = await asyncio.wait_for(proc.communicate(), timeout=float(timeout))
            stdout = stdout_bytes.decode("utf-8", errors="ignore")
            stderr = stderr_bytes.decode("utf-8", errors="ignore")
        except asyncio.TimeoutError:
            try:
                proc.kill()
            except Exception:
                pass
            return {
                "tool": "sqlmap",
                "target": target_url,
                "error": "SQLMap scan execution timed out after 120s"
            }

        results["raw_output"] = stdout

        # Parse logs for indicators of SQL Injection vulnerabilities
        lower_output = stdout.lower()
        if "is vulnerable" in lower_output or "dbms:" in lower_output or "sql injection" in lower_output:
            results["is_vulnerable"] = True
            
            # Simple line parsing to extract the identified dbms and payloads
            vuln_details = []
            current_finding = []
            
            for line in stdout.splitlines():
                line_stripped = line.strip()
                if "parameter:" in line_stripped.lower() or "type:" in line_stripped.lower() or "title:" in line_stripped.lower() or "payload:" in line_stripped.lower():
                    vuln_details.append(line_stripped)
            
            results["vulnerabilities"].append({
                "type": "SQL Injection Discovered",
                "severity": "critical",
                "details": " | ".join(vuln_details) if vuln_details else "SQL Injection vulnerability indicators identified in target parameters."
            })
            
    except Exception as e:
        return {
            "error": "Subprocess execution failed",
            "details": str(e),
            "tool": "sqlmap",
            "target": target_url
        }

    return results

if __name__ == "__main__":
    test_url = "http://testphp.vulnweb.com/listproducts.php?cat=1"
    print(f"Testing SQLMap wrapper on {test_url}...")
    res = asyncio.run(run_sqlmap(test_url))
    print(f"Vulnerable: {res.get('is_vulnerable')}")
    print(f"Findings: {res.get('vulnerabilities')}")
