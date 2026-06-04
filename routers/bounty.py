import os
import json
import re
import math
from typing import List, Optional
from fastapi import APIRouter, HTTPException, Depends
from pydantic import BaseModel
from datetime import datetime
from cerebras.cloud.sdk import AsyncCerebras
from utils.security import get_current_user_or_key, UserContext

from utils.db_manager import (
    save_bug_submission,
    get_bug_submissions,
    update_submission_status,
    delete_bug_submission,
    get_all_target_profiles
)

router = APIRouter()

PROGRAMS_FILE = os.path.join(os.path.dirname(__file__), "..", "bug_bounty_programs.json")

# --- Schemas ---

class ScopeCheckRequest(BaseModel):
    target: str

class ScopeCheckResponse(BaseModel):
    target: str
    is_in_scope: bool
    program_name: Optional[str] = None
    is_out_scope: bool
    matching_pattern: Optional[str] = None
    details: Optional[str] = None

class ReportWriteRequest(BaseModel):
    target: str
    program_name: str
    finding_type: str
    severity: str
    details: str
    steps_to_reproduce: Optional[str] = None

class ReportWriteResponse(BaseModel):
    report_markdown: str

class SubmissionRequest(BaseModel):
    program_name: str
    target: str
    title: str
    severity: str
    cvss_score: Optional[str] = None
    cvss_vector: Optional[str] = None
    report_markdown: Optional[str] = None
    bounty_amount: Optional[int] = 0

class StatusUpdateRequest(BaseModel):
    status: str
    bounty_amount: Optional[int] = 0

class CVSSCalculateRequest(BaseModel):
    vector: str  # e.g. CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:N/A:N

class CVSSCalculateResponse(BaseModel):
    score: float
    severity: str

# --- Helper Functions ---

def load_programs() -> list:
    if os.path.exists(PROGRAMS_FILE):
        with open(PROGRAMS_FILE, "r", encoding="utf-8") as f:
            return json.load(f)
    return []

def match_domain(target: str, pattern: str) -> bool:
    """Matches a target domain/IP to a wildcard pattern like *.example.com or example.com."""
    target = target.lower().strip()
    pattern = pattern.lower().strip()
    
    # Handle direct match
    if target == pattern:
        return True
        
    # Handle wildcard patterns (e.g. *.example.com)
    if pattern.startswith("*."):
        suffix = pattern[1:]  # e.g. .example.com
        if target.endswith(suffix):
            return True
        # Also match the root domain (e.g. example.com matches *.example.com)
        root = pattern[2:]
        if target == root:
            return True
            
    return False

def calculate_cvss_score(vector: str) -> float:
    """
    Calculates CVSS v3.1 Base Score from a vector string.
    Reference: https://www.first.org/cvss/v3.1/specification-document
    """
    # Normalize vector
    vec = vector.upper().strip()
    if vec.startswith("CVSS:3."):
        # Strip the CVSS:3.x/ prefix
        parts = vec.split("/")
        if parts[0].startswith("CVSS:3."):
            parts = parts[1:]
    else:
        parts = vec.split("/")
        
    metrics = {}
    for p in parts:
        if ":" in p:
            k, v = p.split(":", 1)
            metrics[k] = v

    # Metric Value Definitions
    av_map = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}
    ac_map = {"L": 0.77, "H": 0.44}
    pr_map = {
        "U": {"N": 0.85, "L": 0.62, "H": 0.27}, # Scope Unchanged
        "C": {"N": 0.85, "L": 0.68, "H": 0.5}   # Scope Changed
    }
    ui_map = {"N": 0.85, "R": 0.62}
    c_map = {"H": 0.56, "L": 0.22, "N": 0.0}
    i_map = {"H": 0.56, "L": 0.22, "N": 0.0}
    a_map = {"H": 0.56, "L": 0.22, "N": 0.0}

    try:
        av = av_map[metrics.get("AV", "N")]
        ac = ac_map[metrics.get("AC", "L")]
        ui = ui_map[metrics.get("UI", "N")]
        s = metrics.get("S", "U") # U (Unchanged) or C (Changed)
        c = c_map[metrics.get("C", "N")]
        i = i_map[metrics.get("I", "N")]
        a = a_map[metrics.get("A", "N")]
        
        pr = pr_map[s][metrics.get("PR", "N")]
    except KeyError as err:
        # If vector is invalid or incomplete, default to 0.0
        return 0.0

    # 1. Calculate Impact Sub Score (ISS)
    iss = 1.0 - (1.0 - c) * (1.0 - i) * (1.0 - a)

    # 2. Calculate Impact Score
    if s == "U":
        impact = 6.42 * iss
    else:
        impact = 7.52 * (iss - 0.029) - 3.25 * math.pow((iss - 0.02), 15.0)

    # 3. Calculate Exploitability Score
    exploitability = 8.22 * av * ac * pr * ui

    # 4. Calculate Base Score
    if impact <= 0:
        base_score = 0.0
    else:
        if s == "U":
            base_score = math.ceil(min(impact + exploitability, 10.0) * 10) / 10.0
        else:
            base_score = math.ceil(min(1.08 * (impact + exploitability), 10.0) * 10) / 10.0

    return base_score

def get_cvss_severity(score: float) -> str:
    if score >= 9.0: return "critical"
    if score >= 7.0: return "high"
    if score >= 4.0: return "medium"
    if score >= 0.1: return "low"
    return "none"

# --- Endpoints ---

@router.get("/bounty/programs")
async def get_bounty_programs(current_user: UserContext = Depends(get_current_user_or_key)):
    """Retrieve all available programs and their scope details."""
    return {"programs": load_programs()}

@router.post("/bounty/scope-check", response_model=ScopeCheckResponse)
async def check_scope(
    request: ScopeCheckRequest,
    current_user: UserContext = Depends(get_current_user_or_key)
):
    """Checks if a target domain or IP is in-scope for configured programs."""
    target = request.target.lower().strip()
    
    # Remove protocol if included
    if target.startswith("http://"):
        target = target[7:]
    elif target.startswith("https://"):
        target = target[8:]
        
    # Remove paths or ports
    target = target.split("/")[0].split(":")[0]
    
    programs = load_programs()
    
    for p in programs:
        # Check out_scope exclusions first
        for out_pat in p.get("out_scope", []):
            if match_domain(target, out_pat):
                return ScopeCheckResponse(
                    target=target,
                    is_in_scope=False,
                    program_name=p["program_name"],
                    is_out_scope=True,
                    matching_pattern=out_pat,
                    details=f"Explicitly listed as out-of-scope in {p['program_name']} VRP guidelines."
                )
                
        # Check in_scope mappings
        for in_pat in p.get("in_scope", []):
            if match_domain(target, in_pat):
                return ScopeCheckResponse(
                    target=target,
                    is_in_scope=True,
                    program_name=p["program_name"],
                    is_out_scope=False,
                    matching_pattern=in_pat,
                    details=p.get("details", "")
                )
                
    return ScopeCheckResponse(
        target=target,
        is_in_scope=False,
        is_out_scope=False,
        details="Target does not match any active bug bounty program scope rules."
    )

@router.post("/bounty/cvss-score", response_model=CVSSCalculateResponse)
async def cvss_score_endpoint(
    request: CVSSCalculateRequest,
    current_user: UserContext = Depends(get_current_user_or_key)
):
    """Calculates CVSS score and severity from vector."""
    score = calculate_cvss_score(request.vector)
    severity = get_cvss_severity(score)
    return CVSSCalculateResponse(score=score, severity=severity)

@router.post("/bounty/write-report", response_model=ReportWriteResponse)
async def write_bounty_report(
    request: ReportWriteRequest,
    current_user: UserContext = Depends(get_current_user_or_key)
):
    """Compiles a professional, high-quality bug bounty report in HackerOne markdown template."""
    api_key = os.environ.get("CEREBRAS_API_KEY")
    if not api_key:
        raise HTTPException(status_code=500, detail="Cerebras API key not configured in .env")
        
    client = AsyncCerebras(api_key=api_key)
    model = os.environ.get("CEREBRAS_MODEL", "gpt-oss-120b")
    
    poc_section = request.steps_to_reproduce or "1. Execute nuclei scan or request curl metadata.\n2. Confirm the exposure details."
    
    prompt = f"""You are a professional white-hat security researcher reporting a security vulnerability to a company's bug bounty program.
Draft a highly technical, clear, and professional vulnerability submission report.

Target Asset: {request.target}
Program Name: {request.program_name}
Vulnerability Class: {request.finding_type}
Vulnerability Severity: {request.severity}
Vulnerability Technical Details: {request.details}

Use exactly the following markdown template format:

# [Vulnerability Title]
Provide a descriptive title indicating the issue and impacted target.

## 1. Description
Explain what the vulnerability is, the technology involved, and why it is a security risk.

## 2. Technical Details & Vulnerable Endpoint
Identify the exact URL, port, parameter, and raw payloads/banners.

## 3. Proof of Concept (PoC) Steps
Provide step-by-step reproduction steps:
{poc_section}

## 4. Impact & Exploitability Analysis
Describe the real-world business impact (e.g. data breach, remote code execution) and ease of exploitation.

## 5. Remediation Action Plan
Provide specific fix recommendations (e.g. apply patches, update configs, restrict ports).
"""
    try:
        resp = await client.chat.completions.create(
            model=model,
            messages=[
                {"role": "system", "content": "You are a professional white-hat security researcher drafting a bug bounty report."},
                {"role": "user", "content": prompt}
            ],
            temperature=0.3
        )
        report_text = resp.choices[0].message.content
        return ReportWriteResponse(report_markdown=report_text)
    except Exception as e:
        raise HTTPException(status_code=502, detail=f"Cerebras API error: {str(e)}")

@router.post("/bounty/submissions")
async def create_submission(
    request: SubmissionRequest,
    current_user: UserContext = Depends(get_current_user_or_key)
):
    """Log a new bug bounty submission."""
    try:
        sub = await save_bug_submission(
            program_name=request.program_name,
            target=request.target,
            title=request.title,
            severity=request.severity,
            cvss_score=request.cvss_score,
            cvss_vector=request.cvss_vector,
            report_markdown=request.report_markdown,
            bounty_amount=request.bounty_amount,
            workspace_id=current_user.workspace_id
        )
        return {
            "status": "success",
            "submission_id": sub.id,
            "message": "Bug submission successfully logged."
        }
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))

@router.get("/bounty/submissions")
async def list_submissions(current_user: UserContext = Depends(get_current_user_or_key)):
    """Retrieve all bug submissions."""
    try:
        subs = await get_bug_submissions(workspace_id=current_user.workspace_id)
        return {
            "submissions": [
                {
                    "id": s.id,
                    "program_name": s.program_name,
                    "target": s.target,
                    "title": s.title,
                    "severity": s.severity,
                    "cvss_score": s.cvss_score,
                    "cvss_vector": s.cvss_vector,
                    "status": s.status,
                    "bounty_amount": s.bounty_amount,
                    "report_markdown": s.report_markdown,
                    "created_at": s.created_at.isoformat(),
                    "updated_at": s.updated_at.isoformat()
                }
                for s in subs
            ]
        }
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))

@router.put("/bounty/submissions/{sub_id}")
async def update_status(
    sub_id: int,
    request: StatusUpdateRequest,
    current_user: UserContext = Depends(get_current_user_or_key)
):
    """Updates a bug submission status and optional bounty reward."""
    try:
        success = await update_submission_status(sub_id, request.status, request.bounty_amount, workspace_id=current_user.workspace_id)
        if success:
            return {"status": "success", "message": f"Submission {sub_id} updated successfully."}
        raise HTTPException(status_code=404, detail="Submission not found")
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))

@router.delete("/bounty/submissions/{sub_id}")
async def remove_submission(
    sub_id: int,
    current_user: UserContext = Depends(get_current_user_or_key)
):
    """Deletes a bug submission record."""
    try:
        success = await delete_bug_submission(sub_id, workspace_id=current_user.workspace_id)
        if success:
            return {"status": "success", "message": f"Submission {sub_id} deleted."}
        raise HTTPException(status_code=404, detail="Submission not found")
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


# --- Phase 5 Custom Script & Prioritization Additions ---

class ScriptGenerateRequest(BaseModel):
    task: str
    language: str  # 'python' or 'bash'
    target: Optional[str] = None

class ScriptGenerateResponse(BaseModel):
    script_content: str
    filename: str

@router.post("/bounty/generate-script", response_model=ScriptGenerateResponse)
async def generate_custom_script(
    request: ScriptGenerateRequest,
    current_user: UserContext = Depends(get_current_user_or_key)
):
    """Generates a custom Bash or Python script template to automate security tasks."""
    api_key = os.environ.get("CEREBRAS_API_KEY")
    if not api_key:
        raise HTTPException(status_code=500, detail="Cerebras API key not configured in .env")
        
    client = AsyncCerebras(api_key=api_key)
    model = os.environ.get("CEREBRAS_MODEL", "gpt-oss-120b")
    
    target_info = f" targeting {request.target}" if request.target else ""
    
    prompt = f"""You are a professional security tools automation engineer.
Generate a robust, well-commented, and safe {request.language} script to automate the following task{target_info}:
'{request.task}'

Requirements:
1. Ensure strict adherence to safe/ethical guidelines (no destructive payloads, no direct exploitation unless requested for local testing, focus on reconnaissance, extraction, or mapping).
2. Include clear usage instructions/comments inside the script.
3. Handle exceptions, input checking, and connection timeouts properly.
4. Output ONLY the raw executable code. Do NOT enclose in markdown formatting (do NOT include ```python or ```bash wrappers).
"""
    try:
        resp = await client.chat.completions.create(
            model=model,
            messages=[
                {"role": "system", "content": "You are a Seops automation developer. You output only raw code, no explaining markdown, no wrapping backticks."},
                {"role": "user", "content": prompt}
            ],
            temperature=0.2
        )
        script_text = resp.choices[0].message.content.strip()
        
        # Clean up any potential markdown code block wrappers
        if script_text.startswith("```"):
            lines = script_text.splitlines()
            if lines[0].startswith("```"):
                lines = lines[1:]
            if lines and lines[-1].strip() == "```":
                lines = lines[:-1]
            script_text = "\n".join(lines).strip()
            
        ext = "py" if request.language.lower() == "python" else "sh"
        filename = f"cybersec_auto_{datetime.utcnow().strftime('%Y%m%d_%H%M%S')}.{ext}"
        
        return ScriptGenerateResponse(script_content=script_text, filename=filename)
    except Exception as e:
        raise HTTPException(status_code=502, detail=f"Cerebras API error: {str(e)}")


@router.get("/bounty/prioritize")
async def prioritize_findings(current_user: UserContext = Depends(get_current_user_or_key)):
    """Retrieves all target profile vulnerabilities and mathematically ranks them by exploitability, impact, and scope context."""
    try:
        profiles = await get_all_target_profiles(workspace_id=current_user.workspace_id)
        programs = load_programs()
        
        ranked_vulnerabilities = []
        
        for p in profiles:
            target = p.target.lower().strip()
            
            # Determine scope modifier for target (In-Scope = 1.2x, Out-Scope = 0.8x, Unknown = 1.0x)
            multiplier = 1.0
            scope_desc = "Unknown"
            matched_program = None
            
            for prg in programs:
                # Check exclusions
                is_out = False
                for out_pat in prg.get("out_scope", []):
                    if match_domain(target, out_pat):
                        multiplier = 0.8
                        scope_desc = "Excluded (Out of Scope)"
                        matched_program = prg["program_name"]
                        is_out = True
                        break
                if is_out:
                    break
                    
                # Check inclusions
                is_in = False
                for in_pat in prg.get("in_scope", []):
                    if match_domain(target, in_pat):
                        multiplier = 1.2
                        scope_desc = "Verified In Scope"
                        matched_program = prg["program_name"]
                        is_in = True
                        break
                if is_in:
                    break
            
            for v in (p.vulnerabilities or []):
                vuln_type = v.get("type", "Finding")
                details = v.get("details", "")
                severity_str = v.get("severity", "medium").lower().strip()
                source = v.get("source", "unknown")
                
                # 1. Impact score mapping
                if severity_str == "critical":
                    impact_score = 9.5
                elif severity_str == "high":
                    impact_score = 8.0
                elif severity_str == "medium":
                    impact_score = 5.0
                elif severity_str == "low":
                    impact_score = 2.5
                else:
                    impact_score = 1.0
                    
                # 2. Exploitability score heuristic mapping
                search_text = (vuln_type + " " + details).lower()
                if "takeover" in search_text or "dangling" in search_text:
                    exploitability = 9.0
                    remediation = "Reclaim unclaimed cloud resource or delete pointing DNS CNAME record."
                elif "sqli" in search_text or "sqlmap" in search_text or "sql injection" in search_text:
                    exploitability = 8.5
                    remediation = "Use parameterized queries, SQL prepared statements, and escape user inputs."
                elif "xss" in search_text or "cross site scripting" in search_text:
                    exploitability = 6.5
                    remediation = "Implement robust context-aware output encoding and enable Content Security Policy (CSP)."
                elif "git" in search_text or "env" in search_text or "credentials" in search_text or "exposure" in search_text:
                    exploitability = 7.5
                    remediation = "Remove sensitive files from public document root and restrict web server access permissions."
                elif "header" in search_text or "misconfiguration" in search_text:
                    exploitability = 3.5
                    remediation = "Configure missing HTTP security headers (HSTS, CSP, X-Frame-Options) in web server configurations."
                else:
                    exploitability = 5.0
                    remediation = "Perform detailed review and apply vendor patches / access controls."
                    
                # 3. Calculate Base & Multiplied Risk Score
                base_score = (impact_score + exploitability) / 2
                calculated_score = round(min(base_score * multiplier, 10.0), 1)
                
                # 4. Priority Rank mapping
                if calculated_score >= 9.0:
                    priority_rank = "P1 (Critical)"
                elif calculated_score >= 7.0:
                    priority_rank = "P2 (High)"
                elif calculated_score >= 4.0:
                    priority_rank = "P3 (Medium)"
                elif calculated_score >= 1.0:
                    priority_rank = "P4 (Low)"
                else:
                    priority_rank = "P5 (Info)"
                    
                ranked_vulnerabilities.append({
                    "target": p.target,
                    "type": vuln_type,
                    "severity": severity_str.upper(),
                    "source": source.upper(),
                    "details": details,
                    "exploitability": exploitability,
                    "impact": impact_score,
                    "multiplier": multiplier,
                    "scope_status": scope_desc,
                    "program": matched_program or "Private VRP",
                    "score": calculated_score,
                    "priority": priority_rank,
                    "remediation": remediation
                })
                
        # Sort by score descending
        ranked_vulnerabilities.sort(key=lambda x: x["score"], reverse=True)
        return {"findings": ranked_vulnerabilities, "total": len(ranked_vulnerabilities)}
        
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Risk prioritization failed: {str(e)}")

