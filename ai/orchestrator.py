"""
Cerebras AI Orchestrator
Decides which tools to call based on user intent,
assembles context, and streams response.
"""

import json
import re
import asyncio
from typing import AsyncGenerator
from cerebras.cloud.sdk import AsyncCerebras
import os

from tools.subfinder import run_subfinder
from tools.amass import run_amass
from tools.whois_lookup import run_whois
from tools.nmap import run_nmap
from tools.nuclei import run_nuclei
from tools.ffuf import run_ffuf
from tools.katana import run_katana
from tools.shodan import run_shodan
from tools.linkfinder import run_linkfinder
from tools.sqlmap import run_sqlmap
from tools.dnsx import run_dnsx
from tools.crtsh import run_crtsh
from tools.google_dork import run_google_dork
from tools.nvd_lookup import run_nvd_lookup
from tools.xss_scan import run_xss_scan
from tools.subdomain_takeover import run_subdomain_takeover
from tools.ssl_scan import run_ssl_scan
from tools.api_security import run_api_security
from utils.cache import get_cached_result, set_cached_result

# Load .env file manually if it exists (for direct imports/standalone runs)
env_path = os.path.join(os.path.dirname(__file__), "..", "..", ".env")
if os.path.exists(env_path):
    with open(env_path, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if line and not line.startswith("#") and "=" in line:
                key, val = line.split("=", 1)
                os.environ[key.strip()] = val.strip()

client = AsyncCerebras(api_key=os.getenv("CEREBRAS_API_KEY"))
CEREBRAS_MODEL = os.getenv("CEREBRAS_MODEL", "gpt-oss-120b")

async def call_cerebras_with_retry(client, **kwargs):
    max_retries = 4
    delay = 2.0
    for attempt in range(max_retries):
        try:
            return await client.chat.completions.create(**kwargs)
        except Exception as e:
            is_rate_limit = "429" in str(e) or "too_many_requests" in str(e) or "rate_limit" in str(e).lower() or "queue_exceeded" in str(e).lower()
            if is_rate_limit and attempt < max_retries - 1:
                await asyncio.sleep(delay)
                delay *= 1.5
            else:
                raise e

# ── Tool definitions for Cerebras function calling (OpenAI compatible) ─────────
TOOLS = [
    {
        "type": "function",
        "function": {
            "name": "subdomain_enum",
            "description": "Enumerate subdomains for a domain using subfinder and/or amass.",
            "parameters": {
                "type": "object",
                "properties": {
                    "domain": {"type": "string", "description": "Target domain e.g. example.com"},
                    "tools": {
                        "type": "array", 
                        "items": {"type": "string"},
                        "description": "Tools to use: subfinder, amass"
                    },
                },
                "required": ["domain"],
            }
        }
    },
    {
        "type": "function",
        "function": {
            "name": "whois_lookup",
            "description": "Perform WHOIS lookup to get domain registration info.",
            "parameters": {
                "type": "object",
                "properties": {
                    "domain": {"type": "string", "description": "Domain to look up"},
                },
                "required": ["domain"],
            }
        }
    },
    {
        "type": "function",
        "function": {
            "name": "port_scan",
            "description": "Scan open ports on a host using nmap.",
            "parameters": {
                "type": "object",
                "properties": {
                    "target": {"type": "string", "description": "IP or hostname"},
                    "ports": {"type": "string", "description": "Ports to scan e.g. '80,443,22'"},
                },
                "required": ["target"],
            }
        }
    },
    {
        "type": "function",
        "function": {
            "name": "vuln_scan",
            "description": "Run nuclei vulnerability scan on a target URL.",
            "parameters": {
                "type": "object",
                "properties": {
                    "target": {"type": "string", "description": "Target URL e.g. https://example.com"},
                    "severity": {
                        "type": "array", 
                        "items": {"type": "string"},
                        "description": "Severity levels: critical, high, medium, low"
                    },
                },
                "required": ["target"],
            }
        }
    },
    {
        "type": "function",
        "function": {
            "name": "directory_fuzz",
            "description": "Fuzz directories and endpoints on a target web server using ffuf to find hidden files and paths.",
            "parameters": {
                "type": "object",
                "properties": {
                    "target_url": {"type": "string", "description": "Target base URL e.g. http://example.com or http://example.com/FUZZ"},
                    "wordlist_path": {"type": "string", "description": "Optional custom wordlist path"},
                },
                "required": ["target_url"],
            }
        }
    },
    {
        "type": "function",
        "function": {
            "name": "web_crawl",
            "description": "Crawl a target website using katana to extract links, URLs, endpoints, and JavaScript files.",
            "parameters": {
                "type": "object",
                "properties": {
                    "target_url": {"type": "string", "description": "Target website URL to crawl e.g. https://example.com"},
                    "depth": {"type": "integer", "description": "Crawl depth (default: 2)"},
                },
                "required": ["target_url"],
            }
        }
    },
    {
        "type": "function",
        "function": {
            "name": "shodan_lookup",
            "description": "Query the Shodan API for intelligence on an IP or domain, including open ports, vulnerabilities, OS, and ISP.",
            "parameters": {
                "type": "object",
                "properties": {
                    "target": {"type": "string", "description": "IP or domain hostname to query e.g. 8.8.8.8 or example.com"},
                },
                "required": ["target"],
            }
        }
    },
    {
        "type": "function",
        "function": {
            "name": "linkfinder_extract",
            "description": "Scan a target web URL or inline Javascript to mine hidden API routes, endpoints, parameters, and scripts.",
            "parameters": {
                "type": "object",
                "properties": {
                    "target_url": {"type": "string", "description": "Target website or script file URL e.g. http://example.com or http://example.com/main.js"},
                },
                "required": ["target_url"],
            }
        }
    },
    {
        "type": "function",
        "function": {
            "name": "sqlmap_scan",
            "description": "Scan a target URL using sqlmap to identify SQL Injection vulnerabilities in GET/POST parameters.",
            "parameters": {
                "type": "object",
                "properties": {
                    "target_url": {"type": "string", "description": "Target web application URL with parameters e.g. http://example.com/vulnforce.php?id=1"},
                    "risk": {"type": "integer", "description": "Scan risk level (1-3, default: 1)"},
                    "level": {"type": "integer", "description": "Scan level depth (1-5, default: 1)"},
                },
                "required": ["target_url"],
            }
        }
    },
    {
        "type": "function",
        "function": {
            "name": "dns_record_analysis",
            "description": "Query A, AAAA, MX, TXT, NS, CNAME, and SOA records for a domain using dnsx.",
            "parameters": {
                "type": "object",
                "properties": {
                    "domain": {"type": "string", "description": "Target domain e.g. example.com"}
                },
                "required": ["domain"]
            }
        }
    },
    {
        "type": "function",
        "function": {
            "name": "crt_sh_lookup",
            "description": "Mine Certificate Transparency logs for historical subdomains using crt.sh.",
            "parameters": {
                "type": "object",
                "properties": {
                    "domain": {"type": "string", "description": "Target domain e.g. example.com"}
                },
                "required": ["domain"]
            }
        }
    },
    {
        "type": "function",
        "function": {
            "name": "google_dork_search",
            "description": "Perform targeted dork searches (directory listings, configurations, database, backups, environments, portals) for a target domain.",
            "parameters": {
                "type": "object",
                "properties": {
                    "target": {"type": "string", "description": "Domain or hostname to search"},
                    "dork_type": {
                        "type": "string",
                        "description": "Type of dork: directory_listing, config_files, database_files, backup_files, exposed_env, login_pages, public_docs"
                    },
                    "custom_dork": {"type": "string", "description": "Optional custom raw query"}
                },
                "required": ["target"]
            }
        }
    },
    {
        "type": "function",
        "function": {
            "name": "cve_lookup",
            "description": "Look up CVE details from the NIST National Vulnerability Database (NVD). Accepts a CVE ID (e.g. CVE-2021-44228) or keyword search (e.g. 'apache log4j').",
            "parameters": {
                "type": "object",
                "properties": {
                    "query": {"type": "string", "description": "CVE ID (e.g. CVE-2021-44228) or keyword search term (e.g. apache log4j 2.14)"},
                    "max_results": {"type": "integer", "description": "Maximum CVEs to return (default: 5)"}
                },
                "required": ["query"]
            }
        }
    },
    {
        "type": "function",
        "function": {
            "name": "xss_scan",
            "description": "Detect XSS vulnerabilities (reflected, stored, DOM-based) on a target URL using nuclei XSS templates.",
            "parameters": {
                "type": "object",
                "properties": {
                    "target_url": {"type": "string", "description": "Target URL e.g. https://example.com"},
                    "severity": {
                        "type": "array",
                        "items": {"type": "string"},
                        "description": "Severity levels: critical, high, medium, low"
                    }
                },
                "required": ["target_url"]
            }
        }
    },
    {
        "type": "function",
        "function": {
            "name": "subdomain_takeover_check",
            "description": "Check a domain and its subdomains for subdomain takeover vulnerabilities — dangling DNS records pointing to unclaimed cloud services (GitHub Pages, S3, Heroku, etc.).",
            "parameters": {
                "type": "object",
                "properties": {
                    "domain": {"type": "string", "description": "Target domain e.g. example.com"},
                    "subdomains": {
                        "type": "array",
                        "items": {"type": "string"},
                        "description": "Optional list of pre-discovered subdomains to check"
                    }
                },
                "required": ["domain"]
            }
        }
    },
    {
        "type": "function",
        "function": {
            "name": "ssl_tls_analysis",
            "description": "Analyze SSL/TLS configuration for weak cipher suites, expired certs, missing HSTS, old protocols (SSLv3, TLS 1.0/1.1), and certificate misconfigurations.",
            "parameters": {
                "type": "object",
                "properties": {
                    "target": {"type": "string", "description": "Target domain or URL e.g. github.com or https://example.com"}
                },
                "required": ["target"]
            }
        }
    },
    {
        "type": "function",
        "function": {
            "name": "api_security_test",
            "description": "Test API security: discover Swagger/OpenAPI leaks, GraphQL endpoints, Spring Boot actuator exposures, unprotected API routes, and missing authentication.",
            "parameters": {
                "type": "object",
                "properties": {
                    "target_url": {"type": "string", "description": "Target base URL e.g. https://api.example.com"},
                    "custom_endpoints": {
                        "type": "array",
                        "items": {"type": "string"},
                        "description": "Optional additional API paths to probe e.g. ['/api/admin', '/internal/config']"
                    }
                },
                "required": ["target_url"]
            }
        }
    },
]

SYSTEM_PROMPT = """You are CyberSec AI, an expert cybersecurity assistant.
You have access to real security tools: subdomain_enum, whois_lookup, port_scan, vuln_scan, directory_fuzz, web_crawl, shodan_lookup, linkfinder_extract, sqlmap_scan, dns_record_analysis, crt_sh_lookup, google_dork_search, cve_lookup, xss_scan, subdomain_takeover_check, ssl_tls_analysis, api_security_test.

When a user asks to scan/enumerate/recon a target:
1. Call the appropriate tool(s) with the correct parameters
2. Analyse the results
3. Provide actionable findings and recommended next steps

Always:
- Mention the commands that were run
- Highlight critical findings
- Suggest follow-up actions based on results
- Never assist with illegal scanning of targets without authorization"""


def extract_target_from_input(tool_input: dict) -> str:
    for key in ["domain", "target", "target_url"]:
        if key in tool_input and tool_input[key]:
            val = tool_input[key]
            if key == "target_url" or val.startswith("http"):
                from urllib.parse import urlparse
                try:
                    parsed = urlparse(val)
                    if parsed.hostname:
                        return parsed.hostname
                except Exception:
                    pass
            return val
    return "unknown"


def chunk_results(scan_type: str, results: Any) -> list[str]:
    chunks = []
    if not results or not isinstance(results, dict):
        return chunks
        
    if scan_type == "shodan_lookup":
        org = results.get("org")
        isp = results.get("isp")
        asn = results.get("asn")
        ports = results.get("ports", [])
        hostnames = results.get("hostnames", [])
        
        info_str = f"Shodan Host Intel: Org: {org or 'N/A'}, ISP: {isp or 'N/A'}, ASN: {asn or 'N/A'}."
        if ports:
            info_str += f" Open Ports: {', '.join(map(str, ports))}."
        if hostnames:
            info_str += f" Hostnames: {', '.join(hostnames)}."
        chunks.append(info_str)
        
        vulns = results.get("vulns", [])
        if vulns:
            chunks.append(f"Shodan identified vulnerabilities: {', '.join(vulns)}")
            
    elif scan_type == "vuln_scan":
        findings = results.get("findings", []) if isinstance(results, dict) else results
        if isinstance(findings, list):
            for f in findings:
                if isinstance(f, dict):
                    template_id = f.get("template-id")
                    info = f.get("info", {})
                    severity = info.get("severity", "unknown") if isinstance(info, dict) else "unknown"
                    matched_at = f.get("matched-at", "")
                    desc = info.get("description", "") if isinstance(info, dict) else ""
                    
                    chunk = f"Nuclei finding [{template_id}] severity: {severity} at {matched_at}. Description: {desc}"
                    chunks.append(chunk)
                    
    elif scan_type == "directory_fuzz":
        results_list = results.get("results", [])
        for r in results_list:
            status = r.get("status", 0)
            url = r.get("url", "")
            if status in [200, 301, 403]:
                chunks.append(f"FFUF discovered endpoint: {url} with status {status}")
                
    elif scan_type == "web_crawl":
        urls = results.get("crawled_urls", [])
        if urls:
            for i in range(0, len(urls), 10):
                batch = urls[i:i+10]
                chunks.append(f"Katana crawled URLs:\n" + "\n".join(batch))
                
    elif scan_type == "subdomain_enum":
        for sub_tool, sub_res in results.items():
            if isinstance(sub_res, dict):
                subs = sub_res.get("subdomains", [])
                if subs:
                    chunks.append(f"Subdomain enumeration via {sub_tool} discovered: {', '.join(subs)}")
                    
    elif scan_type == "linkfinder_extract":
        endpoints = results.get("endpoints", [])
        if endpoints:
            chunks.append(f"LinkFinder parsed script endpoints:\n" + "\n".join(endpoints[:15]))
            if len(endpoints) > 15:
                chunks.append(f"... and {len(endpoints) - 15} more script routes discovered.")
                
    elif scan_type == "sqlmap_scan":
        is_vuln = results.get("is_vulnerable", False)
        vulns = results.get("vulnerabilities", [])
        if is_vuln:
            chunks.append(f"SQLMap Scan CONFIRMED target is vulnerable! Details: " + " | ".join(v.get("details", "") for v in vulns))
        else:
            chunks.append("SQLMap Scan completed: No SQL Injection vulnerabilities were identified.")
            
    elif scan_type == "port_scan":
        ports = results.get("open_ports", [])
        if ports:
            chunks.append(f"Nmap open ports discovered: {', '.join(map(str, ports))}")
            
    elif scan_type == "dns_record_analysis":
        records = results.get("records", {})
        if records:
            for rtype, vals in records.items():
                if vals:
                    chunks.append(f"DNS {rtype} records resolved: {', '.join(vals)}")
        else:
            chunks.append("DNS Record Analysis returned no results.")
            
    elif scan_type == "crt_sh_lookup":
        subdomains = results.get("subdomains", [])
        if subdomains:
            chunks.append(f"crt.sh Certificate Transparency discovered subdomains: {', '.join(subdomains[:15])}")
            if len(subdomains) > 15:
                chunks.append(f"... and {len(subdomains) - 15} more subdomains found in SSL logs.")
        else:
            chunks.append("crt.sh Certificate Transparency logs lookup returned no subdomains.")
            
    elif scan_type == "google_dork_search":
        urls = results.get("urls", [])
        dtype = results.get("dork_type", "unknown")
        query = results.get("query", "")
        if urls:
            chunks.append(f"Google Dorking for {dtype} (Query: {query}) discovered exposed URLs:\n" + "\n".join(urls[:10]))
            if len(urls) > 10:
                chunks.append(f"... and {len(urls) - 10} more search results exposed.")
        else:
            chunks.append(f"Google Dorking for {dtype} (Query: {query}) returned no public index records. Click fallback to verify manually: {results.get('google_search_url')}")
            
    elif scan_type == "cve_lookup":
        cves = results.get("cves", [])
        query = results.get("query", "")
        total = results.get("total_results", 0)
        if cves:
            for cve in cves[:5]:
                cve_id = cve.get("cve_id", "")
                score = cve.get("cvss_score", "N/A")
                severity = cve.get("cvss_severity", "N/A")
                desc = cve.get("description", "")[:200]
                chunks.append(f"CVE: {cve_id} | CVSS: {score} ({severity}) | {desc} | NVD: {cve.get('nvd_url', '')}")
        else:
            chunks.append(f"NVD CVE lookup for '{query}' returned no results. Total in DB: {total}")
            if results.get("fallback_url"):
                chunks.append(f"Search manually: {results['fallback_url']}")

    elif scan_type == "xss_scan":
        findings = results.get("findings", [])
        total = results.get("total", 0)
        reflected = results.get("reflected_xss", 0)
        stored = results.get("stored_xss", 0)
        dom = results.get("dom_xss", 0)
        if findings:
            chunks.append(f"XSS Scan: {total} vulnerabilities — Reflected: {reflected}, Stored: {stored}, DOM: {dom}")
            for f in findings[:10]:
                chunks.append(f"[{f.get('severity','').upper()}] {f.get('name','')} at {f.get('matched_at','')}")
        else:
            chunks.append("XSS Scan completed: No XSS vulnerabilities detected on target.")

    elif scan_type == "subdomain_takeover_check":
        vulnerable = results.get("vulnerable", [])
        total = results.get("total_vulnerable", 0)
        if vulnerable:
            chunks.append(f"Subdomain Takeover: {total} vulnerable subdomains detected!")
            for v in vulnerable[:10]:
                sub = v.get("subdomain") or v.get("matched_at", "")
                service = v.get("service", v.get("name", "unknown service"))
                chunks.append(f"VULNERABLE: {sub} → unclaimed {service} resource")
        else:
            chunks.append("Subdomain Takeover Check: No dangling DNS records or takeover opportunities found.")

    elif scan_type == "ssl_tls_analysis":
        grade = results.get("grade", "N/A")
        issues = results.get("issues", [])
        ssl_info = results.get("ssl_info", {})
        protocol = ssl_info.get("protocol_version", "unknown")
        cipher = ssl_info.get("cipher_suite", "unknown")
        expiry = ssl_info.get("cert_expiry", "N/A")
        chunks.append(f"SSL/TLS Grade: {grade} | Protocol: {protocol} | Cipher: {cipher} | Cert Expires: {expiry}")
        if issues:
            for issue in issues[:8]:
                chunks.append(f"[{issue.get('severity','').upper()}] {issue.get('type','')}: {issue.get('detail','')}")
        else:
            chunks.append("SSL/TLS Analysis: No issues detected — configuration is strong.")

    elif scan_type == "api_security_test":
        discovered = results.get("discovered_endpoints", [])
        swagger = results.get("swagger_leaks", [])
        graphql = results.get("graphql_exposed", [])
        actuator = results.get("actuator_exposed", [])
        nuclei_f = results.get("nuclei_findings", [])
        if discovered or nuclei_f:
            chunks.append(f"API Security: {len(discovered)} endpoints discovered, {len(nuclei_f)} nuclei findings")
            if swagger:
                chunks.append(f"Swagger/OpenAPI LEAK: {', '.join(e['url'] for e in swagger[:5])}")
            if graphql:
                chunks.append(f"GraphQL Exposed: {', '.join(e['url'] for e in graphql[:5])}")
            if actuator:
                chunks.append(f"Spring Boot Actuator Exposed: {', '.join(e['url'] for e in actuator[:5])}")
            for ep in discovered[:10]:
                if ep.get("severity") in ["critical", "high", "medium"]:
                    chunks.append(f"[{ep['severity'].upper()}] [{ep['status_code']}] {ep['url']}")
        else:
            chunks.append("API Security Test: No exposed API endpoints or authentication issues found.")

    else:
        results_str = json.dumps(results, indent=2)
        for i in range(0, len(results_str), 500):
            chunks.append(results_str[i:i+500])

    return chunks


async def save_embeddings_for_tool(target: str, tool_name: str, results: Any):
    try:
        from utils.db_manager import save_scan_embedding
        from utils.embeddings import get_embedding
        
        chunks = chunk_results(tool_name, results)
        for chunk in chunks:
            emb = get_embedding(chunk)
            await save_scan_embedding(target, chunk, emb)
    except Exception as e:
        print(f"Error saving tool embeddings: {e}")


async def execute_tool(tool_name: str, tool_input: dict) -> dict:
    """Route tool calls to the correct backend function with Redis/in-memory caching."""
    import hashlib
    try:
        sorted_input_str = json.dumps(tool_input, sort_keys=True)
        input_hash = hashlib.sha256(sorted_input_str.encode()).hexdigest()[:16]
        cache_key = f"cache:tool:{tool_name}:{input_hash}"
        cached = get_cached_result(cache_key)
        if cached:
            print(f"Cache hit for {tool_name} with key {cache_key}")
            # Still run embeddings generation in the background if cached just in case
            target = extract_target_from_input(tool_input)
            asyncio.create_task(save_embeddings_for_tool(target, tool_name, cached))
            return cached
    except Exception as e:
        print(f"Cache check failed: {e}")
        cache_key = None

    # Cache miss -> execute raw tool
    results = await _execute_tool_raw(tool_name, tool_input)

    # Store in cache if succeeded
    if cache_key and results and "error" not in results:
        try:
            set_cached_result(cache_key, results)
        except Exception as e:
            print(f"Cache write failed: {e}")

    # Generate scan embeddings in the background (no need to block the response stream)
    if results and "error" not in results:
        target = extract_target_from_input(tool_input)
        asyncio.create_task(save_embeddings_for_tool(target, tool_name, results))

    return results


async def _execute_tool_raw(tool_name: str, tool_input: dict) -> dict:
    """Route tool calls to the correct backend function without caching."""
    if tool_name == "subdomain_enum":
        domain = tool_input["domain"]
        tools = tool_input.get("tools", ["subfinder"])
        results = {}
        if "subfinder" in tools:
            results["subfinder"] = await run_subfinder(domain)
        if "amass" in tools:
            results["amass"] = await run_amass(domain)
        return results

    elif tool_name == "whois_lookup":
        return await run_whois(tool_input["domain"])

    elif tool_name == "port_scan":
        return await run_nmap(
            tool_input["target"],
            ports=tool_input.get("ports", "80,443,22,21,8080,8443")
        )

    elif tool_name == "vuln_scan":
        return await run_nuclei(
            tool_input["target"],
            severity=tool_input.get("severity", ["critical", "high", "medium"])
        )

    elif tool_name == "directory_fuzz":
        return await run_ffuf(
            tool_input["target_url"],
            wordlist_path=tool_input.get("wordlist_path")
        )

    elif tool_name == "web_crawl":
        return await run_katana(
            tool_input["target_url"],
            depth=tool_input.get("depth", 2)
        )

    elif tool_name == "shodan_lookup":
        return await run_shodan(
            tool_input["target"]
        )

    elif tool_name == "linkfinder_extract":
        return await run_linkfinder(
            tool_input["target_url"]
        )

    elif tool_name == "sqlmap_scan":
        return await run_sqlmap(
            tool_input["target_url"],
            risk=tool_input.get("risk", 1),
            level=tool_input.get("level", 1)
        )

    elif tool_name == "dns_record_analysis":
        return await run_dnsx(tool_input["domain"])

    elif tool_name == "crt_sh_lookup":
        return await run_crtsh(tool_input["domain"])

    elif tool_name == "google_dork_search":
        return await run_google_dork(
            tool_input["target"],
            dork_type=tool_input.get("dork_type", "login_pages"),
            custom_dork=tool_input.get("custom_dork")
        )

    elif tool_name == "cve_lookup":
        return await run_nvd_lookup(
            tool_input["query"],
            max_results=tool_input.get("max_results", 5)
        )

    elif tool_name == "xss_scan":
        return await run_xss_scan(
            tool_input["target_url"],
            severity=tool_input.get("severity", ["critical", "high", "medium"])
        )

    elif tool_name == "subdomain_takeover_check":
        return await run_subdomain_takeover(
            tool_input["domain"],
            subdomains=tool_input.get("subdomains")
        )

    elif tool_name == "ssl_tls_analysis":
        return await run_ssl_scan(tool_input["target"])

    elif tool_name == "api_security_test":
        return await run_api_security(
            tool_input["target_url"],
            custom_endpoints=tool_input.get("custom_endpoints")
        )

    return {"error": f"Unknown tool: {tool_name}"}


async def get_target_memory_context(message: str, target: str = None, workspace_id: int = 1) -> str:
    context_parts = []
    
    # Extract target using regex if not explicitly provided
    if not target:
        domain_match = re.search(r'(?:[a-zA-Z0-9-]+\.)+[a-zA-Z]{2,}', message)
        if domain_match:
            target = domain_match.group(0)
            
    if target:
        from utils.db_manager import get_target_profile, search_similar_embeddings
        from utils.embeddings import get_embedding
        
        try:
            # 1. Fetch aggregated profile
            profile = await get_target_profile(target, workspace_id=workspace_id)
            if profile:
                context_parts.append(f"### Target Intelligence Profile for: {target}")
                if profile.last_scanned_at:
                    context_parts.append(f"Last Scanned: {profile.last_scanned_at.strftime('%Y-%m-%d %H:%M:%S')} UTC")
                if profile.subdomains:
                    context_parts.append(f"- Discovered Subdomains: {', '.join(profile.subdomains[:15])}")
                if profile.open_ports:
                    context_parts.append(f"- Open Ports: {', '.join(map(str, sorted(profile.open_ports)))}")
                if profile.whois_info:
                    whois_str = ", ".join(f"{k}: {v}" for k, v in profile.whois_info.items() if v)
                    if whois_str:
                        context_parts.append(f"- WHOIS Metadata: {whois_str}")
                if profile.vulnerabilities:
                    context_parts.append("- Past Identified Findings:")
                    for v in profile.vulnerabilities[:5]:
                        vuln_type = v.get("type", "Finding")
                        vuln_source = v.get("source", "tool")
                        vuln_details = v.get("details", "")
                        context_parts.append(f"  * [{vuln_source.upper()}] {vuln_type}: {vuln_details}")
                context_parts.append("")
        except Exception as e:
            print(f"Error loading target profile memory: {e}")

        # 2. Vector similarity search across scan embeddings
        try:
            from utils.embeddings import get_embedding
            from utils.db_manager import search_similar_embeddings
            query_emb = get_embedding(message)
            similar_findings = await search_similar_embeddings(query_emb, target=target, workspace_id=workspace_id, limit=3)
            if similar_findings:
                context_parts.append("### Relevant Historical Scan Findings (Semantic Search):")
                for tgt, chunk, score in similar_findings:
                    if score > 0.3:  # Only include relevant matches
                        context_parts.append(f"- Target: {tgt} (Similarity: {score:.2f})")
                        context_parts.append(f"  Content: {chunk}")
                context_parts.append("")
        except Exception as e:
            print(f"Error querying scan embeddings: {e}")
            
    if context_parts:
        return "\n\n[Target Context Memory]\n" + "\n".join(context_parts)
    return ""


async def orchestrate(
    message: str,
    mode: str = "recon",
    history: list = None,
    active_tools: list = None,
    session_id: str = "default-session",
    workspace_id: int = 1,
) -> AsyncGenerator[str, None]:
    """
    Main orchestration loop.
    Streams SSE events: tool_call, tool_result, token, done
    """
    if history is None:
        history = []

    # Automatically save user message to chat database
    try:
        from utils.db_manager import save_chat_message
        await save_chat_message(session_id, "user", message, workspace_id)
    except Exception as e:
        print(f"Error saving user message to database: {e}")

    # Build target context memory
    target_context = await get_target_memory_context(message, workspace_id=workspace_id)
    sys_prompt = SYSTEM_PROMPT
    if target_context:
        sys_prompt += target_context

    # Format messages for Cerebras (OpenAI-compatible)
    messages_history = [{"role": "system", "content": sys_prompt}]

    # Process history: ensure OpenAI-compatible formats
    for msg in history[-10:]:
        role = msg.get("role")
        content = msg.get("content")
        
        # Ensure content is string-based
        if not isinstance(content, str):
            content = json.dumps(content)
            
        if role in ["user", "assistant", "system", "tool"]:
            messages_history.append({"role": role, "content": content})

    # Append current message
    messages_history.append({"role": "user", "content": message})

    try:
        # First LLM call — may request tool use
        response = await call_cerebras_with_retry(
            client=client,
            model=CEREBRAS_MODEL,
            messages=messages_history,
            tools=TOOLS,
            tool_choice="auto",
        )
    except Exception as e:
        yield f"data: {json.dumps({'type': 'error', 'content': f'Cerebras API Error: {str(e)}'})}\n\n"
        return

    assistant_message = response.choices[0].message

    # Agentic loop — handle tool calls
    while assistant_message.tool_calls:
        # Append assistant message with tool calls to history
        messages_history.append(assistant_message)
        
        tool_output_messages = []
        for tool_call in assistant_message.tool_calls:
            tool_name = tool_call.function.name
            tool_id = tool_call.id
            
            try:
                tool_input = json.loads(tool_call.function.arguments)
            except Exception:
                tool_input = {}

            # Notify frontend: tool is being called
            yield f"data: {json.dumps({'type':'tool_call','tool':tool_name,'input':tool_input})}\n\n"

            # Execute the tool
            result = await execute_tool(tool_name, tool_input)

            # Notify frontend: tool result
            yield f"data: {json.dumps({'type':'tool_result','tool':tool_name,'result':result})}\n\n"

            tool_output_messages.append({
                "role": "tool",
                "tool_call_id": tool_id,
                "name": tool_name,
                "content": json.dumps(result),
            })

        # Append all tool results
        messages_history.extend(tool_output_messages)

        # Next LLM call with tool results
        try:
            response = await call_cerebras_with_retry(
                client=client,
                model=CEREBRAS_MODEL,
                messages=messages_history,
                tools=TOOLS,
            )
            assistant_message = response.choices[0].message
        except Exception as e:
            yield f"data: {json.dumps({'type': 'error', 'content': f'Cerebras API Error during tool execution: {str(e)}'})}\n\n"
            return

    # Once all tools are processed, stream final text response token by token
    try:
        response_stream = await call_cerebras_with_retry(
                client=client,
                model=CEREBRAS_MODEL,
                messages=messages_history,
                stream=True,
            )
        final_text = ""
        async for chunk in response_stream:
            text = chunk.choices[0].delta.content or ""
            if text:
                final_text += text
                yield f"data: {json.dumps({'type':'token','content':text})}\n\n"

        # Save assistant message to database
        try:
            from utils.db_manager import save_chat_message
            await save_chat_message(session_id, "assistant", final_text, workspace_id)
        except Exception as db_e:
            print(f"Error saving assistant message: {db_e}")

        yield f"data: {json.dumps({'type':'done','full_response':final_text})}\n\n"
    except Exception as e:
        yield f"data: {json.dumps({'type': 'error', 'content': f'Cerebras API Error during final streaming: {str(e)}'})}\n\n"
