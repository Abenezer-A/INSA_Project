import subprocess
import json
import os
import tempfile
import shutil
from typing import List, Dict, Any, Optional
import re

def run_sqlmap(
    target_url: str, 
    auth: Optional[Dict[str, Any]] = None,
    techniques: Optional[str] = None,
    crawl_level: int = 0  # <-- NEW: Parameter to control crawling
) -> List[Dict[str, Any]]:
    """
    Runs sqlmap with specific techniques, handles authentication, and parses output.
    The crawl_level parameter controls whether sqlmap's internal crawler is used.
    """
    print(f"[SQLmap] Starting scan on: {target_url} with techniques: {techniques or 'Default'} and crawl_level: {crawl_level}")
    findings = []
    output_dir = tempfile.mkdtemp(prefix="sqlmap_")

    try:
        command = [
            "/usr/local/bin/sqlmap", "-u", target_url, "--batch",
            "--output-dir", output_dir, 
            "--forms", # Automatically test forms
            "--level=3", 
            "--risk=3",
            f"--crawl={crawl_level}", # <-- NEW: Use the crawl_level parameter
            "--smart" # Heuristic checks
        ]

        if techniques:
            command.extend(["--technique", techniques])

        if auth:
            method, creds = auth.get("method"), auth.get("credentials")
            if method == "cookie" and creds:
                command.append(f"--cookie=\"{creds.get('name')}={creds.get('value')}\"")
            elif method == "bearer" and creds:
                command.append(f"--headers=\"Authorization: Bearer {creds.get('token')}\"")

        process = subprocess.run(command, capture_output=True, text=True, timeout=900)
        
        if process.stderr and "unrecognized arguments" not in process.stderr:
             print(f"[SQLmap] Subprocess stderr for {target_url}:\n{process.stderr}")

        log_path = next((os.path.join(r, f) for r, _, fs in os.walk(output_dir) for f in fs if f == "log"), None)

        if not log_path:
            print(f"[SQLmap] No log file found for {target_url}.")
            return []

        with open(log_path, 'r', errors='ignore') as f:
            log_content = f.read()
        
        if "is vulnerable" in log_content:
            dbms_line = next((line for line in log_content.splitlines() if "back-end DBMS is" in line), None)
            dbms = dbms_line.split(" is ")[-1] if dbms_line else "Generic"

            param_line = next((line for line in log_content.splitlines() if "is vulnerable" in line), None)
            param_match = re.search(r"parameter '(.+?)'", param_line or "")
            parameter = param_match.group(1) if param_match else "N/A"
            
            finding = {
                "type": f"SQL Injection ({dbms.strip()})",
                "severity": "CRITICAL", "url": target_url,
                "payload": f"Payload injected into parameter: {parameter}",
                "evidence": f"SQLmap confirmed a vulnerability in parameter '{parameter}'. The back-end DBMS was identified as {dbms.strip()}.",
                "poc": " ".join(command)
            }
            findings.append(finding)
            print(f"[SQLmap] CONFIRMED SQLi at {target_url}")

    except (subprocess.TimeoutExpired, subprocess.CalledProcessError) as e:
        print(f"[SQLmap] Error running sqlmap on {target_url}: {e}")
    finally:
        shutil.rmtree(output_dir)
        
    return findings