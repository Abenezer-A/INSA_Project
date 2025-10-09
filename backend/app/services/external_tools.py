# backend/app/services/external_tools.py

import subprocess
import json
from typing import List, Dict, Any, Optional
from urllib.parse import urlparse
from app.services import oob_client # Import the OOB client

def run_subfinder(target_url: str) -> List[str]:
    """Runs subfinder to discover subdomains for the given target."""
    domain = urlparse(target_url).netloc
    print(f"[Subfinder] Starting scan for domain: {domain}")
    try:
        command = ["subfinder", "-d", domain, "-silent"]
        result = subprocess.run(command, capture_output=True, text=True, check=True, timeout=300)
        subdomains = result.stdout.strip().split('\n')

        # --- THE FIX ---
        # Filter out the root domain itself from the results for clarity.
        # This prevents the target (e.g., 'vulnbank.org') from appearing in its own subdomain list.
        unique_hosts = {sub for sub in subdomains if sub and sub.strip().lower() != domain.lower()}
        # --- END FIX ---
        
        print(f"[Subfinder] Found {len(unique_hosts)} subdomains.")
        return list(unique_hosts)
    except (subprocess.CalledProcessError, subprocess.TimeoutExpired) as e:
        print(f"[Subfinder] Error running subfinder: {e}")
        return []

def run_nuclei(targets: List[str], template_paths: List[str]) -> List[Dict[str, Any]]:
    """Runs nuclei against specific template paths and returns findings."""
    if not template_paths:
        return []
    
    template_flag = ",".join(template_paths)
    print(f"[Nuclei] Starting scan on {len(targets)} targets with templates: {template_flag}")
    findings = []
    
    with open("/tmp/nuclei_targets.txt", "w") as f:
        for target in targets:
            f.write(f"{'https://' if not target.startswith(('http://', 'https://')) else ''}{target}\n")
    
    try:
        command = [
            "nuclei", "-l", "/tmp/nuclei_targets.txt", "-json", "-silent",
            "-t", template_flag, "-severity", "critical,high,medium,low,info",
            "-duc", "-et", "technologies/google/"
        ]
        result = subprocess.run(command, capture_output=True, text=True, check=False, timeout=600)
        
        for line in result.stdout.strip().split('\n'):
            if not line: continue
            try:
                nuclei_finding = json.loads(line)
                findings.append({
                    "type": f"Nuclei: {nuclei_finding.get('info', {}).get('name', 'Unknown')}",
                    "severity": nuclei_finding.get('info', {}).get('severity', 'info').upper(),
                    "url": nuclei_finding.get('matched-at', 'N/A'),
                    "evidence": nuclei_finding.get('info', {}).get('description', 'N/A'),
                    "poc": f"nuclei -u {nuclei_finding.get('host')} -t {nuclei_finding.get('template-id')}"
                })
            except json.JSONDecodeError:
                print(f"[Nuclei] Warning: Could not parse JSON line: {line.strip()}")

        print(f"[Nuclei] Scan finished. Found {len(findings)} issues.")
        return findings

    except (subprocess.CalledProcessError, FileNotFoundError) as e:
        print(f"[Nuclei] Error running nuclei: {e}")
        return []


def run_dalfox(
    target_url: str, 
    auth: Optional[Dict[str, Any]] = None, 
    allowed_xss_types: Optional[List[str]] = None
) -> List[Dict[str, Any]]:
    """
    Runs Dalfox with a pentester-approved command structure for effective XSS scanning,
    including context-aware fuzzing and blind XSS detection via the OOB service.
    """
    print(f"[Dalfox] Starting XSS scan on: {target_url}")
    findings = []
    
    # 1. SETUP BLIND XSS DETECTION
    payload_domain, secret_token = oob_client.generate_oob_payload()
    oob_client.register_token(secret_token)
    
    try:
        # 2. BUILD THE PENTESTER'S COMMAND
        command = [
            "dalfox", "url", target_url,
            "--format", "json",
            "--silence",
            "--context-aware",        # Use smart, context-specific payloads
            "-b", payload_domain,     # Set the Blind XSS callback server
            "--skip-mining-dict",     # Optimize for speed; our crawler is better
            "--skip-bav",
            "--timeout", "15",        # A slightly more generous timeout
        ]

        if auth:
            method, creds = auth.get("method"), auth.get("credentials")
            if method == "cookie" and creds:
                command.extend(["-C", f"{creds.get('name')}={creds.get('value')}"])
            elif method == "bearer" and creds:
                command.extend(["-H", f"Authorization: Bearer {creds.get('token')}"])

        # 3. EXECUTE DALFOX
        process = subprocess.run(command, capture_output=True, text=True, check=False, timeout=600)

        # 4. PARSE RESULTS FROM STDOUT (Reflected, Stored, DOM XSS)
        if process.stdout:
            try:
                dalfox_results = json.loads(process.stdout)
                
                # --- THE FIX ---
                # Dalfox JSON output can be an object {"vulnerabilities": [...]} or just a list [...].
                # This handles both cases gracefully to prevent the 'list.get()' error.
                vulnerabilities = []
                if isinstance(dalfox_results, dict):
                    vulnerabilities = dalfox_results.get("vulnerabilities", [])
                elif isinstance(dalfox_results, list):
                    vulnerabilities = dalfox_results
                # --- END FIX ---
                
                for data in vulnerabilities:
                    vuln_type = data.get("type", "generic").lower()
                    
                    if allowed_xss_types and vuln_type not in allowed_xss_types:
                        continue
                    
                    findings.append({
                        "type": f"XSS ({vuln_type.capitalize()})", "severity": "HIGH",
                        "url": data.get("url"), "payload": data.get("payload"),
                        "evidence": f"Dalfox confirmed XSS in parameter: '{data.get('param', 'N/A')}'. Method: {data.get('method', 'N/A')}.",
                        "poc": data.get("poc", {}).get("curl", "PoC not available")
                    })

            except json.JSONDecodeError:
                print(f"[Dalfox] CRITICAL: Dalfox output was not valid JSON for {target_url}. Output: {process.stdout}")

        if process.stderr:
            print(f"[Dalfox] Stderr for {target_url}: {process.stderr.strip()}")

        # 5. VERIFY BLIND XSS INTERACTION
        if oob_client.verify_oob_interaction(secret_token):
            print(f"[Dalfox] CONFIRMED Blind XSS interaction for {target_url}")
            findings.append({
                "type": "Blind Cross-Site Scripting (XSS)",
                "severity": "CRITICAL",
                "url": target_url,
                "payload": f"Payload contained a callback to {payload_domain}",
                "evidence": "A Blind XSS payload was executed and made a callback to our OOB server. This indicates the payload was stored and executed in a different context (e.g., an admin panel).",
                "poc": f"Review application logs or user-generated content areas to find where a payload containing '{payload_domain}' was stored."
            })
            
        return findings
        
    except (subprocess.CalledProcessError, subprocess.TimeoutExpired) as e:
        print(f"[Dalfox] Error running dalfox on {target_url}: {e}")
        return []