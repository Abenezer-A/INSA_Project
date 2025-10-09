from sqlalchemy.orm import Session
from typing import List, Dict, Set
from app.db import models

def correlate_findings(db: Session, scan: models.Scan):
    """
    Analyzes all found vulnerabilities for a scan and creates correlated attack paths.
    """
    print(f"[Attack Path Analyzer] Correlating findings for scan #{scan.id}")
    vulnerabilities = scan.vulnerabilities
    
    # Rule 1: Stored XSS leading to Admin Account Takeover
    # ---------------------------------------------------
    # Condition: A Stored XSS is found, AND the crawler discovered an endpoint that
    # appears to be an admin panel.
    
    stored_xss_vulns = [v for v in vulnerabilities if "xss" in v.type.lower() and "stored" in v.type.lower()]
    
    admin_endpoints = []
    if scan.discovered_assets and scan.discovered_assets.get('links'):
        admin_keywords = ['/admin', '/dashboard', '/panel', '/management']
        admin_endpoints = [link for link in scan.discovered_assets['links'] if any(kw in link for kw in admin_keywords)]

    if stored_xss_vulns and admin_endpoints:
        title = "Stored XSS leading to potential Admin Account Takeover"
        description = (
            "A Stored Cross-Site Scripting (XSS) vulnerability was found. "
            "This allows an attacker to inject a malicious script that will be executed by other users, including administrators.\n\n"
            "Combined with the discovery of an administrative interface, this creates a high-impact attack path:\n"
            f"1. Attacker injects a malicious script payload (e.g., `{stored_xss_vulns[0].payload}`) via the vulnerable page at {stored_xss_vulns[0].url}.\n"
            "2. An administrator logs into the application and views the page containing the stored payload.\n"
            f"3. The script executes in the administrator's browser, potentially stealing their session cookie or performing actions on their behalf within the admin panel (e.g., at `{admin_endpoints[0]}`).\n\n"
            "This could lead to a full compromise of the application."
        )
        
        save_attack_path(db, scan.id, title, description, models.VulnerabilitySeverity.CRITICAL)

    # Rule 2: Leaked API Key providing access to Sensitive Data
    # -------------------------------------------------------
    # Condition: A secret/API key is found in JS, AND an API endpoint was discovered
    # that likely contains user data.
    
    leaked_secrets = [v for v in vulnerabilities if "Leaked Secret" in v.type]
    api_endpoints = []
    if scan.discovered_assets and scan.discovered_assets.get('json_endpoints'):
        user_data_keywords = ['/api/users', '/api/accounts', '/api/v1/data']
        api_endpoints = [ep['url'] for ep in scan.discovered_assets['json_endpoints'] if any(kw in ep['url'] for kw in user_data_keywords)]

    if leaked_secrets and api_endpoints:
        title = "Leaked API Key could lead to Sensitive Data Exposure"
        description = (
            f"A potentially sensitive API key or secret was discovered within a public JavaScript file: `{leaked_secrets[0].url}`.\n\n"
            "This key could be used by an attacker to directly query sensitive API endpoints, bypassing traditional web-based authentication.\n\n"
            f"1. Attacker extracts the key from the JavaScript source code.\n"
            f"2. Attacker uses the key to make authenticated requests to discovered API endpoints, such as `{api_endpoints[0]}`.\n"
            "3. If the key grants sufficient privileges, the attacker could access or exfiltrate sensitive user data."
        )
        save_attack_path(db, scan.id, title, description, models.VulnerabilitySeverity.HIGH)
        
    print(f"[Attack Path Analyzer] Finished correlation for scan #{scan.id}")


def save_attack_path(db: Session, scan_id: int, title: str, description: str, severity: models.VulnerabilitySeverity):
    """Saves a new attack path to the database if it doesn't already exist."""
    existing_path = db.query(models.AttackPath).filter_by(scan_id=scan_id, title=title).first()
    if not existing_path:
        db_path = models.AttackPath(
            scan_id=scan_id,
            title=title,
            description=description,
            severity=severity
        )
        db.add(db_path)
        db.commit()