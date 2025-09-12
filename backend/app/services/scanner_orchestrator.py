import time
import json
import re
import asyncio
from datetime import datetime
from sqlalchemy.orm import Session, joinedload
from playwright.async_api import async_playwright

# Local application imports
from app.db import models, session as db_session
from app.services.crawler import SiteCrawler
from app.services import oob_client, gemini_analyzer, fingerprinter
from app.services.vulnerabilities import (
    checks_sql_injection, checks_nosql_injection, checks_xss,
    checks_dom_xss, checks_bola, checks_file_upload, checks_ssrf,
    checks_json_injection, checks_open_redirect, check_headers,
    checks_path_traversal, checks_host_header, checks_command_injection, checks_ssti
)
from app.services.vulnerabilities.common.utils import is_login_form

def save_vulnerability(db: Session, scan_id: int, finding: dict):
    if not isinstance(finding, dict):
        return

    ai_analysis_report = gemini_analyzer.analyze_vulnerability(finding)
    
    try:
        severity_str = finding.get("severity", "INFO").upper()
        severity_enum = models.VulnerabilitySeverity[severity_str]
    except KeyError:
        print(f"[Orchestrator] WARNING: Invalid severity '{finding.get('severity')}' provided. Defaulting to INFO.")
        severity_enum = models.VulnerabilitySeverity.INFO

    db_vuln = models.Vulnerability(
        scan_id=scan_id, type=finding.get("type", "Unknown"),
        severity=severity_enum, url=str(finding.get("url", "")),
        payload=str(finding.get("payload", "")),
        evidence=ai_analysis_report,
        poc=finding.get("poc")
    )
    db.add(db_vuln)
    db.commit()

async def run_scan_on_url(db: Session, scan_id: int, url: str, verify_ssl: bool, auth_config: dict, tech_stack: list):
    """Runs all relevant checks concurrently on a single URL."""
    potential_oob_findings = []

    # MODIFIED: Removed the noisy check_headers from this per-URL function
    check_functions = [
        checks_sql_injection.check_sql_injection_in_url,
        checks_sql_injection.check_boolean_based_sqli_in_url,
        checks_xss.check_xss_in_url,
        checks_bola.check_bola_in_url_path,
        checks_open_redirect.check_open_redirect,
        checks_path_traversal.check_path_traversal,
        checks_command_injection.check_command_injection,
        checks_ssti.check_ssti,
        checks_ssrf.check_ssrf_in_url,
        checks_ssrf.check_ssrf_in_headers,
        checks_host_header.check_host_header_injection,
    ]

    for func in check_functions:
        try:
            results = func(url, verify_ssl, auth=auth_config)
            for finding in results:
                if 'token' in finding:
                    potential_oob_findings.append(finding)
                else:
                    save_vulnerability(db, scan_id, finding)
        except Exception as e:
            print(f"[Orchestrator] Error running check {func.__name__} on {url}: {e}")
            
    return potential_oob_findings

async def run_full_scan(scan_id: int, target_url: str):
    db = db_session.SessionLocal()
    
    db_scan = db.query(models.Scan).options(joinedload(models.Scan.target)).filter(models.Scan.id == scan_id).first()
    if not db_scan:
        db.close()
        return

    try:
        db_scan.status = models.ScanStatus.RUNNING
        db.commit()

        target_config = db_scan.target
        verify_ssl = target_config.verify_ssl
        auth_config = None
        if target_config.auth_method and target_config.auth_credentials:
            auth_config = {"method": target_config.auth_method, "credentials": json.loads(target_config.auth_credentials)}

        print(f"[Orchestrator] === Starting Scan #{db_scan.id} ===")
        
        print("[Orchestrator] Phase 1: Crawling and Fingerprinting target...")
        crawler = SiteCrawler(base_url=target_url, auth_creds=auth_config)
        discovered_assets = await crawler.crawl(verify_ssl=verify_ssl)
        
        tech_stack = []
        async with async_playwright() as p:
            browser = await p.chromium.launch()
            page = await browser.new_page()
            await page.goto(target_url)
            fp = fingerprinter.Fingerprinter(target_url, verify_ssl, auth_config)
            tech_stack = await fp.fingerprint(page)
            await browser.close()
        
        # --- NEW: Perform host-level checks ONCE ---
        print("[Orchestrator] Performing host-level checks...")
        for finding in check_headers.check_missing_security_headers(target_url, verify_ssl, auth=auth_config):
            save_vulnerability(db, scan_id, finding)

        all_potential_oob_findings = []
        print(f"[Orchestrator] Phase 2: Running checks on {len(discovered_assets.get('links', []))} URLs and {len(discovered_assets.get('forms', []))} forms...")
        
        for url in discovered_assets.get("links", []):
            print(f"[+] Scanning URL: {url}")
            oob_findings = await run_scan_on_url(db, scan_id, url, verify_ssl, auth_config, tech_stack)
            all_potential_oob_findings.extend(oob_findings)

        for form_details in discovered_assets.get("forms", []):
            base_url = form_details['url']
            
            if is_login_form(form_details):
                print(f"[+] Running LOGIN-SPECIFIC checks on form at: {base_url}")
                for finding in checks_sql_injection.check_sqli_in_login_form(base_url, form_details, verify_ssl, auth=auth_config):
                    save_vulnerability(db, scan_id, finding)
                for finding in checks_sql_injection.check_sqli_bypass_in_login_form(base_url, form_details, verify_ssl, auth=auth_config):
                    save_vulnerability(db, scan_id, finding)
            else:
                print(f"[+] Running GENERIC SQLi checks on form at: {base_url}")
                for finding in checks_sql_injection.check_sqli_in_form(base_url, form_details, verify_ssl, auth=auth_config):
                    save_vulnerability(db, scan_id, finding)

            print(f"[+] Running generic XSS and SSRF checks on form at: {base_url}")
            for finding in checks_xss.check_xss_in_form(base_url, form_details, verify_ssl, auth=auth_config):
                save_vulnerability(db, scan_id, finding)
            all_potential_oob_findings.extend(checks_ssrf.check_ssrf_in_form(base_url, form_details, verify_ssl, auth=auth_config))

        if all_potential_oob_findings:
            print(f"[Orchestrator] Phase 3: Verifying {len(all_potential_oob_findings)} potential OOB findings...")
            time.sleep(10)
            for potential in all_potential_oob_findings:
                if oob_client.verify_oob_interaction(potential['token']):
                    confirmed_finding = potential.copy(); confirmed_finding.pop('token')
                    confirmed_finding['evidence'] = confirmed_finding.get('evidence') or f"OOB Interaction received for payload '{potential['payload']}'."
                    save_vulnerability(db, scan_id, confirmed_finding)

        db_scan.status = models.ScanStatus.COMPLETED

    except Exception as e:
        print(f"[Orchestrator] FATAL ERROR during scan #{db_scan.id}: {e}")
        import traceback
        traceback.print_exc()
        if db_scan: db_scan.status = models.ScanStatus.FAILED
    
    finally:
        if db_scan:
            db_scan.completed_at = datetime.utcnow()
            db.commit()
            print(f"[Orchestrator] === Scan #{db_scan.id} Finalized with status: {db_scan.status.name} ===")
        db.close()