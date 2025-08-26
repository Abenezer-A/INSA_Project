import time
import json
import re
from datetime import datetime
from sqlalchemy.orm import Session, joinedload
from playwright.async_api import async_playwright

# Local application imports
from app.db import models, session as db_session
from app.services.crawler import SiteCrawler
from app.services import oob_client
from app.services.fingerprinter import Fingerprinter
from app.services.vulnerabilities import (
    checks_sql_injection,
    checks_nosql_injection,
    checks_xss,
    checks_dom_xss,
    checks_bola,
    checks_file_upload,
    checks_ssrf,
    checks_json_injection,
    checks_open_redirect,
    check_headers
)

# Lists of technologies to guide the scanner's injection logic
SQL_TECHNOLOGIES = ["MySQL", "PostgreSQL", "Microsoft SQL Server", "Oracle", "Django"]
NOSQL_TECHNOLOGIES = ["MongoDB"]

def save_vulnerability(db: Session, scan_id: int, finding: dict):
    """
    Saves a vulnerability finding, including its Proof-of-Concept, to the database.
    """
    poc = finding.get("poc")
    db_vuln = models.Vulnerability(
        scan_id=scan_id,
        type=finding.get("type", "Unknown"),
        severity=finding.get("severity", "Info"),
        url=finding.get("url", ""),
        payload=str(finding.get("payload", "")),
        evidence=finding.get("evidence", ""),
        poc=poc
    )
    db.add(db_vuln)
    db.commit()


async def run_full_scan(scan_id: int, target_url: str):
    """
    The main orchestrator for running a complete scan. It manages the entire workflow
    based on the selected scan profile, with full authentication and error handling.
    """
    db = db_session.SessionLocal()
    dom_xss_scanner = None
    injected_xss_probes = {}
    
    db_scan = db.query(models.Scan).options(joinedload(models.Scan.target)).filter(models.Scan.id == scan_id).first()
    if not db_scan:
        print(f"[Orchestrator] ERROR: Scan ID #{scan_id} not found.")
        db.close()
        return

    try:
        # --- Step 1: Prepare Scan Configuration ---
        target_config = db_scan.target
        verify_ssl = target_config.verify_ssl
        scan_profile = db_scan.profile.name
        auth_config = None
        if target_config.auth_method and target_config.auth_credentials:
            try:
                auth_config = {"method": target_config.auth_method, "credentials": json.loads(target_config.auth_credentials)}
            except json.JSONDecodeError:
                print(f"[Orchestrator] WARNING: Could not parse auth_credentials for scan #{scan_id}.")

        print(f"[Orchestrator] === Starting Scan #{scan_id} with Profile: {scan_profile} ===")
        
        # --- Step 2: Initialize Class-Based Scanners (if needed by profile) ---
        if scan_profile in ["FULL", "INJECTION_ONLY"]:
            dom_xss_scanner = checks_dom_xss.DOMXSSScanner(verify_ssl=verify_ssl, auth=auth_config)
            await dom_xss_scanner.start()

        # --- Step 3: Discovery Crawl ---
        print("[Orchestrator] Phase 1: Crawling target to map the application...")
        discovery_crawler = SiteCrawler(base_url=target_url, auth_creds=auth_config)
        discovered_assets = await discovery_crawler.crawl(verify_ssl=verify_ssl)
        
        discovered_links = discovered_assets.get("links", [])
        discovered_forms = discovered_assets.get("forms", [])
        discovered_json_endpoints = discovered_assets.get("json_endpoints", [])
        
        # --- Step 4: Fingerprinting Phase ---
        print("[Orchestrator] Phase 2: Fingerprinting target technologies...")
        tech_stack = {}
        async with async_playwright() as p:
            browser = await p.chromium.launch(headless=True)
            context = await browser.new_context(ignore_https_errors=not verify_ssl)
            page = await context.new_page()
            await page.goto(target_url, wait_until="domcontentloaded", timeout=10000)
            fingerprinter = Fingerprinter(base_url=target_url, verify_ssl=verify_ssl, auth=auth_config)
            tech_stack = await fingerprinter.run(page)
            await context.close()
            await browser.close()
        
        detected_techs = tech_stack.get("technologies", [])
        is_sql_db_detected = any(tech in SQL_TECHNOLOGIES for tech in detected_techs)
        is_nosql_db_detected = any(tech in NOSQL_TECHNOLOGIES for tech in detected_techs)

        # --- Step 5: Active Scanning Phase (conditional on profile) ---
        print(f"[Orchestrator] Phase 3: Running '{scan_profile}' profile checks...")
        
        # For 'INJECTION_ONLY' profile, force injection checks even if fingerprinting fails.
        run_sql_checks = (scan_profile == "INJECTION_ONLY") or is_sql_db_detected
        run_nosql_checks = (scan_profile == "INJECTION_ONLY") or is_nosql_db_detected

        potential_oob_findings = []

        for link in discovered_links:
            if scan_profile in ["FULL", "PASSIVE"]:
                for finding in check_headers.check_missing_security_headers(link, verify_ssl, auth=auth_config): save_vulnerability(db, scan_id, finding)
            
            if scan_profile in ["FULL", "INJECTION_ONLY"]:
                if run_sql_checks:
                    print(f"[Orchestrator] Running SQLi checks on URL: {link}")
                    for finding in checks_sql_injection.check_sql_injection_in_url(link, verify_ssl, auth=auth_config): save_vulnerability(db, scan_id, finding)
                    for finding in checks_sql_injection.check_boolean_based_sqli_in_url(link, verify_ssl, auth=auth_config): save_vulnerability(db, scan_id, finding)
                    for finding in checks_sql_injection.check_time_based_sqli_in_url(link, verify_ssl, auth=auth_config): save_vulnerability(db, scan_id, finding)
                
                if run_nosql_checks:
                    print(f"[Orchestrator] Running NoSQLi checks on URL: {link}")
                    for finding in checks_nosql_injection.check_nosql_injection_in_url(link, verify_ssl, auth=auth_config): save_vulnerability(db, scan_id, finding)

                for finding in checks_xss.check_xss_in_url(link, verify_ssl, auth=auth_config): save_vulnerability(db, scan_id, finding)
                if dom_xss_scanner:
                    for finding in await dom_xss_scanner.check_url(link): save_vulnerability(db, scan_id, finding)
                for finding in checks_bola.check_bola_in_url_path(link, verify_ssl, auth=auth_config): save_vulnerability(db, scan_id, finding)
                for finding in checks_open_redirect.check_open_redirect(link, verify_ssl, auth=auth_config): save_vulnerability(db, scan_id, finding)
                potential_oob_findings.extend(checks_ssrf.check_ssrf_in_url(link, verify_ssl, auth=auth_config))
                potential_oob_findings.extend(checks_ssrf.check_ssrf_in_headers(link, verify_ssl, auth=auth_config))
            time.sleep(0.1)

        if scan_profile in ["FULL", "INJECTION_ONLY"]:
            for form_details in discovered_forms:
                base_url = form_details['url']
                if run_sql_checks:
                    print(f"[Orchestrator] Running SQLi checks on form at: {base_url}")
                    for finding in checks_sql_injection.check_sqli_in_form(base_url, form_details, verify_ssl, auth=auth_config): save_vulnerability(db, scan_id, finding)
                    for finding in checks_sql_injection.check_time_based_sqli_in_form(base_url, form_details, verify_ssl, auth=auth_config): save_vulnerability(db, scan_id, finding)
                
                if run_nosql_checks:
                    print(f"[Orchestrator] Running NoSQLi checks on form at: {base_url}")
                    for finding in checks_nosql_injection.check_nosql_injection_in_form(base_url, form_details, verify_ssl, auth=auth_config): save_vulnerability(db, scan_id, finding)

                for finding in checks_xss.check_xss_in_form(base_url, form_details, verify_ssl, auth=auth_config): save_vulnerability(db, scan_id, finding)
                for finding in checks_file_upload.check_unrestricted_file_upload(base_url, form_details, verify_ssl, auth=auth_config): save_vulnerability(db, scan_id, finding)
                potential_oob_findings.extend(checks_ssrf.check_ssrf_in_form(base_url, form_details, verify_ssl, auth=auth_config))
                probes = checks_xss.inject_stored_xss_probes(form_details, verify_ssl, auth=auth_config)
                injected_xss_probes.update(probes)
                time.sleep(0.1)

            for endpoint in discovered_json_endpoints:
                for finding in checks_json_injection.check_injections_in_json_body(
                    url=endpoint['url'], method=endpoint['method'], json_body=endpoint['json_body'],
                    verify_ssl=verify_ssl, auth=auth_config
                ): save_vulnerability(db, scan_id, finding)
                time.sleep(0.1)
        
        # --- Step 6: Detection (Re-Crawl) Phase for Stored XSS ---
        if scan_profile in ["FULL", "INJECTION_ONLY"] and injected_xss_probes:
            print(f"[Orchestrator] Phase 4: Re-crawling site to detect {len(injected_xss_probes)} stored probes...")
            probe_regex = re.compile(f"({'|'.join(re.escape(p) for p in injected_xss_probes.keys())})")
            def detection_handler(visited_url: str, content: str):
                found_probes = probe_regex.findall(content)
                for probe in found_probes:
                    if probe in injected_xss_probes:
                        injection_info = injected_xss_probes[probe]
                        finding = {
                            "type": "Stored Cross-Site Scripting", "severity": "High",
                            "url": visited_url, "payload": probe,
                            "evidence": f"Probe injected via {injection_info['injection_url']} (param: {injection_info['injection_param']}) was found rendered at this URL.",
                            "poc": injection_info['poc']
                        }
                        save_vulnerability(db, scan_id, finding)
                        del injected_xss_probes[probe]
            
            detection_crawler = SiteCrawler(base_url=target_url, auth_creds=auth_config)
            detection_crawler.discovered_links = set(discovered_links)
            await detection_crawler.crawl(verify_ssl=verify_ssl, page_content_handler=detection_handler)

        # --- Step 7: OOB Verification Phase ---
        if scan_profile in ["FULL", "INJECTION_ONLY"] and potential_oob_findings:
            print(f"[Orchestrator] Phase 5: Verifying {len(potential_oob_findings)} potential OOB findings...")
            time.sleep(5) 
            for potential in potential_oob_findings:
                if oob_client.verify_oob_interaction(potential['token']):
                    confirmed_finding = potential.copy()
                    confirmed_finding.pop('token')
                    confirmed_finding['evidence'] = confirmed_finding.get('evidence') or f"An interaction was received by the OOB server for payload '{potential['payload']}'."
                    save_vulnerability(db, scan_id, confirmed_finding)

        db_scan.status = models.ScanStatus.COMPLETED

    except Exception as e:
        print(f"[Orchestrator] FATAL ERROR during scan #{scan_id}: {e}")
        import traceback
        traceback.print_exc()
        if db_scan: db_scan.status = models.ScanStatus.FAILED
    
    finally:
        # --- Step 8: Guaranteed Teardown ---
        if dom_xss_scanner: await dom_xss_scanner.close()
        if db_scan:
            db_scan.completed_at = datetime.utcnow()
            db.commit()
            print(f"[Orchestrator] === Scan #{scan_id} Finalized with status: {db_scan.status.name} ===")
        db.close()
