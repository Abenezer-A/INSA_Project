import time
import json
import asyncio
from datetime import datetime
from sqlalchemy.orm import Session, joinedload
from playwright.async_api import async_playwright
from urllib.parse import urlparse

# Local application imports
from app.db import models, schemas, session as db_session
from app.services.crawler import SiteCrawler
from app.services import oob_client, gemini_analyzer, fingerprinter
from app.services.websockets import manager
from app.services.vulnerabilities import (
    checks_sql_injection, checks_xss, checks_bola, checks_ssrf,
    checks_open_redirect, check_headers, checks_path_traversal,
    checks_host_header, checks_command_injection, checks_ssti,
    advanced_sqli_checker
)
from app.services.vulnerabilities.common.utils import is_login_form

def get_scan_and_check_status(db: Session, scan_id: int) -> models.Scan:
    """Helper to fetch the current scan and check if it's been cancelled."""
    db.expire_all() # Ensure we get the latest status from the DB
    db_scan = db.query(models.Scan).filter(models.Scan.id == scan_id).first()
    if not db_scan or db_scan.status != models.ScanStatus.RUNNING:
        return None
    return db_scan

async def broadcast_scan_update(db: Session, scan_id: int):
    """Fetches the latest scan data and broadcasts it via WebSocket."""
    db_scan = db.query(models.Scan).options(
        joinedload(models.Scan.target),
        joinedload(models.Scan.vulnerabilities)
    ).filter(models.Scan.id == scan_id).first()
    if db_scan:
        scan_schema = schemas.Scan.model_validate(db_scan)
        await manager.broadcast(scan_schema.model_dump())

def save_vulnerability(db: Session, scan_id: int, finding: dict):
    if not isinstance(finding, dict): return
    ai_analysis_report = gemini_analyzer.analyze_vulnerability(finding)
    try:
        severity_enum = models.VulnerabilitySeverity[finding.get("severity", "INFO").upper()]
    except KeyError:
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
    potential_oob_findings = []
    
    for finding in advanced_sqli_checker.check_advanced_sqli(url, verify_ssl, auth=auth_config):
        save_vulnerability(db, scan_id, finding)
        await broadcast_scan_update(db, scan_id)

    check_functions = [
        checks_sql_injection.check_sql_injection_in_url,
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
                    await broadcast_scan_update(db, scan_id)
        except Exception as e:
            print(f"[Orchestrator] Error running {func.__name__} on {url}: {e}")
            
    return potential_oob_findings

async def run_full_scan(scan_id: int, target_url: str):
    db = db_session.SessionLocal()
    db_scan = db.query(models.Scan).options(joinedload(models.Scan.target)).filter(models.Scan.id == scan_id).first()
    if not db_scan:
        db.close()
        return

    p = await async_playwright().start()
    browser = None

    try:
        db_scan.status = models.ScanStatus.RUNNING
        db.commit()
        await broadcast_scan_update(db, scan_id)

        target_config = db_scan.target
        verify_ssl = target_config.verify_ssl
        auth_config_raw = json.loads(target_config.auth_credentials) if target_config.auth_method and target_config.auth_credentials else None
        auth_config = {"method": target_config.auth_method, "credentials": auth_config_raw} if auth_config_raw else None
        
        print(f"[Orchestrator] === Starting Scan #{scan_id} ===")
        print("[Orchestrator] Phase 1: Initializing Browser and Fingerprinting...")
        
        browser = await p.chromium.launch(headless=True)
        context = await browser.new_context(ignore_https_errors=not verify_ssl)
        page = await context.new_page()

        if auth_config:
            method = auth_config.get("method")
            creds = auth_config.get("credentials")
            if method == "cookie" and creds:
                domain = urlparse(target_url).netloc
                await context.add_cookies([{"name": creds["name"], "value": creds["value"], "domain": domain, "path": "/"}])
            elif method == "form" and creds:
                temp_crawler = SiteCrawler(base_url=target_url)
                await temp_crawler._perform_form_login(page, creds)
        
        await page.goto(target_url)
        fp = fingerprinter.Fingerprinter(target_url, verify_ssl, auth_config)
        tech_stack = await fp.fingerprint(page)
        
        print("[Orchestrator] Phase 2: Crawling...")
        crawler = SiteCrawler(base_url=target_url, auth_creds=auth_config)
        discovered_assets = await crawler.crawl(verify_ssl=verify_ssl, page=page)
        
        db_scan.discovered_assets = discovered_assets
        db.commit()
        await broadcast_scan_update(db, scan_id)
        
        for finding in check_headers.check_missing_security_headers(target_url, verify_ssl, auth=auth_config):
            save_vulnerability(db, scan_id, finding)
        await broadcast_scan_update(db, scan_id)

        all_potential_oob_findings, all_injected_probes = [], {}
        
        print(f"[Orchestrator] Phase 3: Active Scanning...")
        
        for url in discovered_assets.get("links", []):
            if not get_scan_and_check_status(db, scan_id): return
            print(f"[+] Scanning URL: {url}")
            oob_findings = await run_scan_on_url(db, scan_id, url, verify_ssl, auth_config, tech_stack)
            all_potential_oob_findings.extend(oob_findings)

        for form_details in discovered_assets.get("forms", []):
            if not get_scan_and_check_status(db, scan_id): return
            base_url = form_details['url']
            
            if is_login_form(form_details):
                for finding in checks_sql_injection.check_sqli_in_login_form(base_url, form_details, verify_ssl, auth=auth_config):
                    save_vulnerability(db, scan_id, finding)
            else:
                for finding in checks_sql_injection.check_sqli_in_form(base_url, form_details, verify_ssl, auth=auth_config):
                    save_vulnerability(db, scan_id, finding)
                injected = checks_xss.inject_stored_xss_probes(base_url, form_details, verify_ssl, auth=auth_config)
                all_injected_probes.update(injected)

            for finding in checks_xss.check_xss_in_form(base_url, form_details, verify_ssl, auth=auth_config):
                save_vulnerability(db, scan_id, finding)
            all_potential_oob_findings.extend(checks_ssrf.check_ssrf_in_form(base_url, form_details, verify_ssl, auth=auth_config))
            await broadcast_scan_update(db, scan_id)

        # Scan Discovered JSON Endpoints
        for endpoint in discovered_assets.get("json_endpoints", []):
            if not get_scan_and_check_status(db, scan_id): return
            print(f"[+] Scanning JSON Endpoint: {endpoint.get('method')} {endpoint.get('url')}")
            findings = checks_sql_injection.check_json_auth_bypass(endpoint, verify_ssl, auth=auth_config)
            for finding in findings:
                save_vulnerability(db, scan_id, finding)
                await broadcast_scan_update(db, scan_id)
        
        if all_injected_probes:
            print(f"[Orchestrator] Phase 4: Re-crawling for Stored XSS...")
            
            async def detection_handler(url, content):
                for probe, details in all_injected_probes.items():
                    if probe in content:
                        save_vulnerability(db, scan_id, {
                            "type": "Stored Cross-Site Scripting", "severity": "High", "url": url,
                            "payload": probe,
                            "evidence": f"Probe injected via form at {details['injection_url']} was found rendered here.",
                            "poc": details['poc']
                        })
                        await broadcast_scan_update(db, scan_id)
            
            detector_crawler = SiteCrawler(base_url=target_url, auth_creds=auth_config)
            await detector_crawler.crawl(verify_ssl=verify_ssl, page=page, page_content_handler=detection_handler)

        if all_potential_oob_findings:
            print(f"[Orchestrator] Phase 5: Verifying OOB findings...")
            await asyncio.sleep(10)
            for potential in all_potential_oob_findings:
                if oob_client.verify_oob_interaction(potential['token']):
                    confirmed_finding = {k: v for k, v in potential.items() if k != 'token'}
                    confirmed_finding['evidence'] = f"OOB Interaction received for payload '{potential['payload']}'."
                    save_vulnerability(db, scan_id, confirmed_finding)
                    await broadcast_scan_update(db, scan_id)

        db_scan = get_scan_and_check_status(db, scan_id)
        if db_scan: db_scan.status = models.ScanStatus.COMPLETED

    except Exception as e:
        print(f"[Orchestrator] FATAL ERROR during scan #{scan_id}: {e}")
        import traceback; traceback.print_exc()
        db_scan = db.query(models.Scan).filter(models.Scan.id == scan_id).first()
        if db_scan: db_scan.status = models.ScanStatus.FAILED
    
    finally:
        if browser: await browser.close()
        await p.stop()
        db_scan = db.query(models.Scan).filter(models.Scan.id == scan_id).first()
        if db_scan:
            db_scan.completed_at = datetime.utcnow()
            db.commit()
            print(f"[Orchestrator] === Scan #{scan_id} Finalized with status: {db_scan.status.name} ===")
            await broadcast_scan_update(db, scan_id)
        db.close()