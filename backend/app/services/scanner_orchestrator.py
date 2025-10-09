import time
import json
import asyncio
from datetime import datetime
from sqlalchemy.orm import Session, joinedload
from playwright.async_api import async_playwright
from urllib.parse import urlparse, urljoin
import httpx

from app.db import models, schemas, session as db_session
from app.services.crawler import SiteCrawler
from app.services import (
    gemini_analyzer, fingerprinter, external_tools,
    sqlmap_wrapper, js_analyzer, attack_path_analyzer
)
from app.services.vulnerabilities import (checks_bola, checks_mass_assignment, checks_file_upload,
                                          checks_jwt, checks_header_security, checks_logic_flaws, checks_dom_xss,
                                          checks_auth_bypass, checks_js_sinks)
from app.services.common.utils import get_authenticated_async_session, is_login_form
from app.services.websockets import manager


def get_scan_and_check_status(db: Session, scan_id: int) -> models.Scan:
    """Helper to fetch the latest scan status from the DB. Returns None if cancelled."""
    db.expire_all() # Ensure we get the latest status from the DB
    db_scan = db.query(models.Scan).filter(models.Scan.id == scan_id).first()
    if not db_scan or db_scan.status not in [models.ScanStatus.RUNNING, models.ScanStatus.STARTED]:
        print(f"[Orchestrator] Stop signal received for scan #{scan_id}. Terminating.")
        return None
    return db_scan

async def fetch_and_broadcast_scan_state(db: Session, scan_id: int):
    """Fetches the latest full scan state and broadcasts it via WebSocket."""
    db_scan = db.query(models.Scan).options(
        joinedload(models.Scan.target),
        joinedload(models.Scan.vulnerabilities),
        joinedload(models.Scan.attack_paths)
    ).filter(models.Scan.id == scan_id).first()
    if db_scan:
        scan_schema = schemas.Scan.model_validate(db_scan)
        await manager.broadcast(scan_schema.model_dump())

async def log_and_broadcast(db: Session, scan_id: int, message: str):
    """Logs a new activity, updates the DB, and broadcasts the new state."""
    db_scan = db.query(models.Scan).filter(models.Scan.id == scan_id).first()
    if db_scan:
        db_scan.current_activity = message
        if db_scan.activity_log is None: db_scan.activity_log = []
        log_entry = {"timestamp": datetime.utcnow().isoformat(), "message": message}
        db_scan.activity_log = db_scan.activity_log + [log_entry]
        db.commit()
        await fetch_and_broadcast_scan_state(db, scan_id)

def save_vulnerability(db: Session, scan_id: int, finding: dict):
    """Saves a single vulnerability finding to the database."""
    if not isinstance(finding, dict): return
    ai_analysis_report = gemini_analyzer.analyze_vulnerability(finding)
    try:
        severity_enum = models.VulnerabilitySeverity[finding.get("severity", "INFO").upper()]
    except KeyError:
        severity_enum = models.VulnerabilitySeverity.INFO
    db_vuln = models.Vulnerability(
        scan_id=scan_id, type=finding.get("type", "Unknown"), severity=severity_enum,
        url=str(finding.get("url", "")), payload=str(finding.get("payload", "")),
        evidence=ai_analysis_report, poc=finding.get("poc")
    )
    db.add(db_vuln)
    db.commit()

async def run_full_scan(scan_id: int, target_url: str):
    """The main function that orchestrates the entire scanning process."""
    db = db_session.SessionLocal()
    db_scan = db.query(models.Scan).options(joinedload(models.Scan.target)).filter(models.Scan.id == scan_id).first()
    if not db_scan:
        db.close()
        return

    p = await async_playwright().start()
    browser = None
    try:
        db_scan.status = models.ScanStatus.RUNNING
        await log_and_broadcast(db, scan_id, "Initializing scan...")
        target_config = db_scan.target
        verify_ssl = target_config.verify_ssl
        auth_config_raw = json.loads(target_config.auth_credentials) if target_config.auth_method and target_config.auth_credentials else None
        auth_config = {"method": target_config.auth_method, "credentials": auth_config_raw} if auth_config_raw else None
        scan_types = set(db_scan.scan_types or [])
        print(f"[Orchestrator] === Starting Scan #{scan_id} with types: {scan_types} ===")
        await log_and_broadcast(db, scan_id, f"Scan started for {target_url}")

        # --- Phase 1: Reconnaissance ---
        await log_and_broadcast(db, scan_id, "Fingerprinting web technologies...")
        fingerprinter_instance = fingerprinter.Fingerprinter(target_url, verify_ssl, auth_config)
        deep_check_types = {st for st in scan_types if st not in {"SUBDOMAIN_SCAN"}}
        page = None
        if deep_check_types:
            browser = await p.chromium.launch(headless=True)
            context = await browser.new_context(ignore_https_errors=not verify_ssl)
            page = await context.new_page()
            if auth_config:
                await log_and_broadcast(db, scan_id, f"Applying authentication method: {auth_config.get('method')}")
                method, creds = auth_config.get("method"), auth_config.get("credentials")
                if method == "cookie" and creds:
                    domain = urlparse(target_url).netloc
                    await context.add_cookies([{"name": creds["name"], "value": creds["value"], "domain": domain, "path": "/"}])
                elif method == "form" and creds:
                    await SiteCrawler(base_url=target_url)._perform_form_login(page, creds)
            await page.goto(target_url, wait_until="domcontentloaded")
            db_scan.technologies = await fingerprinter_instance.fingerprint(page)
        else:
            async with get_authenticated_async_session(auth_config, verify=verify_ssl) as client:
                try:
                    response = await client.get(target_url, timeout=15)
                    db_scan.technologies = await fingerprinter_instance.fingerprint(response.text)
                except httpx.RequestError as e:
                    print(f"[Orchestrator] Could not connect to {target_url} for fingerprinting: {e}")
                    db_scan.technologies = await fingerprinter_instance.fingerprint("")
        db.commit()

        if "HEADER_ANALYSIS" in scan_types:
            await log_and_broadcast(db, scan_id, "Analyzing HTTP security headers...")
            for finding in checks_header_security.check_security_headers(target_url, verify_ssl, auth_config):
                save_vulnerability(db, scan_id, finding)
            await fetch_and_broadcast_scan_state(db, scan_id)
            if not get_scan_and_check_status(db, scan_id): return

        # --- Phase 2: Tool-Based Scans (Subfinder, Nuclei) ---
        all_targets_to_scan = {target_url}
        if "SUBDOMAIN_SCAN" in scan_types:
            await log_and_broadcast(db, scan_id, "Discovering subdomains with Subfinder...")
            subdomains = external_tools.run_subfinder(target_url)
            await log_and_broadcast(db, scan_id, f"Found {len(subdomains)} subdomains.")
            all_targets_to_scan.update(subdomains)

        nuclei_template_map = {"NUCLEI_CVE": "cves/", "NUCLEI_SSRF": "ssrf/", "NUCLEI_MISCONFIGURATION": "misconfiguration/", "NUCLEI_SSTI": "vulnerabilities/ssti/", "NUCLEI_CMD_INJECTION": "vulnerabilities/injection/", "NUCLEI_EXPOSED_PANELS": "exposed-panels/"}
        nuclei_templates_to_run = {path for st, path in nuclei_template_map.items() if st in scan_types}
        if nuclei_templates_to_run:
            await log_and_broadcast(db, scan_id, f"Running Nuclei on {len(all_targets_to_scan)} targets...")
            for finding in external_tools.run_nuclei(list(all_targets_to_scan), list(nuclei_templates_to_run)):
                save_vulnerability(db, scan_id, finding)
            await fetch_and_broadcast_scan_state(db, scan_id)
            if not get_scan_and_check_status(db, scan_id): return
            await log_and_broadcast(db, scan_id, "Nuclei scan phase completed.")

        # --- Phase 3: Deep Crawl & Asset Discovery ---
        discovered_assets = {}
        if deep_check_types:
            await log_and_broadcast(db, scan_id, f"Starting deep crawl of {target_url}...")
            crawler = SiteCrawler(base_url=target_url, auth_creds=auth_config)
            discovered_assets = await crawler.crawl(verify_ssl=verify_ssl, page=page)
            db_scan = get_scan_and_check_status(db, scan_id)
            if not db_scan: return
            db_scan.discovered_assets = discovered_assets
            db.commit()
            await fetch_and_broadcast_scan_state(db, scan_id)

        # --- Phase 4: Targeted Vulnerability Probing ---
        await log_and_broadcast(db, scan_id, "Running targeted vulnerability probes...")
        
        # --- SQL Injection (SQLmap) ---
        sqli_techniques = []
        if "SQLI_ERROR_BASED" in scan_types: sqli_techniques.append("E")
        if "SQLI_BLIND_BASED" in scan_types: sqli_techniques.append("B")
        if "SQLI_TIME_BASED" in scan_types: sqli_techniques.append("T")

        if sqli_techniques:
            technique_str = "".join(sqli_techniques)
            
            await log_and_broadcast(db, scan_id, "Running broad SQLmap scan on root URL...")
            for finding in sqlmap_wrapper.run_sqlmap(target_url, auth_config, technique_str, crawl_level=1):
                save_vulnerability(db, scan_id, finding)
            await fetch_and_broadcast_scan_state(db, scan_id)
            if not get_scan_and_check_status(db, scan_id): return

            # PROFESSIONAL STRATEGY: Focus on URLs that actually accept parameters
            sqlmap_targets = {link for link in discovered_assets.get("links", []) if '?' in link}
            await log_and_broadcast(db, scan_id, f"Running focused SQLmap scans on {len(sqlmap_targets)} parameterized endpoints...")
            for i, target in enumerate(list(sqlmap_targets)[:50]): # Limit to prevent extreme scan times
                if not get_scan_and_check_status(db, scan_id): return
                if i > 0 and i % 10 == 0: await log_and_broadcast(db, scan_id, f"SQLmap progress: {i}/{len(sqlmap_targets)}")
                for finding in sqlmap_wrapper.run_sqlmap(target, auth_config, technique_str, crawl_level=0):
                    save_vulnerability(db, scan_id, finding)
                await fetch_and_broadcast_scan_state(db, scan_id)
            await log_and_broadcast(db, scan_id, "SQLmap scan phase completed.")

        # --- Cross-Site Scripting (Dalfox & Custom DOM Scanner) ---
        xss_types_to_scan = []
        if "XSS_REFLECTED" in scan_types: xss_types_to_scan.append("reflected")
        if "XSS_STORED" in scan_types: xss_types_to_scan.append("stored")

        if xss_types_to_scan:
            # PROFESSIONAL STRATEGY: Identify high-value targets for server-side XSS
            urls_with_params = {link for link in discovered_assets.get("links", []) if '?' in link}
            form_action_urls = {urljoin(target_url, form.get("action", "")) for form in discovered_assets.get("forms", [])}
            dalfox_targets = list(urls_with_params | form_action_urls)
            
            await log_and_broadcast(db, scan_id, f"Running Dalfox (Reflected/Stored XSS) on {len(dalfox_targets)} high-value targets...")
            
            for i, target in enumerate(dalfox_targets[:50]):
                if not get_scan_and_check_status(db, scan_id): return
                if i > 0 and i % 10 == 0: await log_and_broadcast(db, scan_id, f"Dalfox progress: {i}/{len(dalfox_targets)}")
                for finding in external_tools.run_dalfox(target, auth_config, xss_types_to_scan):
                    save_vulnerability(db, scan_id, finding)
                await fetch_and_broadcast_scan_state(db, scan_id)
            await log_and_broadcast(db, scan_id, "Dalfox scan phase completed.")

        if "XSS_DOM" in scan_types:
            # CORRECT STRATEGY FOR DOM XSS: Test all discovered pages
            all_discovered_urls = list(discovered_assets.get("links", {target_url}))
            total_urls_to_scan = len(all_discovered_urls)
            await log_and_broadcast(db, scan_id, f"Running active DOM XSS scan on {total_urls_to_scan} URLs...")
            
            dom_scanner = checks_dom_xss.DOMXSSScanner(verify_ssl, auth_config, target_url)
            await dom_scanner.start()
            for i, target in enumerate(all_discovered_urls):
                if not get_scan_and_check_status(db, scan_id): break
                if i > 0 and i % 10 == 0: await log_and_broadcast(db, scan_id, f"DOM XSS progress: {i}/{total_urls_to_scan}...")
                for finding in await dom_scanner.check_url(target):
                    save_vulnerability(db, scan_id, finding)
                await fetch_and_broadcast_scan_state(db, scan_id)
            await dom_scanner.close()
            await log_and_broadcast(db, scan_id, "DOM XSS scan phase completed.")

        # --- Custom Logic & Business Logic Checks ---
        if "JS_SECRETS_SCAN" in scan_types:
            scripts = discovered_assets.get("discovered_scripts", [])
            await log_and_broadcast(db, scan_id, f"Analyzing {len(scripts)} JavaScript files for secrets...")
            async with get_authenticated_async_session(auth_config, verify=verify_ssl) as client:
                for script_url in scripts:
                    if not get_scan_and_check_status(db, scan_id): return
                    try:
                        res = await client.get(script_url, timeout=10)
                        if res.is_success:
                            for finding in js_analyzer.analyze_js_content(res.text, script_url):
                                save_vulnerability(db, scan_id, finding)
                    except httpx.RequestError as e:
                        print(f"[Orchestrator] Error fetching script {script_url}: {e}")
            await fetch_and_broadcast_scan_state(db, scan_id)
        
        if "JS_ANALYSIS_DOM_XSS" in scan_types:
            scripts = discovered_assets.get("discovered_scripts", [])
            await log_and_broadcast(db, scan_id, f"Statically analyzing {len(scripts)} JS files for DOM XSS sinks...")
            async with get_authenticated_async_session(auth_config, verify=verify_ssl) as client:
                for script_url in scripts:
                    if not get_scan_and_check_status(db, scan_id): return
                    try:
                        res = await client.get(script_url, timeout=10)
                        if res.is_success:
                            for finding in checks_js_sinks.analyze_js_for_sinks(res.text, script_url):
                                save_vulnerability(db, scan_id, finding)
                    except httpx.RequestError as e:
                        print(f"[Orchestrator] Error fetching script {script_url} for sink analysis: {e}")
            await fetch_and_broadcast_scan_state(db, scan_id)

        if "SQLI_AUTH_BYPASS" in scan_types:
            json_endpoints = discovered_assets.get("json_endpoints", [])
            forms = discovered_assets.get("forms", [])
            login_forms = [f for f in forms if is_login_form(f)]
            await log_and_broadcast(db, scan_id, f"Checking {len(json_endpoints)} JSON endpoints and {len(login_forms)} login forms for Auth Bypass...")
            for endpoint in json_endpoints:
                if not get_scan_and_check_status(db, scan_id): return
                for finding in checks_auth_bypass.check_json_auth_bypass(endpoint, verify_ssl, auth_config):
                    save_vulnerability(db, scan_id, finding)
            for form in login_forms:
                if not get_scan_and_check_status(db, scan_id): return
                for finding in checks_auth_bypass.check_sqli_bypass_in_login_form(target_url, form, verify_ssl, auth_config):
                    save_vulnerability(db, scan_id, finding)
            await fetch_and_broadcast_scan_state(db, scan_id)

        if "MASS_ASSIGNMENT" in scan_types:
            endpoints = discovered_assets.get("json_endpoints", [])
            await log_and_broadcast(db, scan_id, f"Checking {len(endpoints)} JSON endpoints for Mass Assignment...")
            for endpoint in endpoints:
                if not get_scan_and_check_status(db, scan_id): return
                for finding in checks_mass_assignment.check_mass_assignment(endpoint, verify_ssl, auth_config):
                    save_vulnerability(db, scan_id, finding)
            await fetch_and_broadcast_scan_state(db, scan_id)

        if "INSECURE_FILE_UPLOAD" in scan_types:
            forms = discovered_assets.get("forms", [])
            upload_forms = [f for f in forms if any(i.get('type') == 'file' for i in f.get('inputs', []))]
            await log_and_broadcast(db, scan_id, f"Checking {len(upload_forms)} forms for Insecure File Upload...")
            for form in upload_forms:
                if not get_scan_and_check_status(db, scan_id): return
                for finding in checks_file_upload.check_unrestricted_file_upload(target_url, form, verify_ssl, auth_config):
                    save_vulnerability(db, scan_id, finding)
            await fetch_and_broadcast_scan_state(db, scan_id)

        if "WEAK_JWT_SECRET" in scan_types:
            await log_and_broadcast(db, scan_id, "Checking for weak JWT secret...")
            for finding in checks_jwt.check_weak_jwt_secret(auth_config):
                save_vulnerability(db, scan_id, finding)
            await fetch_and_broadcast_scan_state(db, scan_id)

        if "BOLA_IDOR" in scan_types:
            await log_and_broadcast(db, scan_id, "Checking for BOLA/IDOR vulnerabilities...")
            all_discovered_urls = list(discovered_assets.get("links", []))
            urls_with_ids = [u for u in all_discovered_urls if any(c.isdigit() for c in u.split('/')[-1])][:20]
            for target in urls_with_ids:
                if not get_scan_and_check_status(db, scan_id): return
                for finding in checks_bola.check_bola_in_url_path(target, verify_ssl, auth_config):
                    save_vulnerability(db, scan_id, finding)
                await fetch_and_broadcast_scan_state(db, scan_id)

        if "PATH_TRAVERSAL" in scan_types:
            await log_and_broadcast(db, scan_id, "Checking for Path Traversal vulnerabilities...")
            urls_with_params = [u for u in discovered_assets.get("links", []) if '?' in u]
            for target in urls_with_params[:20]:
                if not get_scan_and_check_status(db, scan_id): return
                for finding in checks_logic_flaws.check_path_traversal_in_url(target, verify_ssl, auth_config):
                    save_vulnerability(db, scan_id, finding)
                await fetch_and_broadcast_scan_state(db, scan_id)

        # --- Phase 5: Correlation & Finalization ---
        await log_and_broadcast(db, scan_id, "Correlating findings into attack paths...")
        db.expire_all()
        final_scan_state = db.query(models.Scan).options(joinedload(models.Scan.vulnerabilities)).filter_by(id=scan_id).one()
        attack_path_analyzer.correlate_findings(db, final_scan_state)
        await fetch_and_broadcast_scan_state(db, scan_id)

        db_scan = get_scan_and_check_status(db, scan_id)
        if db_scan:
            db_scan.status = models.ScanStatus.COMPLETED
            await log_and_broadcast(db, scan_id, "Scan Completed")

    except Exception as e:
        print(f"[Orchestrator] FATAL ERROR during scan #{scan_id}: {e}")
        import traceback; traceback.print_exc()
        db_scan = get_scan_and_check_status(db, scan_id)
        if db_scan and db_scan.status != models.ScanStatus.CANCELLED: 
            db_scan.status = models.ScanStatus.FAILED
            await log_and_broadcast(db, scan_id, f"Scan Failed: An unexpected error occurred. Check backend logs.")
    
    finally:
        if browser: await browser.close()
        await p.stop()
        db_scan = db.query(models.Scan).filter(models.Scan.id == scan_id).first()
        if db_scan:
            db_scan.completed_at = datetime.utcnow()
            db.commit()
            print(f"[Orchestrator] === Scan #{scan_id} Finalized with status: {db_scan.status.name} ===")
            await fetch_and_broadcast_scan_state(db, scan_id)
        db.close()