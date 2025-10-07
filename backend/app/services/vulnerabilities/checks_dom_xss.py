from playwright.async_api import async_playwright, Playwright, Browser, BrowserContext, Page, Error
from typing import List, Dict, Any, Optional
from urllib.parse import urlparse

from app.services.common.payloads import PAYLOADS

class DOMXSSScanner:
    def __init__(self, verify_ssl: bool, auth: Optional[Dict[str, Any]] = None, base_url: Optional[str] = None):
        self.verify_ssl = verify_ssl
        self.auth = auth
        self.base_url = base_url # Added to derive cookie domain
        self.playwright: Optional[Playwright] = None
        self.browser: Optional[Browser] = None
        self.context: Optional[BrowserContext] = None
        self.page: Optional[Page] = None
        self.dialog_triggered_message: Optional[str] = None

    async def start(self):
        print("[DOM XSS Scanner] Initializing browser instance...")
        self.playwright = await async_playwright().start()
        self.browser = await self.playwright.chromium.launch(headless=True)
        
        context_options = {"ignore_https_errors": not self.verify_ssl}
        if self.auth:
            method = self.auth.get("method")
            creds = self.auth.get("credentials")
            if method == "cookie" and creds and self.base_url:
                domain = urlparse(self.base_url).netloc
                cookie = {
                    "name": creds.get("name", ""), "value": creds.get("value", ""),
                    "domain": domain,
                    "path": "/"
                }
                context_options["storage_state"] = {"cookies": [cookie]}
            elif method == "bearer" and creds:
                context_options["extra_http_headers"] = {"Authorization": f"Bearer {creds.get('token', '')}"}
        
        self.context = await self.browser.new_context(**context_options)
        self.page = await self.context.new_page()
        
        self.page.on("dialog", self._handle_dialog)
        print("[DOM XSS Scanner] Browser initialized successfully.")
    
    def _handle_dialog(self, dialog):
        print(f"[DOM XSS Scanner] Dialog triggered with message: {dialog.message}")
        self.dialog_triggered_message = dialog.message
        dialog.dismiss()

    async def check_url(self, url: str) -> List[Dict]:
        if not self.page:
            return []
            
        findings = []
        for payload in PAYLOADS["xss"]:
            self.dialog_triggered_message = None
            test_url = f"{url.split('#')[0]}#{payload}"
            
            try:
                await self.page.goto(test_url, wait_until="networkidle", timeout=7000)
                await self.page.wait_for_timeout(500)

                if self.dialog_triggered_message:
                    findings.append({
                        "type": "DOM-Based Cross-Site Scripting",
                        "severity": "High",
                        "url": test_url,
                        "payload": payload,
                        "evidence": f"A JavaScript dialog was triggered with message: '{self.dialog_triggered_message}'."
                    })
                    return findings
            except Error as e:
                print(f"[DOM XSS Scanner] Error navigating to {test_url}: {e}")
                continue
        return findings

    async def close(self):
        print("[DOM XSS Scanner] Closing browser instance.")
        if self.context: await self.context.close()
        if self.browser: await self.browser.close()
        if self.playwright: await self.playwright.stop()