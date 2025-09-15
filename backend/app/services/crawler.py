import httpx
import re
import json
from typing import Set, Dict, List, Any, Optional, Callable
from urllib.parse import urlparse, urljoin
from playwright.async_api import async_playwright, Page, Error, Request

from app.services.vulnerabilities.common.utils import get_authenticated_async_session

class SiteCrawler:
    def __init__(self, base_url: str, auth_creds: Optional[Dict[str, Any]] = None):
        self.base_url = base_url
        self.domain = urlparse(base_url).netloc
        self.auth_creds = auth_creds
        self.visited_urls: Set[str] = set()
        self.discovered_links: Set[str] = {base_url}
        self.discovered_forms: List[Dict[str, Any]] = []
        self.discovered_scripts: Set[str] = set()
        self.discovered_json_endpoints: List[Dict[str, Any]] = []
        self.api_regex = re.compile(r'["\'](/[\w\d/_-]*?(?:api|data|v[1-9]+)[\w\d/_-]+?)["\']')

    def is_in_scope(self, url: str) -> bool:
        try:
            normalized_url = urljoin(url, urlparse(url).path)
            return urlparse(normalized_url).netloc == self.domain
        except Exception:
            return False

    async def _handle_json_request(self, request: Request):
        try:
            if "rum?" in request.url or "cdn-cgi" in request.url:
                return

            if self.is_in_scope(request.url) and request.method in ["POST", "PUT", "PATCH"]:
                content_type = await request.header_value("content-type")
                if content_type and "application/json" in content_type:
                    if any(e['url'] == request.url and e['method'] == request.method for e in self.discovered_json_endpoints):
                        return
                    post_data = request.post_data_json
                    if post_data:
                        print(f"[Crawler] Observed JSON request to: {request.method} {request.url}")
                        self.discovered_json_endpoints.append({"url": request.url, "method": request.method, "json_body": post_data})
        except Error as e:
            if "Target page, context or browser has been closed" in str(e):
                pass
            else:
                print(f"[Crawler] Error handling JSON request: {e}")

    # --- THIS FUNCTION IS REWRITTEN FOR RELIABILITY ---
    async def discover_api_login_endpoint(self, page: Page):
        """
        Visits common login paths, attempts a dummy login, and intercepts the resulting
        API request to accurately identify the JSON login endpoint.
        """
        login_paths = ['/login', '/signin', '/auth']
        for path in login_paths:
            login_url = urljoin(self.base_url, path)
            print(f"[Crawler] Probing for login endpoint at: {login_url}")
            try:
                await page.goto(login_url, wait_until="domcontentloaded", timeout=7000)
                
                # Start waiting for the request BEFORE performing the action
                # This is more reliable for SPAs
                async with page.expect_request(
                    lambda req: req.method == "POST" and self.is_in_scope(req.url),
                    timeout=5000
                ) as request_info:
                    # Fill form with dummy data using more generic selectors
                    await page.locator('input[type="email"], input[name*="user"], input[name*="login"]').first.fill("dummy@user.com")
                    await page.locator('input[type="password"], input[name*="pass"]').first.fill("dummypass")
                    await page.locator('button[type="submit"], input[type="submit"], button:has-text("Login"), button:has-text("Sign In")').first.click()

                request = await request_info.value
                
                # Ensure it's a JSON request and we got the body
                content_type = await request.header_value("content-type")
                if not content_type or "application/json" not in content_type.lower():
                    print(f"[Crawler] Captured non-JSON form submission at {login_url}. Skipping.")
                    continue

                if any(e['url'] == request.url for e in self.discovered_json_endpoints):
                    continue

                endpoint_data = {
                    "url": request.url,
                    "method": request.method,
                    "json_body": request.post_data_json
                }
                print(f"✅ [Crawler] INTELLIGENTLY DISCOVERED LOGIN ENDPOINT: {request.method} {request.url}")
                self.discovered_json_endpoints.append(endpoint_data)
                return # Success!

            except Error as e:
                print(f"[Crawler] No login form found at {login_url} or action failed: {str(e).splitlines()[0]}")
                continue

    async def parse_forms(self, page: Page, current_url: str):
        forms = await page.locator("form").all()
        for form_locator in forms:
            form_details = {"action": await form_locator.get_attribute("action") or "", "method": (await form_locator.get_attribute("method") or "get").lower(), "inputs": []}
            inputs = await form_locator.locator("input, textarea, select").all()
            for input_locator in inputs:
                form_details["inputs"].append({"name": await input_locator.get_attribute("name"), "type": await input_locator.get_attribute("type") or "text", "value": await input_locator.get_attribute("value"),})
            form_details['url'] = current_url 
            self.discovered_forms.append(form_details)

    async def discover_scripts(self, page: Page):
        scripts = await page.locator("script[src]").all()
        for script in scripts:
            src = await script.get_attribute("src")
            if src:
                script_url = urljoin(self.base_url, src)
                if self.is_in_scope(script_url) and script_url not in self.discovered_scripts:
                    self.discovered_scripts.add(script_url)

    def find_endpoints_in_js(self, js_content: str):
        endpoints = self.api_regex.findall(js_content)
        for endpoint in endpoints:
            full_url = urljoin(self.base_url, endpoint)
            if self.is_in_scope(full_url) and full_url not in self.discovered_links:
                print(f"[Crawler] Found potential API endpoint in JS: {full_url}")
                self.discovered_links.add(full_url)

    async def interact_with_page(self, page: Page):
        selectors = "a[href], button, input[type='submit'], input[type='button']"
        count = await page.locator(selectors).count()
        for i in range(count):
            try:
                element = page.locator(selectors).nth(i)
                if await element.is_visible() and await element.is_enabled():
                    await element.click(timeout=5000)
                    await page.wait_for_load_state("networkidle", timeout=5000)
                    await self.discover_new_links(page)
            except Error as e:
                print(f"[Crawler] Interaction error (safe to ignore): {e}")
                await self.discover_new_links(page)

    async def discover_new_links(self, page: Page):
        links = await page.locator("a[href]").all()
        for link in links:
            href = await link.get_attribute("href")
            if href and not href.strip().startswith(('mailto:', 'tel:', 'javascript:')):
                absolute_link = urljoin(self.base_url, href.strip())
                if self.is_in_scope(absolute_link) and absolute_link not in self.discovered_links:
                    print(f"[Crawler] Discovered new link: {absolute_link}")
                    self.discovered_links.add(absolute_link)

    async def _perform_form_login(self, page: Page, creds: Dict[str, str]):
        print("[Crawler] Performing form-based login...")
        try:
            await page.goto(self.base_url, wait_until="domcontentloaded", timeout=10000)
            await page.locator('input[type="email"], input[name*="user"], input[name*="login"]').first.fill(creds["username"])
            await page.locator('input[type="password"], input[name*="pass"]').first.fill(creds["password"])
            await page.locator('button[type="submit"], input[type="submit"]').first.click()
            await page.wait_for_load_state("networkidle", timeout=10000)
            print("[Crawler] Form login submitted successfully.")
        except Error as e:
            print(f"[Crawler] CRITICAL: Form-based login failed: {e}. Crawl will proceed unauthenticated.")
    
    async def crawl(self, verify_ssl: bool, page: Optional[Page] = None, page_content_handler: Optional[Callable[[str, str], None]] = None):
        if not page:
            raise ValueError("Crawl must be initiated with a Playwright page object.")

        await self.discover_api_login_endpoint(page)
        
        page.on("request", self._handle_json_request)
        
        urls_to_visit = list(self.discovered_links)
        while urls_to_visit:
            url = urls_to_visit.pop(0)
            if url in self.visited_urls or not self.is_in_scope(url):
                continue
            
            print(f"[Crawler] Visiting: {url}")
            self.visited_urls.add(url)
            
            try:
                await page.goto(url, wait_until="domcontentloaded", timeout=10000)
                
                if page_content_handler:
                    await page_content_handler(url, await page.content())
                else:
                    await self.discover_scripts(page)
                    await self.parse_forms(page, url)
                    await self.discover_new_links(page)
                    print(f"[Crawler] Starting interaction phase on: {url}")
                    await self.interact_with_page(page)
                    for link in self.discovered_links:
                        if link not in self.visited_urls and link not in urls_to_visit:
                            urls_to_visit.append(link)
            except Error as e:
                print(f"[Crawler] Playwright Error visiting {url}: {str(e).splitlines()[0]}")

        page.remove_listener("request", self._handle_json_request)
        
        print(f"[Crawler] Parsing {len(self.discovered_scripts)} discovered JavaScript files...")
        async with get_authenticated_async_session(self.auth_creds, verify=verify_ssl) as client:
            for script_url in self.discovered_scripts:
                try:
                    res = await client.get(script_url, timeout=10)
                    if res.is_success: self.find_endpoints_in_js(res.text)
                except httpx.RequestError as e:
                    print(f"[Crawler] Requests Error fetching script {script_url}: {e}")

        print(f"[Crawler] Crawl finished. Attack surface: {len(self.discovered_links)} links, {len(self.discovered_forms)} forms, {len(self.discovered_json_endpoints)} JSON endpoints.")
        return {"links": list(self.discovered_links), "forms": self.discovered_forms, "json_endpoints": self.discovered_json_endpoints}