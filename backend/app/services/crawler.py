import httpx
import re
import json
from typing import Set, Dict, List, Any, Optional, Callable
from urllib.parse import urlparse, urljoin
from playwright.async_api import async_playwright, Page, Error, Request

# Local application imports
from app.services.vulnerabilities.common.utils import get_authenticated_async_session

class SiteCrawler:
    """
    A powerful, authentication-aware crawler that discovers links, forms, and 
    JavaScript files. It actively observes network traffic to find JSON-based
    API endpoints and can run in a special "detection mode" to find stored probes.
    """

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
        if self.is_in_scope(request.url) and request.method in ["POST", "PUT", "PATCH"]:
            content_type = await request.header_value("content-type")
            if content_type and "application/json" in content_type:
                try:
                    if any(e['url'] == request.url and e['method'] == request.method for e in self.discovered_json_endpoints):
                        return
                    post_data = request.post_data_json
                    if post_data:
                        print(f"[Crawler] Observed JSON request to: {request.method} {request.url}")
                        self.discovered_json_endpoints.append({
                            "url": request.url,
                            "method": request.method,
                            "json_body": post_data
                        })
                except Exception:
                    pass

    async def parse_forms(self, page: Page, current_url: str):
        forms = await page.locator("form").all()
        for form_locator in forms:
            form_details = {
                "action": await form_locator.get_attribute("action") or "",
                "method": (await form_locator.get_attribute("method") or "get").lower(),
                "inputs": []
            }
            inputs = await form_locator.locator("input, textarea, select").all()
            for input_locator in inputs:
                form_details["inputs"].append({
                    "name": await input_locator.get_attribute("name"),
                    "type": await input_locator.get_attribute("type") or "text",
                    "value": await input_locator.get_attribute("value"),
                })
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

    # --- THIS FUNCTION IS CORRECTED ---
    async def interact_with_page(self, page: Page):
        """Finds and clicks on all relevant elements to discover new content."""
        selectors = "a[href], button, input[type='submit'], input[type='button']"
        
        # CORRECTED: First, get the count of elements. This is an awaitable operation.
        count = await page.locator(selectors).count()
        
        # CORRECTED: Loop from 0 to count-1. This is a robust way to handle
        # DOM changes, as we re-locate the element on each iteration.
        for i in range(count):
            try:
                # CORRECTED: Get the locator for the nth element. This is NOT awaitable.
                element = page.locator(selectors).nth(i)
                
                if await element.is_visible() and await element.is_enabled():
                    await element.click(timeout=5000)
                    await page.wait_for_load_state("networkidle", timeout=5000)
                    
                    # After clicking, always re-discover links
                    await self.discover_new_links(page)
            except Error as e:
                print(f"[Crawler] Interaction error (safe to ignore): {e}")
                await self.discover_new_links(page)

    async def discover_new_links(self, page: Page):
        """Helper to find all 'a[href]' links on the current page state."""
        links = await page.locator("a[href]").all()
        for link in links:
            href = await link.get_attribute("href")
            if href and not href.strip().startswith(('mailto:', 'tel:', 'javascript:')):
                absolute_link = urljoin(self.base_url, href.strip())
                if self.is_in_scope(absolute_link) and absolute_link not in self.discovered_links:
                    print(f"[Crawler] Discovered new link: {absolute_link}")
                    self.discovered_links.add(absolute_link)

    async def crawl(self, verify_ssl: bool, page_content_handler: Optional[Callable[[str, str], None]] = None):
        async with async_playwright() as p:
            browser = await p.chromium.launch(headless=True)
            context_options = {"ignore_https_errors": not verify_ssl}
            if self.auth_creds:
                method = self.auth_creds.get("method")
                creds = self.auth_creds.get("credentials")
                if method == "cookie" and creds and creds.get("name") and creds.get("value"):
                    cookie = {"name": creds["name"], "value": creds["value"], "domain": self.domain, "path": "/"}
                    context_options["storage_state"] = {"cookies": [cookie]}
                elif method == "bearer" and creds and creds.get("token"):
                    context_options["extra_http_headers"] = {"Authorization": f"Bearer {creds['token']}"}
            
            context = await browser.new_context(**context_options)
            page = await context.new_page()
            
            if page_content_handler is None:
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
                        page_content_handler(url, await page.content())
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
                    print(f"[Crawler] Playwright Error visiting {url}: {e}")
            
            if page_content_handler is None:
                page.remove_listener("request", self._handle_json_request)
            await context.close()
            await browser.close()

            if page_content_handler is None:
                print(f"[Crawler] Parsing {len(self.discovered_scripts)} discovered JavaScript files for API endpoints...")
                async with get_authenticated_async_session(self.auth_creds, verify=verify_ssl) as client:
                    for script_url in self.discovered_scripts:
                        try:
                            res = await client.get(script_url, timeout=10)
                            if res.is_success: self.find_endpoints_in_js(res.text)
                        except httpx.RequestError as e:
                            print(f"[Crawler] Requests Error fetching script {script_url}: {e}")

        print(f"[Crawler] Crawl finished. Attack surface: {len(self.discovered_links)} links, {len(self.discovered_forms)} forms, {len(self.discovered_json_endpoints)} JSON endpoints.")
        return {
            "links": list(self.discovered_links),
            "forms": self.discovered_forms,
            "json_endpoints": self.discovered_json_endpoints
        }