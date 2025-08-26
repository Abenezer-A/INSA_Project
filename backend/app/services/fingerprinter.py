import httpx
from typing import Dict, Any, Optional, Set
from playwright.async_api import Page

from .vulnerabilities.common.utils import get_authenticated_async_session

DB_SIGNATURES = {
    "MySQL": ["mysql", "you have an error in your sql syntax"],
    "PostgreSQL": ["postgresql", "invalid input syntax for type"],
    "Microsoft SQL Server": ["microsoft ole db", "unclosed quotation mark after the character string"],
    "Oracle": ["ora-", "oracle error"],
    "Django": ["csrftoken"],
    "MongoDB": ["mongodb"] 
}

class Fingerprinter:
    """
    Identifies technologies and frameworks used by the target application.
    """
    def __init__(self, base_url: str, verify_ssl: bool, auth: Optional[Dict[str, Any]] = None):
        self.base_url = base_url
        self.auth = auth
        self.verify_ssl = verify_ssl
        self.results: Dict[str, Any] = {"technologies": set()}

    async def fingerprint_headers(self):
        """Analyzes HTTP headers for technology signatures."""
        try:
            async with get_authenticated_async_session(self.auth, verify=self.verify_ssl) as client:
                response = await client.head(self.base_url, timeout=10, follow_redirects=True)
                server = response.headers.get("Server")
                powered_by = response.headers.get("X-Powered-By")
                if server: self.results["server"] = server
                if powered_by: self.results["powered_by"] = powered_by
                
                # Basic checks
                if server and "nginx" in server.lower(): self.results["technologies"].add("Nginx")
                if server and "apache" in server.lower(): self.results["technologies"].add("Apache")
                if powered_by and "express" in powered_by.lower(): self.results["technologies"].add("ExpressJS")
            
        except httpx.RequestError as e:
            print(f"[Fingerprinter] Could not fetch headers: {e}")

    async def fingerprint_page_content(self, page: Page):
        """Analyzes page content and cookies for technology signatures."""
        content = await page.content()
        content_lower = content.lower()
        
        # WordPress check
        if 'name="generator" content="WordPress' in content or "/wp-content/" in content:
            self.results["technologies"].add("WordPress")
            
        # Django check (from cookies)
        cookies = await page.context.cookies()
        if any(cookie['name'] == 'csrftoken' for cookie in cookies):
            self.results["technologies"].add("Django")

        # Database checks from content
        for tech, signatures in DB_SIGNATURES.items():
            if any(sig in content_lower for sig in signatures):
                self.results["technologies"].add(tech)


    async def run(self, page: Page) -> Dict[str, Any]:
        """Runs all fingerprinting checks."""
        print("[Fingerprinter] Starting technology fingerprinting...")
        await self.fingerprint_headers()
        await self.fingerprint_page_content(page)
        
        # Convert set to list for JSON serialization
        self.results["technologies"] = list(self.results["technologies"])
        print(f"[Fingerprinter] Finished. Results: {self.results}")
        return self.results
