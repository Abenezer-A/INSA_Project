import httpx
from typing import Dict, Any, Optional, Set, List
from playwright.async_api import Page
from bs4 import BeautifulSoup

from .vulnerabilities.common.utils import get_authenticated_async_session

TECH_SIGNATURES = {
    # Headers
    "Server": {"nginx": "Nginx", "apache": "Apache", "iis": "IIS", "envoy": "Envoy"},
    "X-Powered-By": {"express": "ExpressJS", "php": "PHP", "asp.net": "ASP.NET"},
    # Cookies
    "csrftoken": "Django", "sessionid": "Django", "wp_": "WordPress",
    # HTML Content
    'name="generator" content="WordPress': "WordPress",
    "/wp-content/": "WordPress",
    'id="__next"': "Next.js",
    'ng-version': "Angular",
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

    async def fingerprint(self, page: Page) -> List[str]:
        """Runs all fingerprinting checks and returns a list of identified technologies."""
        print("[Fingerprinter] Starting technology fingerprinting...")
        
        # 1. Fingerprint from HTTP Headers
        try:
            async with get_authenticated_async_session(self.auth, verify=self.verify_ssl) as client:
                response = await client.head(self.base_url, timeout=10, follow_redirects=True)
                for header, signatures in TECH_SIGNATURES.items():
                    if isinstance(signatures, dict) and header in response.headers:
                        header_value = response.headers[header].lower()
                        for sig, tech in signatures.items():
                            if sig in header_value:
                                self.results["technologies"].add(tech)
        except httpx.RequestError as e:
            print(f"[Fingerprinter] Could not fetch headers: {e}")

        # 2. Fingerprint from Cookies
        cookies = await page.context.cookies()
        for cookie in cookies:
            cookie_name = cookie['name'].lower()
            for sig, tech in TECH_SIGNATURES.items():
                if not isinstance(tech, dict) and sig in cookie_name:
                     self.results["technologies"].add(tech)

        # 3. Fingerprint from HTML Content
        content = await page.content()
        for sig, tech in TECH_SIGNATURES.items():
             if not isinstance(tech, dict) and sig in content:
                self.results["technologies"].add(tech)

        # 4. Fingerprint from Script Tags (React, Vue, etc.)
        soup = BeautifulSoup(content, 'html.parser')
        scripts = soup.find_all('script')
        for script in scripts:
            if script.get('src') and 'react' in script.get('src'):
                self.results["technologies"].add('React')
            if script.get('src') and 'vue' in script.get('src'):
                self.results["technologies"].add('Vue.js')
        
        tech_list = list(self.results["technologies"])
        print(f"[Fingerprinter] Finished. Identified: {tech_list}")
        return tech_list