import requests
from typing import List, Dict, Any, Optional

from .common.utils import get_authenticated_session

# Headers to check for, with a brief explanation for the evidence.
SECURITY_HEADERS = {
    "Strict-Transport-Security": "Enforces secure (HTTPS) connections to the server.",
    "X-Content-Type-Options": "Prevents the browser from MIME-sniffing a response away from the declared content-type.",
    "Content-Security-Policy": "Helps prevent XSS by defining which dynamic resources are allowed to load.",
    "X-Frame-Options": "Provides Clickjacking protection by disabling iframes."
}

def check_missing_security_headers(url: str, verify_ssl: bool, auth: Optional[Dict[str, Any]] = None) -> List[Dict]:
    """
    Checks for the absence of common, important HTTP security headers.
    This is a passive, non-intrusive check.
    """
    findings = []
    session = get_authenticated_session(auth)
    
    try:
        response = session.get(url, timeout=10, verify=verify_ssl, allow_redirects=True)
        # Headers are case-insensitive in the requests library
        present_headers = {h.lower() for h in response.headers.keys()}
        
        for header, description in SECURITY_HEADERS.items():
            if header.lower() not in present_headers:
                findings.append({
                    "type": "Missing Security Header",
                    "severity": "Low",
                    "url": url,
                    "payload": header,
                    "evidence": f"The '{header}' header was not found in the response. Recommendation: {description}"
                })
    except requests.RequestException as e:
        print(f"[Header Check] Request failed for {url}: {e}")
        
    return findings