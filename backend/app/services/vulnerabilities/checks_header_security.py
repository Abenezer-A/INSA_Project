import requests
from typing import List, Dict, Any, Optional

from app.services.common.utils import get_authenticated_session, generate_curl_poc

# A dictionary defining the security headers to check, their purpose, and severity.
SECURITY_HEADERS_CHECKS = {
    # Header: (Severity, Evidence if missing)
    "strict-transport-security": (
        "LOW",
        "The Strict-Transport-Security (HSTS) header is not set. This makes the site vulnerable to man-in-the-middle attacks, such as protocol downgrades and cookie hijacking."
    ),
    "content-security-policy": (
        "LOW",
        "The Content-Security-Policy (CSP) header is not set. This is a critical defense against Cross-Site Scripting (XSS) and other content injection attacks."
    ),
    "x-content-type-options": (
        "INFO",
        "The X-Content-Type-Options header is not set to 'nosniff'. This could allow browsers to misinterpret file types, potentially leading to XSS."
    ),
    "x-frame-options": (
        "INFO",
        "The X-Frame-Options header is not set. This could allow the site to be embedded in an iframe on a malicious site, making it vulnerable to clickjacking attacks."
    ),
    "referrer-policy": (
        "INFO",
        "The Referrer-Policy header is not set. Without a strict policy, sensitive information could be leaked in the Referer header to other sites."
    ),
    "permissions-policy": (
        "INFO",
        "The Permissions-Policy header (formerly Feature-Policy) is not set. This header helps to restrict which browser features (e.g., camera, microphone) the site can use."
    ),
}

def check_security_headers(
    url: str,
    verify_ssl: bool,
    auth: Optional[Dict[str, Any]] = None
) -> List[Dict]:
    """
    Checks for the presence of important security-related HTTP headers.
    """
    findings = []
    session = get_authenticated_session(auth)

    try:
        response = session.get(url, timeout=10, verify=verify_ssl, allow_redirects=True)
        # We need headers from the final destination after redirects
        headers = {k.lower(): v for k, v in response.headers.items()}
        
        for header_name, (severity, evidence) in SECURITY_HEADERS_CHECKS.items():
            if header_name not in headers:
                findings.append({
                    "type": f"Missing Security Header: {header_name.title()}",
                    "severity": severity,
                    "url": url,
                    "evidence": evidence,
                    "poc": generate_curl_poc(url=url, auth=auth, headers={"X-Dummy-Header-For-Display": "Only"}) # A simple curl to show headers
                })
        
        # Specific check for X-Frame-Options value
        if "x-frame-options" in headers and headers["x-frame-options"].lower() not in ["deny", "sameorigin"]:
             findings.append({
                "type": "Insecure X-Frame-Options Header",
                "severity": "INFO",
                "url": url,
                "evidence": f"The X-Frame-Options header is set to an insecure value: '{headers['x-frame-options']}'. It should be 'DENY' or 'SAMEORIGIN' to prevent clickjacking.",
                "poc": generate_curl_poc(url=url, auth=auth, headers={"X-Dummy-Header-For-Display": "Only"})
            })


    except requests.RequestException as e:
        print(f"[Header Security Check] Request failed for {url}: {e}")

    return findings