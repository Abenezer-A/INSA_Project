import requests
from typing import List, Dict, Any, Optional

from ..oob_client import generate_oob_payload, register_token
from .common.utils import get_authenticated_session

def check_host_header_injection(url: str, verify_ssl: bool, auth: Optional[Dict[str, Any]] = None) -> List[Dict]:
    """
    Tests for blind Host Header Injection by providing an OOB domain in the Host header
    and checking for an interaction. This can lead to web cache poisoning.
    """
    potential_findings = []
    session = get_authenticated_session(auth)
    
    oob_domain, oob_token = generate_oob_payload()
    if not register_token(oob_token):
        return []

    # Prepare custom headers with the malicious Host header
    custom_headers = session.headers.copy()
    custom_headers["Host"] = oob_domain

    try:
        session.get(url, headers=custom_headers, timeout=5, verify=verify_ssl, allow_redirects=False)
    except requests.RequestException:
        pass

    potential_findings.append({
        "type": "Blind Host Header Injection",
        "severity": "Medium",
        "url": url,
        "payload": f"Host: {oob_domain}",
        "token": oob_token,
        "evidence": "An OOB domain was supplied in the Host header. Verification pending."
    })
    
    return potential_findings