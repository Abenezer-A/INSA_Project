import requests
from typing import List, Dict, Any, Optional

# Local application imports
from .common.payloads import PAYLOADS
from ..oob_client import generate_oob_payload, register_token
from .common.utils import get_url_params, build_url_with_payload, get_authenticated_session

def check_ssti(url: str, verify_ssl: bool, auth: Optional[Dict[str, Any]] = None, tech_stack: List[str] = []) -> List[Dict]:
    """
    Tests for Server-Side Template Injection (SSTI) using a combination of error-based
    and OOB techniques. Can use technology stack hints to refine payloads.
    """
    potential_findings = []
    session = get_authenticated_session(auth)
    params = get_url_params(url)

    for param in params:
        # Test a simple, universal arithmetic payload first. 7*7=49
        test_url = build_url_with_payload(url, param, PAYLOADS["ssti_generic"][0])
        try:
            response = session.get(test_url, timeout=5, verify=verify_ssl)
            if "49" in response.text:
                potential_findings.append({
                    "type": "Server-Side Template Injection (SSTI)",
                    "severity": "Critical",
                    "url": test_url,
                    "payload": PAYLOADS["ssti_generic"][0],
                    "evidence": "The server evaluated the mathematical expression '7*7', resulting in '49' in the response.",
                })
                # Don't return yet, OOB is a stronger finding
        except requests.RequestException:
            pass

        # Test with an OOB payload for a more definitive result
        oob_domain, oob_token = generate_oob_payload()
        if not register_token(oob_token):
            continue
            
        # This polyglot works across many template engines (Jinja2, Twig, etc.)
        payload = PAYLOADS["ssti_oob"][0].format(oob_domain=oob_domain)
        test_url_oob = build_url_with_payload(url, param, payload)
        
        try:
            session.get(test_url_oob, timeout=5, verify=verify_ssl)
        except requests.RequestException:
            pass
            
        potential_findings.append({
            "type": "Server-Side Template Injection (SSTI)",
            "severity": "Critical",
            "url": test_url_oob,
            "payload": payload,
            "token": oob_token,
            "evidence": "An OOB payload was sent to test for blind SSTI. Verification pending."
        })
            
    return potential_findings