import requests
import time
from typing import List, Dict, Any, Optional

# Local application imports
from .common.payloads import PAYLOADS
from ..oob_client import generate_oob_payload, register_token
from .common.utils import get_url_params, build_url_with_payload, get_authenticated_session, generate_curl_poc

def check_command_injection(url: str, verify_ssl: bool, auth: Optional[Dict[str, Any]] = None) -> List[Dict]:
    """
    Tests for OS Command Injection vulnerabilities in URL parameters using both
    time-based and out-of-band (OOB) techniques.
    """
    findings = []
    session = get_authenticated_session(auth)
    params = get_url_params(url)

    for param in params:
        # 1. Test with Time-Based Payloads
        for payload in PAYLOADS["command_injection_time"]:
            test_url = build_url_with_payload(url, param, payload)
            try:
                start_time = time.time()
                session.get(test_url, timeout=15, verify=verify_ssl, allow_redirects=False)
                duration = time.time() - start_time
                if duration >= 10:
                    findings.append({
                        "type": "OS Command Injection (Time-Based)",
                        "severity": "Critical",
                        "url": test_url,
                        "payload": payload,
                        "evidence": f"The server response was delayed by {duration:.2f} seconds, indicating command execution.",
                        "poc": generate_curl_poc(url=test_url, auth=auth)
                    })
                    return findings # Found a vulnerability, no need to test more on this param
            except requests.RequestException:
                continue

        # 2. Test with OOB Payloads
        oob_domain, oob_token = generate_oob_payload()
        if not register_token(oob_token):
            continue
            
        for payload_template in PAYLOADS["command_injection_oob"]:
            payload = payload_template.format(oob_domain=oob_domain)
            test_url = build_url_with_payload(url, param, payload)
            try:
                session.get(test_url, timeout=5, verify=verify_ssl, allow_redirects=False)
            except requests.RequestException:
                pass # We don't care about the response, just the OOB interaction
            
            # This is a potential finding, it will be confirmed by the orchestrator
            findings.append({
                "type": "OS Command Injection (OOB)",
                "severity": "Critical",
                "url": test_url,
                "payload": payload,
                "token": oob_token,
                "evidence": "An OOB payload was sent. Verification pending."
            })
            
    return findings