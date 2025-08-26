import requests
from typing import List, Dict, Any, Optional
from urllib.parse import urljoin

# Local application imports
from .common.payloads import PAYLOADS
from .common.utils import (
    get_url_params, 
    build_url_with_payload, 
    get_injectable_fields, 
    get_authenticated_session, 
    generate_curl_poc
)

def check_nosql_injection_in_url(url: str, verify_ssl: bool, auth: Optional[Dict[str, Any]] = None) -> List[Dict]:
    """Scans for NoSQL Injection in URL parameters by checking for differential responses."""
    findings = []
    session = get_authenticated_session(auth)
    params = get_url_params(url)

    try:
        baseline_res = session.get(url, timeout=5, verify=verify_ssl, allow_redirects=False)
        baseline_len = len(baseline_res.text)
    except requests.RequestException:
        return []

    for param in params:
        for payload in PAYLOADS["nosql_injection"]:
            test_url = build_url_with_payload(url, param, payload)
            try:
                response = session.get(test_url, timeout=5, verify=verify_ssl, allow_redirects=False)
                # A successful injection might return a different content length (e.g., more or fewer results)
                if response.ok and len(response.text) != baseline_len:
                    findings.append({
                        "type": "NoSQL Injection (URL)", "severity": "High",
                        "url": test_url, "payload": payload,
                        "evidence": f"Response length ({len(response.text)}) differed from baseline ({baseline_len}), indicating the query was manipulated.",
                        "poc": generate_curl_poc(url=test_url, auth=auth)
                    })
                    return findings # Return early on first finding for this parameter
            except requests.RequestException:
                continue
    return findings


def check_nosql_injection_in_form(base_url: str, form_details: Dict[str, Any], verify_ssl: bool, auth: Optional[Dict[str, Any]] = None) -> List[Dict]:
    """Tests for NoSQL Injection in form fields."""
    findings = []
    session = get_authenticated_session(auth)
    action_url = urljoin(base_url, form_details.get("action", ""))
    method = form_details.get("method", "get").lower()
    injectable_fields = get_injectable_fields(form_details)
    
    original_data = {field.get("name"): field.get("value", "test") for field in form_details.get("inputs", []) if field.get("name")}
    
    try:
        if method == "post":
            baseline_res = session.post(action_url, data=original_data, timeout=5, verify=verify_ssl)
        else:
            baseline_res = session.get(action_url, params=original_data, timeout=5, verify=verify_ssl)
        baseline_len = len(baseline_res.text)
    except requests.RequestException:
        return []


    for input_field in injectable_fields:
        input_name = input_field.get("name")
        if not input_name: continue

        for payload in PAYLOADS["nosql_injection"]:
            form_data = original_data.copy()
            form_data[input_name] = payload
            
            try:
                if method == "post":
                    response = session.post(action_url, data=form_data, timeout=10, verify=verify_ssl)
                else:
                    response = session.get(action_url, params=form_data, timeout=10, verify=verify_ssl)
                
                if response.ok and len(response.text) != baseline_len:
                    findings.append({
                        "type": "NoSQL Injection (Form)", "severity": "High",
                        "url": action_url, "payload": payload,
                        "evidence": f"Response length ({len(response.text)}) for field '{input_name}' differed from baseline ({baseline_len}).",
                        "poc": generate_curl_poc(url=action_url, method=method, data=form_data, auth=auth)
                    })
                    return findings
            except requests.RequestException:
                continue
    return findings
