import requests
from typing import List, Dict, Any, Optional
from urllib.parse import urljoin

from app.services import gemini_analyzer
from .common.payloads import PAYLOADS, generate_stored_xss_probe
from .common.utils import (
    get_url_params, build_url_with_payload, get_injectable_fields,
    get_authenticated_session, generate_curl_poc
)

# ... (check_xss_in_url and check_xss_in_form remain unchanged) ...
def check_xss_in_url(url: str, verify_ssl: bool, auth: Optional[Dict[str, Any]] = None) -> List[Dict]:
    findings = []
    session = get_authenticated_session(auth)
    params = get_url_params(url)
    combined_payloads = PAYLOADS["xss"] + gemini_analyzer.generate_adaptive_payloads("Reflected XSS")
    for param in params:
        for payload in combined_payloads:
            test_url = build_url_with_payload(url, param, payload)
            try:
                response = session.get(test_url, timeout=5, verify=verify_ssl, allow_redirects=False)
                if payload in response.text:
                    snippet_start = max(0, response.text.find(payload) - 70)
                    snippet_end = min(len(response.text), response.text.find(payload) + len(payload) + 70)
                    evidence_snippet = response.text[snippet_start:snippet_end].strip()
                    findings.append({
                        "type": "Cross-Site Scripting (URL Parameter)", "severity": "High",
                        "url": test_url, "payload": payload,
                        "evidence": f"Payload reflected in response. Snippet: ...{evidence_snippet}...",
                        "poc": generate_curl_poc(url=test_url, auth=auth)
                    })
                    return findings
            except requests.RequestException:
                continue
    return findings

def check_xss_in_form(base_url: str, form_details: Dict[str, Any], verify_ssl: bool, auth: Optional[Dict[str, Any]] = None) -> List[Dict]:
    findings = []
    session = get_authenticated_session(auth)
    action_url = urljoin(base_url, form_details.get("action", ""))
    method = form_details.get("method", "get").lower()
    injectable_fields = get_injectable_fields(form_details)
    combined_payloads = PAYLOADS["xss"] + gemini_analyzer.generate_adaptive_payloads("Reflected XSS in Form")
    for input_field in injectable_fields:
        input_name = input_field.get("name")
        if not input_name: continue
        for payload in combined_payloads:
            form_data = {}
            for inp in form_details.get("inputs", []):
                if inp.get("name"):
                    if inp.get("name") == input_name:
                        form_data[inp.get("name")] = payload
                    elif inp.get("type") != "submit":
                        form_data[inp.get("name")] = inp.get("value", "test")
            try:
                response = session.request(method, action_url, data=form_data if method == 'post' else None, params=form_data if method == 'get' else None, timeout=10, verify=verify_ssl)
                if payload in response.text:
                    findings.append({
                        "type": "Cross-Site Scripting (Form-Based)", "severity": "High",
                        "url": action_url, "payload": payload,
                        "evidence": f"Payload reflected for field '{input_name}'.",
                        "poc": generate_curl_poc(url=action_url, method=method, data=form_data, auth=auth)
                    })
                    break
            except requests.RequestException:
                continue
    return findings


# --- THIS IS FIXED ---
# The function signature now correctly includes 'base_url' as the first argument,
# matching how it is called in the scanner orchestrator and preventing the TypeError.
def inject_stored_xss_probes(base_url: str, form_details: Dict[str, Any], verify_ssl: bool, auth: Optional[Dict[str, Any]] = None) -> Dict[str, Dict]:
    probes = {}
    session = get_authenticated_session(auth)
    action_url = urljoin(base_url, form_details.get("action", ""))
    method = form_details.get("method", "get").lower()
    injectable_fields = get_injectable_fields(form_details)

    for input_field in injectable_fields:
        input_name = input_field.get("name")
        if not input_name: continue

        probe = generate_stored_xss_probe()
        form_data = {field.get("name"): probe if field.get("name") == input_name else field.get("value", "test")
                     for field in form_details.get("inputs", []) if field.get("name")}
        
        try:
            session.request(method, action_url, data=form_data if method == 'post' else None, params=form_data if method == 'get' else None, timeout=10, verify=verify_ssl)
            probes[probe] = {
                "injection_url": action_url,
                "injection_param": input_name,
                "poc": generate_curl_poc(url=action_url, method=method, data=form_data, auth=auth)
            }
        except requests.RequestException as e:
            print(f"[Stored XSS Injector] Request failed for {action_url}: {e}")
            continue
    return probes