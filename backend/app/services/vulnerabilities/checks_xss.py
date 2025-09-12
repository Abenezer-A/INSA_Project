import requests
from typing import List, Dict, Any, Optional
from urllib.parse import urljoin

# Local application imports
from app.services import gemini_analyzer
from .common.payloads import PAYLOADS, generate_stored_xss_probe
from .common.utils import (
    get_url_params, build_url_with_payload, get_injectable_fields, 
    get_authenticated_session, generate_curl_poc
)

def check_xss_in_url(url: str, verify_ssl: bool, auth: Optional[Dict[str, Any]] = None) -> List[Dict]:
    """Scans for Reflected XSS in URL parameters, with auth and PoC generation."""
    findings = []
    session = get_authenticated_session(auth)
    params = get_url_params(url)

    # --- ADAPTIVE PAYLOAD GENERATION ---
    static_payloads = PAYLOADS["xss"]
    ai_payloads = gemini_analyzer.generate_adaptive_payloads("Reflected XSS")
    combined_payloads = static_payloads + ai_payloads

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
                    return findings # Return on first successful payload for this parameter
            except requests.RequestException:
                continue
    return findings

def check_xss_in_form(base_url: str, form_details: Dict[str, Any], verify_ssl: bool, auth: Optional[Dict[str, Any]] = None) -> List[Dict]:
    """Tests for reflected XSS in form fields, with auth and PoC generation."""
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
            form_data = {field.get("name"): payload if field.get("name") == input_name else field.get("value", "test")
                         for field in form_details.get("inputs", []) if field.get("name")}
            
            try:
                if method == "post":
                    response = session.post(action_url, data=form_data, timeout=10, verify=verify_ssl)
                else:
                    response = session.get(action_url, params=form_data, timeout=10, verify=verify_ssl)
                
                if payload in response.text:
                    findings.append({
                        "type": "Cross-Site Scripting (Form-Based)", "severity": "High",
                        "url": action_url, "payload": payload,
                        "evidence": f"Payload reflected for field '{input_name}'.",
                        "poc": generate_curl_poc(url=action_url, method=method, data=form_data, auth=auth)
                    })
                    break # Move to next input field
            except requests.RequestException:
                continue
    return findings

def inject_stored_xss_probes(form_details: Dict[str, Any], verify_ssl: bool, auth: Optional[Dict[str, Any]] = None) -> Dict[str, Dict]:
    """
    Injects unique probes into form fields to test for Stored XSS.
    Returns a dictionary mapping the probe to its injection point details.
    """
    probes = {}
    session = get_authenticated_session(auth)
    base_url = form_details.get("url") # The URL where the form was found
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
            if method == "post":
                session.post(action_url, data=form_data, timeout=10, verify=verify_ssl)
            else:
                session.get(action_url, params=form_data, timeout=10, verify=verify_ssl)
            
            probes[probe] = {
                "injection_url": action_url,
                "injection_param": input_name,
                "poc": generate_curl_poc(url=action_url, method=method, data=form_data, auth=auth)
            }
        except requests.RequestException as e:
            print(f"[Stored XSS Injector] Request failed for {action_url}: {e}")
            continue
    return probes