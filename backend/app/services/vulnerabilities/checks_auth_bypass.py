# backend/app/services/vulnerabilities/checks_auth_bypass.py

import requests
import json
from typing import List, Dict, Any, Optional
from urllib.parse import urljoin

from app.services.common.payloads import PAYLOADS
from app.services.common.utils import get_authenticated_session, generate_curl_poc

def check_sqli_bypass_in_login_form(base_url: str, form_details: Dict[str, Any], verify_ssl: bool, auth: Optional[Dict[str, Any]] = None) -> List[Dict]:
    """Tests for BOOLEAN-BASED SQL Injection in traditional HTML login forms that lead to an auth bypass."""
    findings = []
    session = get_authenticated_session(auth)
    action_url = urljoin(base_url, form_details.get("action", ""))
    method = form_details.get("method", "get").lower()

    username_fields = {'username', 'user', 'email', 'login', 'userid', 'user_id'}
    user_field_name = next((inp.get("name") for inp in form_details.get("inputs", []) if inp.get("name", "").lower() in username_fields), None)
    
    if not user_field_name:
        return []

    for payload in PAYLOADS["sqli_auth_bypass"]:
        form_data = {inp.get("name"): payload if inp.get("name") == user_field_name else "anypassword" for inp in form_details.get("inputs", []) if inp.get("name")}
        
        try:
            response = session.request(method, action_url, data=form_data, timeout=10, verify=verify_ssl, allow_redirects=False)
            is_redirect = response.status_code in [301, 302, 303, 307, 308]
            has_session_cookie = 'Set-Cookie' in response.headers
            redirect_location = response.headers.get("Location", "")
            is_plausible_redirect = "dashboard" in redirect_location or "account" in redirect_location or redirect_location == "/"

            if is_redirect and is_plausible_redirect or has_session_cookie:
                findings.append({
                    "type": "Authentication Bypass (SQLi)", "severity": "CRITICAL",
                    "url": action_url, "payload": payload,
                    "evidence": f"Successfully bypassed login. Server responded with {response.status_code} and redirected to '{redirect_location}'.",
                    "poc": generate_curl_poc(url=action_url, method=method, data=form_data, auth=auth)
                })
                return findings
        except requests.RequestException:
            continue
    return findings

def check_json_auth_bypass(endpoint_details: Dict[str, Any], verify_ssl: bool, auth: Optional[Dict[str, Any]] = None) -> List[Dict]:
    """Tests for boolean-based SQL Injection in JSON login endpoints that lead to an auth bypass."""
    findings = []
    session = get_authenticated_session(auth)
    session.headers.update({"Content-Type": "application/json", "Accept": "application/json"})
    
    url = endpoint_details.get("url")
    method = endpoint_details.get("method", "post").lower()
    original_body = endpoint_details.get("json_body", {})

    if not (url and original_body and isinstance(original_body, dict)):
        return []

    username_fields = {'username', 'user', 'email', 'login', 'userid', 'user_id'}
    username_key = next((key for key in original_body if key.lower() in username_fields), None)
    if not username_key:
        return []

    for payload in PAYLOADS["sqli_auth_bypass"]:
        fuzzed_body = {key: "dummy-password" for key in original_body}
        fuzzed_body[username_key] = payload

        try:
            response = session.request(method, url, json=fuzzed_body, timeout=10, verify=verify_ssl, allow_redirects=False)
            has_session_cookie = 'Set-Cookie' in response.headers
            body_indicates_success = '"token"' in response.text.lower() or '"status":"success"' in response.text.lower()

            if response.status_code == 200 and (has_session_cookie or body_indicates_success):
                findings.append({
                    "type": "Authentication Bypass (JSON SQLi)", "severity": "CRITICAL",
                    "url": url, "payload": payload,
                    "evidence": "Successfully bypassed login at JSON endpoint. Server responded with a success message and/or a session token.",
                    "poc": generate_curl_poc(url=url, method=method, json_data=fuzzed_body, auth=auth)
                })
                return findings
        except requests.RequestException:
            continue
    return findings