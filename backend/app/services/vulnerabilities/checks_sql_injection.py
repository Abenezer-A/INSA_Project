import requests
import time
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

# A list of common strings found in database error messages
DB_ERROR_INDICATORS = [
    "sql syntax", "mysql", "unclosed quotation", "odbc driver", 
    "invalid input syntax", "you have an error in your sql syntax",
    "ora-009", "microsoft ole db provider for odbc drivers"
]

def check_sql_injection_in_url(url: str, verify_ssl: bool, auth: Optional[Dict[str, Any]] = None) -> List[Dict]:
    """Scans for error-based SQL Injection in URL parameters."""
    findings = []
    session = get_authenticated_session(auth)
    params = get_url_params(url)

    for param in params:
        for payload in PAYLOADS["sqli_error"]:
            test_url = build_url_with_payload(url, param, payload)
            try:
                response = session.get(test_url, timeout=5, verify=verify_ssl, allow_redirects=False)
                for error in DB_ERROR_INDICATORS:
                    if error in response.text.lower():
                        findings.append({
                            "type": "SQL Injection (Error-Based)", "severity": "Critical",
                            "url": test_url, "payload": payload,
                            "evidence": f"Detected database error: '{error}'.",
                            "poc": generate_curl_poc(url=test_url, auth=auth)
                        })
                        return findings
            except requests.RequestException:
                continue
    return findings

def check_boolean_based_sqli_in_url(url: str, verify_ssl: bool, auth: Optional[Dict[str, Any]] = None) -> List[Dict]:
    """Scans for boolean-based blind SQL Injection using content differentials."""
    findings = []
    session = get_authenticated_session(auth)
    params = get_url_params(url)

    try:
        original_res = session.get(url, timeout=5, verify=verify_ssl)
        original_len = len(original_res.text)
    except requests.RequestException:
        return []

    for param in params:
        for payload_pair in PAYLOADS["sqli_boolean"]:
            true_payload, false_payload = payload_pair["true"], payload_pair["false"]
            true_url = build_url_with_payload(url, param, true_payload)
            false_url = build_url_with_payload(url, param, false_payload)
            
            try:
                true_res = session.get(true_url, timeout=5, verify=verify_ssl)
                false_res = session.get(false_url, timeout=5, verify=verify_ssl)

                if true_res.ok and false_res.ok and len(true_res.text) != original_len and len(false_res.text) == original_len:
                    findings.append({
                        "type": "SQL Injection (Boolean-Based Blind)", "severity": "Critical",
                        "url": true_url, "payload": true_payload,
                        "evidence": "Server response differed for TRUE and FALSE conditions, indicating a blind SQLi vulnerability.",
                        "poc": generate_curl_poc(url=true_url, auth=auth)
                    })
                    return findings
            except requests.RequestException:
                continue
    return findings


def check_sqli_in_form(base_url: str, form_details: Dict[str, Any], verify_ssl: bool, auth: Optional[Dict[str, Any]] = None) -> List[Dict]:
    """Tests for error-based SQL Injection in form fields."""
    findings = []
    session = get_authenticated_session(auth)
    action_url = urljoin(base_url, form_details.get("action", ""))
    method = form_details.get("method", "get").lower()
    injectable_fields = get_injectable_fields(form_details)

    for input_field in injectable_fields:
        input_name = input_field.get("name")
        if not input_name: continue

        for payload in PAYLOADS["sqli_error"]:
            form_data = {field.get("name"): payload if field.get("name") == input_name else field.get("value", "test")
                         for field in form_details.get("inputs", []) if field.get("name")}
            
            try:
                response = session.request(method, action_url, data=form_data if method == 'post' else None, params=form_data if method == 'get' else None, timeout=10, verify=verify_ssl)
                for error in DB_ERROR_INDICATORS:
                    if error in response.text.lower():
                        findings.append({
                            "type": "SQL Injection (Error-Based, Form)", "severity": "Critical",
                            "url": action_url, "payload": payload,
                            "evidence": f"Field '{input_name}' returned database error '{error}'.",
                            "poc": generate_curl_poc(url=action_url, method=method, data=form_data, auth=auth)
                        })
                        return findings
            except requests.RequestException:
                continue
    return findings

def check_time_based_sqli_in_url(url: str, verify_ssl: bool, auth: Optional[Dict[str, Any]] = None) -> List[Dict]:
    """Tests for time-based blind SQL injection in URLs."""
    findings = []
    session = get_authenticated_session(auth)
    params = get_url_params(url)
    time_delay = 10

    for param in params:
        try:
            start_time = time.time()
            session.get(url, timeout=5, verify=verify_ssl, allow_redirects=False)
            baseline_duration = time.time() - start_time
        except requests.RequestException:
            continue

        for payload in PAYLOADS["sqli_time"]:
            test_url = build_url_with_payload(url, param, payload)
            try:
                start_time = time.time()
                session.get(test_url, timeout=time_delay + 5, verify=verify_ssl, allow_redirects=False)
                response_duration = time.time() - start_time
                
                if response_duration > baseline_duration + (time_delay * 0.9):
                    findings.append({
                        "type": "SQL Injection (Time-Based Blind)", "severity": "Critical",
                        "url": test_url, "payload": payload,
                        "evidence": f"Response took {response_duration:.2f}s, significantly longer than baseline of {baseline_duration:.2f}s.",
                        "poc": generate_curl_poc(url=test_url, auth=auth)
                    })
                    return findings
            except requests.RequestException:
                continue
    return findings

def check_time_based_sqli_in_form(base_url: str, form_details: Dict[str, Any], verify_ssl: bool, auth: Optional[Dict[str, Any]] = None) -> List[Dict]:
    """Tests for time-based blind SQL injection in form fields."""
    findings = []
    session = get_authenticated_session(auth)
    action_url = urljoin(base_url, form_details.get("action", ""))
    method = form_details.get("method", "get").lower()
    injectable_fields = get_injectable_fields(form_details)
    time_delay = 10

    baseline_data = {field.get("name"): field.get("value", "test") for field in form_details.get("inputs", []) if field.get("name")}
    try:
        start_time = time.time()
        session.request(method, action_url, data=baseline_data if method == 'post' else None, params=baseline_data if method == 'get' else None, timeout=5, verify=verify_ssl)
        baseline_duration = time.time() - start_time
    except requests.RequestException:
        return []

    for input_field in injectable_fields:
        input_name = input_field.get("name")
        if not input_name: continue
        
        for payload in PAYLOADS["sqli_time"]:
            form_data = baseline_data.copy()
            form_data[input_name] = payload
            try:
                start_time = time.time()
                session.request(method, action_url, data=form_data if method == 'post' else None, params=form_data if method == 'get' else None, timeout=time_delay + 5, verify=verify_ssl)
                response_duration = time.time() - start_time

                if response_duration > baseline_duration + (time_delay * 0.9):
                    findings.append({
                        "type": "SQL Injection (Time-Based Blind, Form)", "severity": "Critical",
                        "url": action_url, "payload": payload,
                        "evidence": f"Field '{input_name}' response took {response_duration:.2f}s, longer than baseline of {baseline_duration:.2f}s.",
                        "poc": generate_curl_poc(url=action_url, method=method, data=form_data, auth=auth)
                    })
                    return findings
            except requests.RequestException:
                continue
    return findings
