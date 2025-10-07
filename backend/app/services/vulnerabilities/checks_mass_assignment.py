import requests
import json
import copy
from typing import List, Dict, Any, Optional

from app.services.common.utils import get_authenticated_session, generate_curl_poc

# Common sensitive fields to test for mass assignment
# UPGRADED based on your report
SENSITIVE_FIELDS = {
    "isAdmin": True,
    "is_admin": True,
    "role": "admin",
    "account_type": "premium",
    "balance": 99999,
    "credit": 99999,
    "is_staff": True,
    "user_role": "administrator",
    "is_superuser": True
}

def check_mass_assignment(
    endpoint_details: Dict[str, Any],
    verify_ssl: bool,
    auth: Optional[Dict[str, Any]] = None
) -> List[Dict]:
    """
    Tests for Mass Assignment (BOPLA) vulnerabilities in JSON endpoints by injecting
    sensitive fields into the request body.
    """
    findings = []
    session = get_authenticated_session(auth)
    session.headers.update({"Content-Type": "application/json", "Accept": "application/json"})
    
    url = endpoint_details.get("url")
    method = endpoint_details.get("method", "post").lower()
    original_body = endpoint_details.get("json_body", {})

    if not url or not original_body or not isinstance(original_body, dict):
        return []

    if method not in ["post", "put", "patch"]:
        return []

    for key, value in SENSITIVE_FIELDS.items():
        if key in original_body:
            continue # Don't test fields that are already part of the request

        fuzzed_body = copy.deepcopy(original_body)
        fuzzed_body[key] = value

        try:
            response = session.request(
                method, url,
                json=fuzzed_body,
                timeout=10,
                verify=verify_ssl,
                allow_redirects=False
            )

            if response.ok:
                try:
                    response_json = response.json()
                    if key in response_json and response_json[key] == value:
                        findings.append({
                            "type": "Mass Assignment (BOPLA)",
                            "severity": "HIGH",
                            "url": url,
                            "payload": json.dumps({key: value}),
                            "evidence": f"Successfully injected and assigned the sensitive field '{key}'. The server accepted the value and reflected it in the response.",
                            "poc": generate_curl_poc(url=url, method=method, json_data=fuzzed_body, auth=auth)
                        })
                except json.JSONDecodeError:
                    continue 

        except requests.RequestException as e:
            print(f"[Mass Assignment] Request failed for {url}: {e}")
            continue
            
    return findings