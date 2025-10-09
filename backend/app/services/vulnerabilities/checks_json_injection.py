import requests
import json
from typing import List, Dict, Any, Optional
import copy

# Local application imports
from app.services.common.payloads import PAYLOADS
from app.services.common.utils import get_authenticated_session, generate_curl_poc

def check_injections_in_json_body(
    url: str,
    method: str,
    json_body: Dict[str, Any],
    verify_ssl: bool,
    auth: Optional[Dict[str, Any]] = None
) -> List[Dict]:
    """
    Recursively fuzzes JSON request bodies to find SQLi and XSS vulnerabilities,
    generating a PoC for every finding.
    """
    session = get_authenticated_session(auth)
    session.headers.update({"Content-Type": "application/json", "Accept": "application/json"})
    
    findings_set = set()

    def fuzz_recursive(original_obj, current_path=[]):
        """A recursive helper to traverse and fuzz the JSON object."""
        if isinstance(original_obj, dict):
            for key, value in original_obj.items():
                fuzz_recursive(value, current_path + [key])
        elif isinstance(original_obj, list):
            for i, item in enumerate(original_obj):
                fuzz_recursive(item, current_path + [i])
        elif isinstance(original_obj, (str, int, float)):
            for payload_type, payloads in PAYLOADS.items():
                if payload_type not in ["sqli_error", "xss"]: continue

                for payload in payloads:
                    fuzzed_body = copy.deepcopy(json_body)
                    sub_obj = fuzzed_body
                    for key in current_path[:-1]: sub_obj = sub_obj[key]
                    sub_obj[current_path[-1]] = payload

                    try:
                        response = session.request(method, url, json=fuzzed_body, timeout=10, verify=verify_ssl)
                        
                        if payload_type == "sqli_error":
                            for error in ["sql syntax", "unclosed quotation"]:
                                if error in response.text.lower():
                                    evidence = f"Injected payload into JSON path '{' -> '.join(map(str, current_path))}'. Response contained error: '{error}'."
                                    poc = generate_curl_poc(url=url, method=method, json_data=fuzzed_body, auth=auth)
                                    findings_set.add(("SQL Injection (JSON)", evidence, payload, poc))
                        
                        if payload_type == "xss":
                            if payload in response.text:
                                evidence = f"Payload injected into JSON path '{' -> '.join(map(str, current_path))}' was reflected in response."
                                poc = generate_curl_poc(url=url, method=method, json_data=fuzzed_body, auth=auth)
                                findings_set.add(("Reflected XSS (JSON)", evidence, payload, poc))

                    except requests.RequestException:
                        continue
    
    fuzz_recursive(json_body)

    return [{
        "type": f_type, "severity": "Critical" if "SQL" in f_type else "Medium", "url": url,
        "payload": f_payload, "evidence": f_evidence, "poc": f_poc
    } for f_type, f_evidence, f_payload, f_poc in findings_set]