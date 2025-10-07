import requests
import random
import string
from typing import List, Dict, Any, Optional
from urllib.parse import urljoin
from difflib import SequenceMatcher

from app.services.common.utils import get_authenticated_session, generate_curl_poc
from app.services.common.payloads import PAYLOADS # <-- THIS IS THE CORRECTED IMPORT

def check_path_traversal_in_url(
    url: str,
    verify_ssl: bool,
    auth: Optional[Dict[str, Any]] = None
) -> List[Dict]:
    """
    Tests for path traversal vulnerabilities by injecting payloads into URL parameters.
    """
    findings = []
    session = get_authenticated_session(auth)
    
    # Simple check: Does the URL have query parameters?
    if '?' not in url:
        return []

    base_url, query_string = url.split('?', 1)
    params = query_string.split('&')

    for i, param in enumerate(params):
        if '=' not in param:
            continue
        
        param_name, original_value = param.split('=', 1)
        for payload in PAYLOADS["path_traversal"]:
            fuzzed_params = params[:]
            fuzzed_params[i] = f"{param_name}={payload}"
            test_url = f"{base_url}?{'&'.join(fuzzed_params)}"

            try:
                response = session.get(test_url, timeout=7, verify=verify_ssl, allow_redirects=False)
                # Look for content typical of /etc/passwd or win.ini
                if "root:x:0:0:" in response.text or "[fonts]" in response.text or "127.0.0.1" in response.text:
                    findings.append({
                        "type": "Path Traversal",
                        "severity": "HIGH",
                        "url": test_url,
                        "payload": payload,
                        "evidence": f"The server response for parameter '{param_name}' contained content indicative of a local file, suggesting successful path traversal.",
                        "poc": generate_curl_poc(url=test_url, auth=auth)
                    })
                    return findings # Found one, no need to continue
            except requests.RequestException:
                continue
    return findings


def check_username_enumeration(
    base_url: str,
    form_details: Dict[str, Any],
    verify_ssl: bool,
    auth: Optional[Dict[str, Any]] = None
) -> List[Dict]:
    """
    Detects username enumeration by comparing responses for a known-good, a common, 
    and a known-bad username on a password reset form.
    """
    session = get_authenticated_session(auth)
    action_url = urljoin(base_url, form_details.get("action", ""))
    method = form_details.get("method", "post").lower()

    # Find the email/username field in the form
    username_fields = {'username', 'user', 'email', 'login'}
    user_field_name = next((inp.get("name") for inp in form_details.get("inputs", []) if inp.get("name", "").lower() in username_fields), None)
    
    if not user_field_name:
        return []

    # Generate a random non-existent username
    random_user = ''.join(random.choices(string.ascii_lowercase + string.digits, k=12))
    
    test_users = {"admin": "a common, existing username", f"{random_user}@example.com": "a non-existent username"}
    responses = {}

    for user, desc in test_users.items():
        form_data = {inp.get("name"): inp.get("value", user) if inp.get("name") == user_field_name else inp.get("value", "test") for inp in form_details.get("inputs", []) if inp.get("name")}
        
        try:
            if method == 'post':
                res = session.post(action_url, data=form_data, timeout=7, verify=verify_ssl)
            else:
                res = session.get(action_url, params=form_data, timeout=7, verify=verify_ssl)
            responses[desc] = res.text
        except requests.RequestException:
            return [] # Can't perform the check if requests fail

    if len(responses) < 2:
        return []

    # Differential analysis
    similarity = SequenceMatcher(None, responses["a common, existing username"], responses["a non-existent username"]).ratio()
    
    # If responses are significantly different, enumeration is likely possible
    if similarity < 0.95: # 95% is a heuristic threshold
        return [{
            "type": "Username Enumeration",
            "severity": "MEDIUM",
            "url": action_url,
            "payload": f"Tested with '{list(test_users.keys())[0]}' vs '{list(test_users.keys())[1]}'",
            "evidence": f"The application provides different responses for valid and invalid usernames, allowing an attacker to build a list of valid users. Similarity ratio: {similarity:.2f}",
            "poc": f"Submit a password reset request for 'admin' and for a random username. Observe the difference in the server's response."
        }]
        
    return []