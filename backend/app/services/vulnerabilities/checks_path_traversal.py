import requests
from typing import List, Dict, Any, Optional
from urllib.parse import urlparse

from .common.payloads import PAYLOADS
from .common.utils import get_url_params, build_url_with_payload, get_authenticated_session, generate_curl_poc

# Content signatures to look for in the response to confirm path traversal
TRAVERSAL_SIGNATURES = {
    "root:x:0:0": "passwd file",
    "[fonts]": "win.ini file"
}

def check_path_traversal(url: str, verify_ssl: bool, auth: Optional[Dict[str, Any]] = None) -> List[Dict]:
    """
    Tests for Path Traversal vulnerabilities in URL parameters.
    """
    findings = []
    session = get_authenticated_session(auth)
    params = get_url_params(url)

    candidate_params = [p for p, v in params.items() if v and ('.' in v[0] or '/' in v[0])]

    for param in candidate_params:
        for payload in PAYLOADS["path_traversal"]:
            test_url = build_url_with_payload(url, param, payload)
            try:
                response = session.get(test_url, timeout=5, verify=verify_ssl, allow_redirects=False)
                for signature, file_type in TRAVERSAL_SIGNATURES.items():
                    if signature in response.text:
                        findings.append({
                            "type": "Path Traversal",
                            "severity": "High",
                            "url": test_url,
                            "payload": payload,
                            "evidence": f"Successfully read a known {file_type}. Response contained signature: '{signature}'.",
                            "poc": generate_curl_poc(url=test_url, auth=auth)
                        })
                        return findings
            except requests.RequestException:
                continue
    return findings