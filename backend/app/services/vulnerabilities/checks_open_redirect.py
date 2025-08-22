import requests
from typing import List, Dict, Any, Optional
from urllib.parse import urlparse

# Local application imports
from .common.utils import get_url_params, build_url_with_payload, get_authenticated_session, generate_curl_poc
from ..oob_client import generate_oob_payload

def check_open_redirect(url: str, verify_ssl: bool, auth: Optional[Dict[str, Any]] = None) -> List[Dict]:
    """
    Tests for open redirect vulnerabilities by manipulating URL parameters
    and checking for a redirect to a malicious, out-of-band domain.
    """
    findings = []
    session = get_authenticated_session(auth)
    params = get_url_params(url)
    
    # Generate one OOB domain for this check
    oob_domain, _ = generate_oob_payload()
    oob_payload_url = f"http://{oob_domain}"

    for param, values in params.items():
        original_value = values[0]
        # Check if the parameter value looks like a URL, a common pattern for redirects
        if original_value.startswith("http") or original_value.startswith("/"):
            test_url = build_url_with_payload(url, param, oob_payload_url)
            try:
                # Make the request but do NOT follow redirects
                response = session.get(test_url, timeout=5, verify=verify_ssl, allow_redirects=False)

                # An open redirect is confirmed if we get a 3xx status and the Location header points to our payload
                if response.status_code in [301, 302, 303, 307, 308]:
                    location_header = response.headers.get("Location", "")
                    if oob_domain in location_header:
                        findings.append({
                            "type": "Open Redirect",
                            "severity": "Medium",
                            "url": test_url,
                            "payload": oob_payload_url,
                            "evidence": f"Request was redirected to a malicious location: {location_header}",
                            "poc": generate_curl_poc(url=test_url, auth=auth)
                        })
                        return findings # Found it, no need to test other params on this URL
            except requests.RequestException:
                continue
    return findings