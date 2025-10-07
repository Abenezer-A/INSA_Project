import requests
import random
from typing import List, Dict, Any, Optional
from urllib.parse import urlparse, urlunparse

# Local application imports
from app.services.common.utils import get_authenticated_session, generate_curl_poc

def check_bola_in_url_path(url: str, verify_ssl: bool, auth: Optional[Dict[str, Any]] = None) -> List[Dict]:
    """
    Tests for BOLA/IDOR by comparing manipulated ID responses against a 'not found' baseline,
    with full authentication support and PoC generation.
    """
    findings = []
    session = get_authenticated_session(auth)
    parsed_url = urlparse(url)
    
    try:
        # Request a resource that is extremely unlikely to exist to get a baseline
        random_id = random.randint(9000000, 9999999)
        base_path = parsed_url.path.rsplit('/', 1)[0]
        not_found_url = urlunparse(parsed_url._replace(path=f"{base_path}/{random_id}"))
        not_found_res = session.get(not_found_url, timeout=5, allow_redirects=False, verify=verify_ssl)
        not_found_content_len = len(not_found_res.text)
    except (requests.RequestException, IndexError):
        # If we can't establish a baseline (e.g., root URL), we can't reliably test.
        return []

    path_parts = parsed_url.path.strip('/').split('/')
    for i, part in enumerate(path_parts):
        if part.isdigit() and len(part) < 7: # Avoid long session-like IDs
            original_id = int(part)
            for offset in [-2, -1, 1, 2]: # Test adjacent IDs
                test_id = original_id + offset
                if test_id <= 0: continue

                new_path_parts = path_parts[:]
                new_path_parts[i] = str(test_id)
                new_path = "/" + "/".join(new_path_parts)
                test_url = urlunparse(parsed_url._replace(path=new_path))

                try:
                    response = session.get(test_url, timeout=5, allow_redirects=False, verify=verify_ssl)
                    # A potential vulnerability exists if the status is OK and the page content
                    # is significantly different from the "not found" baseline.
                    if response.ok and abs(len(response.text) - not_found_content_len) > 100: # 100 is a heuristic threshold
                        findings.append({
                            "type": "Broken Object Level Authorization (BOLA/IDOR)",
                            "severity": "High",
                            "url": test_url,
                            "payload": f"Manipulated ID: {test_id}",
                            "evidence": f"Accessed resource with manipulated ID '{test_id}'. Response was {response.status_code} and content differed from the 'Not Found' baseline.",
                            "poc": generate_curl_poc(url=test_url, auth=auth)
                        })
                        return findings # Found a potential vector, return immediately
                except requests.RequestException:
                    continue
    return findings