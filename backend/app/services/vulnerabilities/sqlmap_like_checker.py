import requests
from difflib import SequenceMatcher
from typing import List, Dict, Any, Optional

from app.services.common.payloads import PAYLOADS
from app.services.common.utils import (
    get_url_params,
    build_url_with_payload,
    get_authenticated_session,
    generate_curl_poc
)

# Define boundaries to test. sqlmap tests many more, but this is a great start.
# Each boundary has a corresponding boolean payload structure.
BOUNDARIES = {
    "'": {"true": "' AND '1'='1", "false": "' AND '1'='2"},
    '"': {"true": '" AND "1"="1', "false": '" AND "1"="2'},
    "":  {"true": " AND 1=1", "false": " AND 1=2"},
    ")": {"true": ") AND (1=1", "false": ") AND (1=2"},
}

# Similarity ratio threshold. If pages are less than 95% similar, we consider them different.
SIMILARITY_THRESHOLD = 0.95

def check_sqli_sqlmap_style(url: str, verify_ssl: bool, auth: Optional[Dict[str, Any]] = None) -> List[Dict]:
    """
    Mimics sqlmap's core blind SQLi detection technique by:
    1. Probing for a valid SQL boundary character ('", etc.).
    2. Confirming control using differential analysis of TRUE/FALSE responses.
    """
    findings = []
    session = get_authenticated_session(auth)
    params = get_url_params(url)

    try:
        # 1. Get a baseline response for a normal request.
        baseline_res = session.get(url, timeout=10, verify=verify_ssl, allow_redirects=True)
        if not baseline_res.ok:
            return [] # Can't test if the page is already broken.
        baseline_content = baseline_res.text
    except requests.RequestException:
        return []

    for param_name, param_values in params.items():
        original_value = param_values[0]

        # 2. Probe for a boundary by injecting characters and looking for a change.
        for boundary, payloads in BOUNDARIES.items():
            probe_payload = f"{original_value}{boundary}"
            probe_url = build_url_with_payload(url, param_name, probe_payload)

            try:
                probe_res = session.get(probe_url, timeout=10, verify=verify_ssl)
                probe_content = probe_res.text
                
                # Check if the probe caused a significant change in the page content.
                probe_similarity = SequenceMatcher(None, baseline_content, probe_content).ratio()

                if probe_similarity < SIMILARITY_THRESHOLD:
                    # This boundary seems to have broken the query! Now we confirm control.
                    print(f"[*] Potential boundary found for param '{param_name}': {boundary if boundary else 'None'}")
                    
                    true_payload = f"{original_value}{payloads['true']}"
                    false_payload = f"{original_value}{payloads['false']}"
                    
                    true_url = build_url_with_payload(url, param_name, true_payload)
                    false_url = build_url_with_payload(url, param_name, false_payload)

                    true_confirm_res = session.get(true_url, timeout=10, verify=verify_ssl)
                    false_confirm_res = session.get(false_url, timeout=10, verify=verify_ssl)
                    
                    # 3. Differential Analysis: Compare TRUE/FALSE responses to the baseline.
                    true_similarity = SequenceMatcher(None, baseline_content, true_confirm_res.text).ratio()
                    false_similarity = SequenceMatcher(None, baseline_content, false_confirm_res.text).ratio()

                    # The magic happens here:
                    # - A TRUE injection should result in a page SIMILAR to the original.
                    # - A FALSE injection should result in a page DIFFERENT from the original.
                    if true_similarity > SIMILARITY_THRESHOLD and false_similarity < SIMILARITY_THRESHOLD:
                        print(f"[!] CONFIRMED Blind SQLi on param '{param_name}'!")
                        findings.append({
                            "type": "Blind SQL Injection (sqlmap-style)",
                            "severity": "Critical",
                            "url": url,
                            "payload": true_payload,
                            "evidence": (
                                f"Parameter '{param_name}' is vulnerable. "
                                f"A boolean TRUE payload resulted in a page {true_similarity:.2f} similar to the original, "
                                f"while a FALSE payload resulted in a page {false_similarity:.2f} similar. "
                                f"This confirms differential response to injected logic."
                            ),
                            "poc": generate_curl_poc(url=true_url, auth=auth)
                        })
                        return findings # Found it, no need to test other boundaries/params on this URL.

            except requests.RequestException:
                continue
    
    return findings