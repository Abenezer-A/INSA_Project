import requests
from difflib import SequenceMatcher
from typing import List, Dict, Any, Optional

from app.services.common.utils import (
    build_url_with_payload,
    get_authenticated_session,
    generate_curl_poc,
    get_url_params
)

# A curated list of common injection boundaries and corresponding boolean tests.
# This structure is inspired by sqlmap's approach to testing various syntaxes.
# Format: ( description, prefix, suffix, true_payload, false_payload )
TECHNIQUES = [
    (
        "Boolean-based blind - WHERE or HAVING clause",
        "", "-- ", " AND 1=1", " AND 1=2"
    ),
    (
        "Boolean-based blind - WHERE or HAVING clause (single quote)",
        "'", "-- ", " AND '1'='1", " AND '1'='2"
    ),
    (
        "Boolean-based blind - WHERE or HAVING clause (double quote)",
        "\"", "-- ", " AND \"1\"=\"1", " AND \"1\"=\"2"
    ),
    (
        "Boolean-based blind - WHERE or HAVING clause (URI-like)",
        "", "", " AND 1=1", " AND 1=2"
    ),
    (
        "Boolean-based blind - WHERE or HAVING clause (parentheses)",
        ")", "-- ", " AND (1=1", " AND (1=2"
    ),
]

# If the similarity ratio between the TRUE response and baseline is > this,
# and the ratio between FALSE and baseline is < this, it's a vulnerability.
SIMILARITY_THRESHOLD = 0.95

def check_advanced_sqli(url: str, verify_ssl: bool, auth: Optional[Dict[str, Any]] = None) -> List[Dict]:
    """
    Mimics sqlmap's core blind SQLi detection algorithm by performing
    differential analysis on TRUE and FALSE responses against a baseline.
    """
    findings = []
    session = get_authenticated_session(auth)
    params = get_url_params(url)

    try:
        # 1. Establish a baseline of what a "normal" page looks like.
        baseline_res = session.get(url, timeout=10, verify=verify_ssl, allow_redirects=True)
        if not baseline_res.ok:
            return []
        baseline_content = baseline_res.text
    except requests.RequestException:
        return []

    for param_name, param_values in params.items():
        original_value = param_values[0]

        # 2. Iterate through different injection syntaxes (boundaries).
        for description, prefix, suffix, true_payload, false_payload in TECHNIQUES:
            
            # Construct full TRUE and FALSE payloads
            true_test_payload = f"{original_value}{prefix}{true_payload}{suffix}"
            false_test_payload = f"{original_value}{prefix}{false_payload}{suffix}"
            
            true_url = build_url_with_payload(url, param_name, true_test_payload)
            false_url = build_url_with_payload(url, param_name, false_test_payload)

            try:
                # 3. Get the response for both TRUE and FALSE conditions.
                true_res = session.get(true_url, timeout=10, verify=verify_ssl)
                false_res = session.get(false_url, timeout=10, verify=verify_ssl)

                if not true_res.ok or not false_res.ok:
                    continue

                # 4. Perform Differential Analysis using SequenceMatcher.
                true_similarity = SequenceMatcher(None, baseline_content, true_res.text).ratio()
                false_similarity = SequenceMatcher(None, baseline_content, false_res.text).ratio()

                # 5. The Golden Condition: If TRUE is like baseline AND FALSE is not.
                if true_similarity > SIMILARITY_THRESHOLD and false_similarity < SIMILARITY_THRESHOLD:
                    print(f"[!] CONFIRMED Blind SQLi on param '{param_name}' using '{description}' technique!")
                    
                    findings.append({
                        "type": description,
                        "severity": "Critical",
                        "url": url,
                        "payload": true_test_payload,
                        "evidence": (
                            f"Parameter '{param_name}' is vulnerable. "
                            f"A boolean TRUE payload resulted in a page {true_similarity:.2f} similar to the original, "
                            f"while a FALSE payload resulted in a page {false_similarity:.2f} similar. "
                            f"This confirms a differential response to injected SQL logic."
                        ),
                        "poc": generate_curl_poc(url=true_url, auth=auth)
                    })
                    
                    # Found a vulnerability on this parameter, no need to test other techniques on it.
                    return findings

            except requests.RequestException:
                continue

    return findings