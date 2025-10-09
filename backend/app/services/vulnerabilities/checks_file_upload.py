import requests
import io
from typing import List, Dict, Any, Optional
from urllib.parse import urljoin

from app.services.common.utils import get_authenticated_session, generate_curl_poc

def check_unrestricted_file_upload(base_url: str, form_details: Dict[str, Any], verify_ssl: bool, auth: Optional[Dict[str, Any]] = None) -> List[Dict]:
    """
    Checks for unrestricted file upload vulnerabilities, with full authentication support
    and a descriptive Proof-of-Concept.
    """
    findings = []
    session = get_authenticated_session(auth)
    file_input = next((inp for inp in form_details.get("inputs", []) if inp.get("type") == "file"), None)
    if not file_input or not file_input.get("name"):
        return []

    file_field_name = file_input["name"]
    data = {field.get("name"): field.get("value", "test_value") 
            for field in form_details.get("inputs", []) 
            if field.get("name") and field.get("type") != "file"}

    test_filename = "awavs_shell.php"
    test_file_content = b"<?php echo 'AWAVS_VULNERABLE_UPLOAD'; ?>"
    files = {
        file_field_name: (test_filename, io.BytesIO(test_file_content), "application/x-php")
    }

    action_url = urljoin(base_url, form_details.get("action", ""))
    try:
        session.post(action_url, data=data, files=files, timeout=10, verify=verify_ssl, allow_redirects=True)
    except requests.RequestException as e:
        print(f"[File Upload Check] Request failed for {action_url}: {e}")
        return []

    possible_paths = [
        test_filename, f"uploads/{test_filename}", f"files/{test_filename}",
        f"images/{test_filename}", f"assets/{test_filename}",
        f"{form_details.get('action', '').rsplit('/', 1)[0]}/{test_filename}"
    ]

    for path in possible_paths:
        test_url = urljoin(base_url, path)
        try:
            check_resp = session.get(test_url, timeout=5, verify=verify_ssl)
            if check_resp.status_code == 200 and 'AWAVS_VULNERABLE_UPLOAD' in check_resp.text:
                poc_command = (f'echo "{test_file_content.decode()}" > {test_filename} && '
                               f"curl -v -X POST '{action_url}' "
                               f"-F '{file_field_name}=@{test_filename}'")
                
                findings.append({
                    "type": "Unrestricted File Upload",
                    "severity": "Critical",
                    "url": action_url,
                    "payload": test_filename,
                    "evidence": f"File successfully uploaded and executed. Accessible at: {test_url}",
                    "poc": poc_command
                })
                # Found the critical vuln, no need to check for oversized files
                return findings
        except requests.RequestException:
            continue
    
    # --- NEW CHECK FOR OVERSIZED FILE ---
    try:
        # Create a 25MB file in memory (25 * 1024 * 1024 bytes)
        large_file_content = b'\0' * 26214400 
        large_files = {
            file_field_name: ("large_file.dat", io.BytesIO(large_file_content), "application/octet-stream")
        }
        response = session.post(action_url, data=data, files=large_files, timeout=30, verify=verify_ssl)
        # If the server accepts it without error (e.g., 413 Payload Too Large), it's vulnerable.
        if response.ok:
            findings.append({
                "type": "Lack of File Size Limit (DoS)",
                "severity": "Medium",
                "url": action_url,
                "payload": "25MB file upload attempt",
                "evidence": f"The server accepted an oversized 25MB file with a {response.status_code} status, which could lead to a Denial of Service.",
                "poc": f"curl -X POST '{action_url}' -F '{file_field_name}=@(dd if=/dev/zero bs=1M count=25)'"
            })
    except requests.RequestException as e:
        # A timeout here is actually a good sign, means the server is struggling (and vulnerable)
        if "timeout" in str(e).lower():
             findings.append({
                "type": "Lack of File Size Limit (DoS)",
                "severity": "Medium",
                "url": action_url,
                "payload": "25MB file upload attempt",
                "evidence": "The server timed out when attempting to upload an oversized 25MB file, indicating a potential Denial of Service vulnerability.",
                 "poc": f"curl -X POST '{action_url}' -F '{file_field_name}=@(dd if=/dev/zero bs=1M count=25)'"
            })
        else:
            print(f"[Oversized File Check] Request failed for {action_url}: {e}")

    return findings