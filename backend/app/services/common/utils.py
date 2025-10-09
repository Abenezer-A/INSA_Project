import requests
import httpx
import json
from urllib.parse import urlparse, parse_qs, urlencode, quote
from typing import List, Dict, Any, Optional

def get_url_params(url: str) -> dict:
    """Extracts query parameters from a URL into a dictionary."""
    return parse_qs(urlparse(url).query)

def build_url_with_payload(base_url: str, param: str, payload: str) -> str:
    """Injects a payload into a specific URL parameter, preserving other parameters."""
    parsed_url = urlparse(base_url)
    params = parse_qs(parsed_url.query)
    params[param] = [payload]
    new_query = urlencode(params, doseq=True)
    return parsed_url._replace(query=new_query).geturl()

def get_injectable_fields(form_details: Dict[str, Any]) -> List[Dict[str, Any]]:
    """
    Returns a list of form inputs that are likely to be vulnerable to injection attacks.
    Filters for text-like inputs and hidden fields.
    """
    return [
        inp for inp in form_details.get("inputs", []) 
        if inp.get("type") in ["text", "search", "email", "password", "textarea", "hidden", "url"]
    ]

def is_login_form(form_details: Dict[str, Any]) -> bool:
    """
    Heuristically determines if a form is a login form by checking for common
    username and password field names.
    """
    username_fields = {'username', 'user', 'email', 'login', 'userid', 'user_id'}
    password_fields = {'password', 'pass', 'passwd', 'user_password'}
    
    inputs = form_details.get("inputs", [])
    input_names = {inp.get("name", "").lower() for inp in inputs if inp.get("name")}

    has_username_field = any(name in input_names for name in username_fields)
    has_password_field = any(name in input_names for name in password_fields)

    return has_username_field and has_password_field

def get_authenticated_session(auth: Optional[Dict[str, Any]] = None) -> requests.Session:
    """
    Creates and configures a requests.Session object with the appropriate
    authentication details (Bearer token or session cookie).
    """
    session = requests.Session()
    if auth:
        method = auth.get("method")
        creds = auth.get("credentials")
        if method == "bearer" and creds and creds.get("token"):
            session.headers.update({"Authorization": f"Bearer {creds.get('token')}"})
        elif method == "cookie" and creds and creds.get("name") and creds.get("value"):
            session.cookies.set(creds.get("name"), creds.get("value"))
    return session

def get_authenticated_async_session(auth: Optional[Dict[str, Any]] = None, verify: bool = True) -> httpx.AsyncClient:
    """
    Creates and configures an httpx.AsyncClient object with the appropriate
    authentication details (Bearer token or session cookie).
    """
    client = httpx.AsyncClient(verify=verify)
    if auth:
        method = auth.get("method")
        creds = auth.get("credentials")
        if method == "bearer" and creds and creds.get("token"):
            client.headers.update({"Authorization": f"Bearer {creds.get('token')}"})
        elif method == "cookie" and creds and creds.get("name") and creds.get("value"):
            client.cookies.set(creds.get("name"), creds.get("value"))
    return client

def generate_curl_poc(
    url: str,
    method: str = "GET",
    data: Optional[Dict] = None,
    json_data: Optional[Dict] = None,
    headers: Optional[Dict] = None,
    auth: Optional[Dict[str, Any]] = None
) -> str:
    """
    Generates a curl command as a Proof-of-Concept for a given HTTP request.
    This helps users easily reproduce a vulnerability finding.
    """
    command = ["curl", "-v"]
    command.append(f"'{url}'")

    if method.upper() != "GET":
        command.append(f"-X {method.upper()}")

    final_headers = headers.copy() if headers else {}
    if auth:
        auth_method = auth.get("method")
        creds = auth.get("credentials")
        if auth_method == "bearer" and creds and creds.get("token"):
            final_headers["Authorization"] = f"Bearer {creds.get('token')}"
        elif auth_method == "cookie" and creds and creds.get("name") and creds.get("value"):
            final_headers["Cookie"] = f"{creds.get('name')}={creds.get('value')}"

    for key, value in final_headers.items():
        command.append(f"-H '{key}: {value}'")

    if data:
        encoded_data = '&'.join([f"{quote(k)}={quote(str(v))}" for k, v in data.items()])
        command.append(f"--data '{encoded_data}'")

    if json_data:
        if not any('content-type' in h.lower() for h in command):
             command.append("-H 'Content-Type: application/json'")
        command.append(f"--data-raw '{json.dumps(json_data)}'")

    return " ".join(command)