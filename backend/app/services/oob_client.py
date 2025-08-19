import requests
import uuid
from typing import Tuple

# UPDATED: Import settings instead of using a hardcoded constant
from app.core.config import settings

def generate_oob_payload() -> Tuple[str, str]:
    """Generates a unique secret token and a payload domain."""
    secret_token = str(uuid.uuid4())
    payload_domain = f"{secret_token}.awavs.oob"
    return payload_domain, secret_token

def register_token(token: str) -> bool:
    """Registers the token with the OOB service."""
    # UPDATED: Use the configurable URL from settings
    url = f"{settings.OOB_SERVICE_URL}/register"
    try:
        response = requests.post(url, json={"token": token}, timeout=5)
        if response.ok:
            print(f"[OOB Client] Successfully registered token: {token}")
            return True
        else:
            print(f"[OOB Client] Failed to register token: {response.status_code} {response.text}")
    except requests.RequestException as e:
        print(f"[OOB Client] Error registering token: {e}")
    return False

def verify_oob_interaction(token: str) -> bool:
    """Checks with the OOB service if an interaction has occurred."""
    # UPDATED: Use the configurable URL from settings
    url = f"{settings.OOB_SERVICE_URL}/verify"
    try:
        response = requests.get(url, params={"token": token}, timeout=5)
        if response.ok:
            interacted = response.json().get("interacted", False)
            if interacted:
                print(f"[OOB Client] Interaction detected for token: {token}")
                return True
    except (requests.RequestException, ValueError) as e:
        print(f"[OOB Client] Error verifying interaction: {e}")
    return False