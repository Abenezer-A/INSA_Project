from typing import List, Dict, Any, Optional

# Lazy import jwt, as it's an optional dependency
try:
    import jwt
except ImportError:
    jwt = None

from app.services.common.utils import get_authenticated_session

# A small, curated list of the most common weak secrets.
# UPGRADED based on your report to include more common passwords.
WEAK_JWT_SECRETS = [
    'secret', 'password', '123456', 'admin', 'root', 'jwt',
    'secretkey', 'key', 'token', '123456789', 'qwerty', 'secret123',
    'your-secret', 'supersecret', 'change-me', '12345', 'welcome'
]

def check_weak_jwt_secret(
    auth: Optional[Dict[str, Any]] = None
) -> List[Dict]:
    """
    If authenticated with a JWT, attempts to crack the secret using a small wordlist.
    """
    if not jwt:
        print("[JWT Check] PyJWT library not installed. Skipping JWT checks.")
        return []

    findings = []
    
    token_string = None
    if auth and auth.get("method") == "bearer" and auth.get("credentials"):
        token_string = auth["credentials"].get("token")

    if not token_string:
        return []

    try:
        header = jwt.get_unverified_header(token_string)
        alg = header.get('alg')
        if not alg or 'HS' not in alg: # Only check HMAC-based symmetric algorithms
            return []

        header_payload_part, signature_part = token_string.rsplit('.', 1)

        for secret in WEAK_JWT_SECRETS:
            try:
                original_payload = jwt.decode(token_string, options={"verify_signature": False})
                re_signed_token = jwt.encode(original_payload, secret, algorithm=alg)
                
                if re_signed_token.rsplit('.', 1)[1] == signature_part:
                    findings.append({
                        "type": "Weak JWT Secret",
                        "severity": "CRITICAL",
                        "url": "N/A (Authentication Token)",
                        "payload": secret,
                        "evidence": f"The JWT is signed with a weak, guessable secret: '{secret}'. This allows any attacker to forge valid tokens and impersonate any user, including administrators.",
                        "poc": f"Use jwt_tool or similar to forge a new token with admin claims signed with the secret '{secret}'."
                    })
                    return findings # Found it, no need to continue

            except Exception:
                continue

    except Exception as e:
        print(f"[JWT Check] Error processing JWT: {e}")

    return findings