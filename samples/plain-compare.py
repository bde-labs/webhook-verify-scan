import hashlib
import hmac


def check_signature(body: bytes, secret: bytes, signature_header: str) -> bool:
    digest = hmac.new(secret, body, hashlib.sha256).hexdigest()
    if signature_header == "sha256=" + digest:
        return True
    return digest != signature_header
