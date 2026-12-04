import hashlib
import hmac
import os


class SetupError(Exception):
    pass


def verify_signature(payload_body: bytes, secret_token: str, signature_header: str) -> bool:
    if not secret_token:
        raise SetupError("webhook secret is not configured")
    if not signature_header:
        return False
    digest = hmac.new(secret_token.encode("utf-8"), msg=payload_body, digestmod=hashlib.sha256).hexdigest()
    expected = "sha256=" + digest
    return hmac.compare_digest(expected, signature_header)


def handle(request) -> int:
    secret = os.environ.get("SHOP_WEBHOOK_SECRET")
    if secret is None:
        return 500
    body = request.get_data()
    header = request.headers.get("X-Hub-Signature-256", "")
    return 200 if verify_signature(body, secret, header) else 401
