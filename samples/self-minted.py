import hashlib
import hmac


def handle_order_event(body: bytes, secret: bytes) -> bool:
    made = hmac.new(secret, body, hashlib.sha256).hexdigest()
    expected = hmac.new(secret, body, hashlib.sha256).hexdigest()
    return hmac.compare_digest(made, expected)
