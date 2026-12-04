import hashlib
import hmac
import json


def check_shop_event(payload: dict, secret: bytes, signature_header: str) -> bool:
    text = json.dumps(payload)
    mac = hmac.new(secret, msg=text.encode("utf-8"), digestmod=hashlib.sha256)
    return hmac.compare_digest(mac.hexdigest(), signature_header)
