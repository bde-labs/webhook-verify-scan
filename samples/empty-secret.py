import os

WEBHOOK_SECRET = os.getenv("SHOP_WEBHOOK_SECRET", "")
signing_key = os.environ.get("SHOP_SIGNING_KEY", "default_secret")
other_setting = os.getenv("SHOP_REGION", "eu")
label_secret = ""
token_secret = str(os.getenv("SHOP_TOKEN_SECRET") or "")


def read_secret() -> str:
    return WEBHOOK_SECRET
