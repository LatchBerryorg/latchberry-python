"""Latchberry - software licensing SDK for Python.

Client (ship inside your app)::

    from latchberry import Latchberry
    lb = Latchberry(product="prod_...", public_key="base64 key from the dashboard")
    result = lb.activate("ABCD-EFGH-JKLM-NPQR")
    if not result.valid:
        raise SystemExit(result.detail)

Server (your backend only)::

    from latchberry import LatchberryAdmin
    admin = LatchberryAdmin(secret_key="lb_live_sk_...")
    lic = admin.licenses.create(product="prod_...", customer_email="buyer@example.com", send_email=True)
"""
from ._envelope import Result
from ._ed25519 import backend as crypto_backend
from .admin import LatchberryAdmin, Page
from .client import DEFAULT_API_BASE, ORIGIN_API_BASE, Latchberry
from .errors import ApiError, LatchberryError, NetworkError, SignatureError
from .webhooks import sign_webhook, verify_webhook

__version__ = "1.0.1"

__all__ = [
    "Latchberry", "LatchberryAdmin", "Result", "Page", "LatchberryError", "SignatureError",
    "NetworkError", "ApiError", "verify_webhook", "sign_webhook", "DEFAULT_API_BASE", "ORIGIN_API_BASE",
    "crypto_backend", "__version__",
]
