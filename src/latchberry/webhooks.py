"""Verify outgoing Latchberry webhooks (contract section 6)."""
from __future__ import annotations

import hashlib
import hmac
import json
import time
from typing import Any, Dict, List, Optional, Union

from .errors import LatchberryError

__all__ = ["verify_webhook", "sign_webhook"]

SIGNATURE_HEADER = "Latchberry-Signature"


def sign_webhook(secret: str, raw_body: Union[str, bytes], timestamp: Optional[int] = None) -> str:
    """Build a ``Latchberry-Signature`` header value (useful in tests)."""
    t = int(time.time()) if timestamp is None else int(timestamp)
    body = raw_body.encode("utf-8") if isinstance(raw_body, str) else raw_body
    mac = hmac.new(secret.encode("utf-8"), str(t).encode("ascii") + b"." + body, hashlib.sha256).hexdigest()
    return f"t={t},v1={mac}"


def verify_webhook(secret: str, header: Optional[str], raw_body: Union[str, bytes],
                   tolerance: int = 300, now: Optional[float] = None) -> Dict[str, Any]:
    """Check a webhook's ``Latchberry-Signature`` header and return the event.

    Args:
        secret: The endpoint secret shown once when you created the endpoint.
        header: The ``Latchberry-Signature`` header value.
        raw_body: The request body exactly as received (bytes or str). Do not
            re-serialize parsed JSON: any whitespace change breaks the HMAC.
        tolerance: Max age in seconds of the timestamp (replay protection).
            ``0`` disables the age check.

    Raises:
        LatchberryError: code ``BAD_WEBHOOK_SIGNATURE``.
    """
    if not header:
        raise LatchberryError("BAD_WEBHOOK_SIGNATURE", "Missing Latchberry-Signature header.")
    t: Optional[int] = None
    sigs: List[str] = []
    for part in header.split(","):
        k, _, v = part.strip().partition("=")
        if k == "t":
            try:
                t = int(v)
            except ValueError:
                pass
        elif k == "v1":
            sigs.append(v.strip().lower())
    if t is None or not sigs:
        raise LatchberryError("BAD_WEBHOOK_SIGNATURE", "Malformed Latchberry-Signature header.")
    body = raw_body.encode("utf-8") if isinstance(raw_body, str) else bytes(raw_body)
    expected = hmac.new(secret.encode("utf-8"), str(t).encode("ascii") + b"." + body, hashlib.sha256).hexdigest()
    if not any(hmac.compare_digest(expected, s) for s in sigs):
        raise LatchberryError("BAD_WEBHOOK_SIGNATURE", "Webhook signature does not match.")
    if tolerance and abs((time.time() if now is None else now) - t) > tolerance:
        raise LatchberryError("BAD_WEBHOOK_SIGNATURE", "Webhook timestamp is outside the tolerance window.")
    try:
        return json.loads(body.decode("utf-8"))
    except ValueError:
        raise LatchberryError("BAD_WEBHOOK_SIGNATURE", "Webhook body is not JSON.")
