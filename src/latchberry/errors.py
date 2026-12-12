"""Exceptions raised by the Latchberry SDK."""
from __future__ import annotations

from typing import Any, Optional

__all__ = ["LatchberryError", "SignatureError", "NetworkError", "ApiError"]


class LatchberryError(Exception):
    """Base error. ``code`` is a stable, machine-readable string.

    SDK-side verification codes are upper case (``BAD_SIGNATURE``,
    ``NONCE_MISMATCH``, ``PRODUCT_MISMATCH``, ``FINGERPRINT_MISMATCH``,
    ``CLOCK_SKEW``, ``BAD_RESPONSE``, ``NETWORK_ERROR``,
    ``BAD_WEBHOOK_SIGNATURE``). Server API errors keep the server's lower case
    codes (``unauthorized``, ``not_found``, ``invalid_request``,
    ``rate_limited``, ``plan_limit`` ...).
    """

    def __init__(self, code: str, message: str = "", status: Optional[int] = None,
                 field: Optional[str] = None, body: Any = None) -> None:
        super().__init__(f"[{code}] {message}" if message else code)
        self.code = code
        self.message = message or code
        self.status = status
        self.field = field
        self.body = body

    @property
    def is_network(self) -> bool:
        """True when the server could not be reached or was temporarily failing
        (connection error, timeout, HTTP 429 or 5xx). The client SDK falls back
        to the cached lease only for these."""
        return self.code == "NETWORK_ERROR" or self.status == 429 or (self.status or 0) >= 500


class SignatureError(LatchberryError):
    """The response or file failed cryptographic or binding checks."""


class NetworkError(LatchberryError):
    """The API could not be reached."""

    def __init__(self, message: str) -> None:
        super().__init__("NETWORK_ERROR", message)


class ApiError(LatchberryError):
    """The API answered with an HTTP error."""
