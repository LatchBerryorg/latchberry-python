"""Signed envelope verification (contract section 2) and the Result type."""
from __future__ import annotations

import base64
import binascii
import json
import re
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional, Union

from . import _ed25519
from .errors import SignatureError

__all__ = ["Result", "verify_envelope", "parse_time", "decode_public_key"]

CLOCK_SKEW = timedelta(minutes=5)

_ISO = re.compile(
    r"^(\d{4})-(\d{2})-(\d{2})[T ](\d{2}):(\d{2}):(\d{2})(?:\.(\d{1,9}))?(Z|[+-]\d{2}:?\d{2})?$")


def parse_time(value: Optional[str]) -> Optional[datetime]:
    """Parse an ISO-8601 timestamp into an aware UTC datetime (None stays None)."""
    if value is None or value == "":
        return None
    m = _ISO.match(str(value).strip())
    if not m:
        raise ValueError(f"Bad timestamp: {value!r}")
    y, mo, d, h, mi, s, frac, tz = m.groups()
    micro = int((frac or "0")[:6].ljust(6, "0"))
    dt = datetime(int(y), int(mo), int(d), int(h), int(mi), int(s), micro, tzinfo=timezone.utc)
    if tz and tz != "Z":
        sign = 1 if tz[0] == "+" else -1
        tz = tz[1:].replace(":", "")
        dt -= sign * timedelta(hours=int(tz[:2]), minutes=int(tz[2:]))
    return dt


def decode_public_key(public_key: Union[str, bytes]) -> bytes:
    """Accept the dashboard's standard-base64 key (44 chars) or 32 raw bytes."""
    if isinstance(public_key, (bytes, bytearray)) and len(public_key) == 32:
        return bytes(public_key)
    try:
        raw = base64.b64decode(public_key, validate=True)
    except (binascii.Error, ValueError, TypeError):
        raise ValueError("public_key must be the 44-character base64 key from the dashboard")
    if len(raw) != 32:
        raise ValueError("public_key must decode to exactly 32 bytes")
    return raw


class Result:
    """Outcome of a license call.

    Attributes:
        valid: True when the license may be used.
        code: ``VALID``, ``TRIAL``, ``EXPIRED``, ``LEASE_EXPIRED`` ... (see docs).
        detail: Human-readable explanation from the server.
        license: License dict (id, key, status, policy, expires_at, entitlements ...).
        machine: Machine dict or None.
        payload: The full verified payload dict.
        offline: True when the answer came from the cached lease because the
            server could not be reached.
        cached: True when the answer came from the local cache (either before
            ``recheck_after`` or because the server was unreachable).
        envelope: Raw signed envelope JSON text (what gets cached / saved).
    """

    __slots__ = ("valid", "code", "detail", "license", "machine", "payload", "offline", "cached", "envelope")

    def __init__(self, payload: Dict[str, Any], envelope: Optional[str] = None, offline: bool = False,
                 cached: bool = False, valid: Optional[bool] = None, code: Optional[str] = None,
                 detail: Optional[str] = None) -> None:
        self.payload = payload
        self.valid = bool(payload.get("valid")) if valid is None else valid
        self.code = str(code or payload.get("code") or ("VALID" if self.valid else "UNKNOWN"))
        self.detail = detail if detail is not None else payload.get("detail")
        self.license = payload.get("license") or None
        self.machine = payload.get("machine") or None
        self.offline = offline
        self.cached = cached
        self.envelope = envelope

    # convenience -------------------------------------------------------
    def __bool__(self) -> bool:
        return self.valid

    @property
    def type(self) -> Optional[str]:
        return self.payload.get("type")

    @property
    def entitlements(self) -> List[str]:
        return list((self.license or {}).get("entitlements") or [])

    def has(self, entitlement: str) -> bool:
        """True if the license grants ``entitlement``."""
        return entitlement in self.entitlements

    @property
    def lease_expires_at(self) -> Optional[datetime]:
        return parse_time(self.payload.get("lease_expires_at"))

    @property
    def recheck_after(self) -> Optional[datetime]:
        return parse_time(self.payload.get("recheck_after"))

    @property
    def expires_at(self) -> Optional[datetime]:
        return parse_time((self.license or {}).get("expires_at"))

    def to_dict(self) -> Dict[str, Any]:
        return {"valid": self.valid, "code": self.code, "detail": self.detail, "license": self.license,
                "machine": self.machine, "offline": self.offline, "cached": self.cached}

    def __repr__(self) -> str:
        return (f"Result(valid={self.valid!r}, code={self.code!r}, offline={self.offline!r}, "
                f"cached={self.cached!r})")


def _b64(value: Any, what: str) -> bytes:
    if not isinstance(value, str):
        raise SignatureError("BAD_SIGNATURE", f"Envelope {what} is missing.")
    try:
        return base64.b64decode(value, validate=True)
    except (binascii.Error, ValueError):
        raise SignatureError("BAD_SIGNATURE", f"Envelope {what} is not valid base64.")


def verify_envelope(envelope: Union[str, bytes, Dict[str, Any]], public_key: bytes, product: str,
                    nonce: Optional[str] = None, fingerprint: Optional[str] = None,
                    now: Optional[datetime] = None, check_clock: bool = True) -> Dict[str, Any]:
    """Run the contract's verification steps and return the trusted payload.

    Raises SignatureError with code BAD_SIGNATURE, NONCE_MISMATCH,
    PRODUCT_MISMATCH, FINGERPRINT_MISMATCH or CLOCK_SKEW.
    The envelope's ``data`` field is ignored on purpose.
    """
    if isinstance(envelope, (bytes, bytearray)):
        envelope = envelope.decode("utf-8")
    if isinstance(envelope, str):
        try:
            envelope = json.loads(envelope)
        except ValueError:
            raise SignatureError("BAD_SIGNATURE", "Envelope is not valid JSON.")
    if not isinstance(envelope, dict):
        raise SignatureError("BAD_SIGNATURE", "Envelope must be a JSON object.")
    if str(envelope.get("alg", "ed25519")).lower() != "ed25519":
        raise SignatureError("BAD_SIGNATURE", f"Unsupported algorithm {envelope.get('alg')!r}.")
    payload_bytes = _b64(envelope.get("payload"), "payload")
    signature = _b64(envelope.get("signature"), "signature")
    if not _ed25519.verify(public_key, payload_bytes, signature):
        raise SignatureError("BAD_SIGNATURE", "Signature does not match the product public key.")
    try:
        p = json.loads(payload_bytes.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        raise SignatureError("BAD_SIGNATURE", "Signed payload is not valid JSON.")
    if not isinstance(p, dict):
        raise SignatureError("BAD_SIGNATURE", "Signed payload must be a JSON object.")
    if nonce is not None and p.get("nonce") != nonce:
        raise SignatureError("NONCE_MISMATCH", "Response nonce does not match the request (possible replay).")
    if p.get("product") != product:
        raise SignatureError("PRODUCT_MISMATCH", f"Response is for product {p.get('product')!r}, not {product!r}.")
    if fingerprint is not None and p.get("fingerprint") is not None and p.get("fingerprint") != fingerprint:
        raise SignatureError("FINGERPRINT_MISMATCH", "Response is bound to a different device.")
    if check_clock:
        issued = parse_time(p.get("issued_at"))
        now = now or datetime.now(timezone.utc)
        if issued is not None and issued > now + CLOCK_SKEW:
            raise SignatureError("CLOCK_SKEW", "Response was issued in the future; check the system clock.")
    return p
