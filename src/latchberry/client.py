"""The client SDK: what you ship inside your app."""
from __future__ import annotations

import hashlib
import json
import os
import secrets
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple, Union

from . import _http
from . import fingerprint as _fp
from ._envelope import Result, decode_public_key, parse_time, verify_envelope
from .errors import LatchberryError, SignatureError

__all__ = ["Latchberry", "DEFAULT_API_BASE", "ORIGIN_API_BASE"]

#: Default client endpoint: the Cloudflare edge.
DEFAULT_API_BASE = "https://latchberry-edge.latchberry.workers.dev/v1"
#: The origin API (Vercel): client fallback and the admin default.
ORIGIN_API_BASE = "https://latchberry.vercel.app/v1"

_UNSET: Any = object()


def _resolve_bases(api_base: Optional[str], fallback_api_base: Any) -> Tuple[str, Optional[str]]:
    custom = bool(api_base)
    primary = api_base.rstrip("/") if custom else DEFAULT_API_BASE  # type: ignore[union-attr]
    if fallback_api_base is _UNSET:
        fallback = None if custom else ORIGIN_API_BASE
    else:  # explicit value wins; "" / None = no fallback
        fallback = fallback_api_base.rstrip("/") if fallback_api_base else None
    return primary, (None if fallback == primary else fallback)

PathLike = Union[str, "os.PathLike[str]"]


def _default_cache_dir() -> Path:
    if sys.platform.startswith("win"):
        root = os.environ.get("LOCALAPPDATA") or os.path.expanduser(r"~\AppData\Local")
        return Path(root) / "Latchberry" / "cache"
    if sys.platform == "darwin":
        return Path(os.path.expanduser("~/Library/Caches/Latchberry"))
    root = os.environ.get("XDG_CACHE_HOME") or os.path.expanduser("~/.cache")
    return Path(root) / "latchberry"


class Latchberry:
    """License client for one product.

    Args:
        product: Product id, e.g. ``"prod_8Kx2mQ"``.
        public_key: The product's Ed25519 public key (base64, from the dashboard).
            Pinned: responses signed by any other key are rejected.
        api_base: API root, default ``https://latchberry-edge.latchberry.workers.dev/v1``
            (the edge). Setting it turns the automatic fallback off.
        fallback_api_base: Base retried once when the primary fails with a network
            error, timeout, HTTP 429 or 5xx. Default: ``https://latchberry.vercel.app/v1``
            when ``api_base`` is not set, none when it is. ``""`` or ``None`` = off.
        cache_dir: Folder for the signed lease cache. ``None`` = per-user cache
            folder; ``False`` = keep the cache in memory only.
        timeout: HTTP timeout in seconds, per attempt.
        publishable_key: Optional ``lb_live_pk_...`` key sent as Bearer token.
        version: Your app version, sent with validate/activate (for version rules).
        platform: Optional platform label sent to the server.
        auto_fingerprint: When True (default), calls that take a fingerprint use
            :meth:`fingerprint` when you do not pass one. Pass ``fingerprint=""``
            to a single call to send none.
        clock: Optional callable returning the current aware datetime (tests).
    """

    def __init__(self, product: str, public_key: Union[str, bytes], api_base: Optional[str] = None,
                 cache_dir: Union[PathLike, bool, None] = None, timeout: float = 10.0,
                 publishable_key: Optional[str] = None, version: Optional[str] = None,
                 platform: Optional[str] = None, auto_fingerprint: bool = True,
                 clock: Optional[Callable[[], datetime]] = None, fallback_api_base: Any = _UNSET) -> None:
        if not product:
            raise ValueError("product is required")
        self.product = product
        self.public_key = decode_public_key(public_key)
        self.api_base, self.fallback_api_base = _resolve_bases(api_base, fallback_api_base)
        self.timeout = timeout
        self.publishable_key = publishable_key
        self.version = version
        self.platform = platform or sys.platform
        self.auto_fingerprint = auto_fingerprint
        self._clock = clock
        if cache_dir is False:
            self.cache_dir: Optional[Path] = None
        elif cache_dir is None or cache_dir is True:
            self.cache_dir = _default_cache_dir()
        else:
            self.cache_dir = Path(cache_dir)  # type: ignore[arg-type]
        self._memory: Dict[str, Dict[str, str]] = {}

    # ------------------------------------------------------------------ utils
    def now(self) -> datetime:
        return self._clock() if self._clock else datetime.now(timezone.utc)

    def fingerprint(self) -> str:
        """sha256 hex of this machine's stable id, salted with the product id."""
        return _fp.fingerprint(self.product)

    def _resolve_fp(self, fingerprint: Optional[str]) -> Optional[str]:
        if fingerprint is None:
            return self.fingerprint() if self.auto_fingerprint else None
        return fingerprint or None  # "" = explicitly none

    def _headers(self) -> Dict[str, str]:
        return {"Authorization": f"Bearer {self.publishable_key}"} if self.publishable_key else {}

    def _call(self, action: str, body: Dict[str, Any], fingerprint: Optional[str]) -> Result:
        nonce = secrets.token_hex(16)
        payload = {"product": self.product, "nonce": nonce}
        payload.update({k: v for k, v in body.items() if v is not None})
        if fingerprint:
            payload["fingerprint"] = fingerprint
        status, text = _http.request_with_fallback("POST", self.api_base, self.fallback_api_base,
                                                   f"/client/{action}", payload, self._headers(), self.timeout)
        if status != 200:
            _http.raise_for_status(status, text)  # always raises for non-2xx
            raise LatchberryError("BAD_RESPONSE", f"Unexpected HTTP {status}.", status=status)
        p = verify_envelope(text, self.public_key, self.product, nonce=nonce, fingerprint=fingerprint,
                            now=self.now())
        return Result(p, envelope=_strip_data(text))

    # ------------------------------------------------------------------ cache
    def _cache_name(self, key: str) -> str:
        return "lb_" + hashlib.sha256(f"{self.product}|{key}".encode("utf-8")).hexdigest()[:40] + ".json"

    def _read_slots(self, key: str) -> Dict[str, str]:
        name = self._cache_name(key)
        if self.cache_dir is None:
            return dict(self._memory.get(name, {}))
        try:
            with open(self.cache_dir / name, "r", encoding="utf-8") as f:
                data = json.load(f)
            slots = data.get("slots") if isinstance(data, dict) else None
            return {k: v for k, v in (slots or {}).items() if isinstance(v, str)}
        except (OSError, ValueError):
            return dict(self._memory.get(name, {}))

    def _write_slots(self, key: str, slots: Dict[str, str]) -> None:
        name = self._cache_name(key)
        self._memory[name] = dict(slots)
        if self.cache_dir is None:
            return
        try:
            path = self.cache_dir / name
            if not slots:
                if path.exists():
                    path.unlink()
                return
            self.cache_dir.mkdir(parents=True, exist_ok=True)
            fd, tmp = tempfile.mkstemp(dir=str(self.cache_dir), prefix=".lb_", suffix=".tmp")
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                json.dump({"v": 1, "slots": slots}, f)
            os.replace(tmp, path)
        except OSError:
            pass  # a read-only disk must never break licensing; memory copy still works

    def _store(self, key: str, result: Result) -> None:
        if result.envelope is None:
            return
        if result.valid:
            slots = self._read_slots(key)
            slots["lease" if result.type == "lease" else "last"] = result.envelope
            self._write_slots(key, slots)
        else:
            self.clear_cache(key)  # definitive negative answer from the server

    def clear_cache(self, key: str) -> None:
        """Forget every cached lease for ``key``."""
        self._write_slots(key, {})

    def cached(self, key: str, fingerprint: Optional[str] = None) -> List[Result]:
        """Cached results for ``key`` that still pass signature verification,
        newest lease expiry first. Tampered or foreign entries are dropped."""
        fp = self._resolve_fp(fingerprint)
        out: List[Tuple[datetime, Result]] = []
        for text in self._read_slots(key).values():
            try:
                p = verify_envelope(text, self.public_key, self.product, fingerprint=fp, check_clock=False)
            except LatchberryError:
                continue
            if (p.get("license") or {}).get("key") not in (None, key):
                continue
            r = Result(p, envelope=text, cached=True)
            far = datetime.max.replace(tzinfo=timezone.utc)
            out.append((r.lease_expires_at or far, r))
        out.sort(key=lambda t: t[0], reverse=True)
        return [r for _, r in out]

    def _offline(self, key: str, fp: Optional[str], err: LatchberryError) -> Result:
        now = self.now()
        good = [r for r in self.cached(key, fp) if r.valid]
        for r in good:
            exp = r.lease_expires_at
            if exp is None or now < exp:
                r.offline = True
                return r
        if good:
            r = good[0]
            return Result(r.payload, envelope=r.envelope, offline=True, cached=True, valid=False,
                          code="LEASE_EXPIRED",
                          detail="The server could not be reached and the offline lease has expired.")
        raise err

    # ---------------------------------------------------------------- public
    def validate(self, key: str, fingerprint: Optional[str] = None, version: Optional[str] = None,
                 force: bool = False) -> Result:
        """Check a license. Uses the cached signed lease until its
        ``recheck_after`` (no network call); if the server is unreachable and
        the lease has not expired, returns it with ``offline=True``.

        Signature failures raise :class:`SignatureError` (never silently "valid")."""
        fp = self._resolve_fp(fingerprint)
        if not force:
            now = self.now()
            for r in self.cached(key, fp):
                ra, exp = r.recheck_after, r.lease_expires_at
                if r.valid and ra is not None and now < ra and (exp is None or now < exp):
                    return r
        try:
            res = self._call("validate", {"key": key, "version": version or self.version,
                                          "platform": self.platform}, fp)
        except LatchberryError as e:
            if e.is_network:
                return self._offline(key, fp, e)
            raise
        self._store(key, res)
        return res

    def activate(self, key: str, fingerprint: Optional[str] = None, name: Optional[str] = None,
                 version: Optional[str] = None, meta: Optional[Dict[str, Any]] = None) -> Result:
        """Bind this device to the license (idempotent)."""
        fp = self._resolve_fp(fingerprint)
        if not fp:
            raise ValueError("activate needs a fingerprint")
        res = self._call("activate", {"key": key, "name": name or _hostname(), "platform": self.platform,
                                      "version": version or self.version, "meta": meta}, fp)
        self._store(key, res)
        return res

    def deactivate(self, key: str, fingerprint: Optional[str] = None) -> Result:
        """Free this device's seat and forget the cached lease."""
        fp = self._resolve_fp(fingerprint)
        if not fp:
            raise ValueError("deactivate needs a fingerprint")
        res = self._call("deactivate", {"key": key}, fp)
        self.clear_cache(key)
        return res

    def heartbeat(self, key: str, fingerprint: Optional[str] = None) -> Result:
        """Keep a floating lease alive. Call periodically while the app runs."""
        fp = self._resolve_fp(fingerprint)
        if not fp:
            raise ValueError("heartbeat needs a fingerprint")
        res = self._call("heartbeat", {"key": key}, fp)
        self._store(key, res)
        return res

    def checkout(self, key: str, ttl: Optional[int] = None, fingerprint: Optional[str] = None) -> Result:
        """Check out an offline lease (``ttl`` seconds, capped by the policy's
        offline grace) and save it to the cache for offline use."""
        fp = self._resolve_fp(fingerprint)
        if not fp:
            raise ValueError("checkout needs a fingerprint")
        res = self._call("checkout", {"key": key, "ttl": ttl}, fp)
        self._store(key, res)
        return res

    def verify_offline(self, file_text: Union[str, bytes], fingerprint: Optional[str] = None) -> Result:
        """Verify an offline license file (no network). Raises SignatureError if
        the file was tampered with or belongs to another product/device."""
        p = verify_envelope(file_text, self.public_key, self.product, fingerprint=fingerprint or None,
                            check_clock=False)
        text = file_text.decode("utf-8") if isinstance(file_text, bytes) else file_text
        r = Result(p, envelope=text)
        if r.valid:
            exp = r.lease_expires_at
            if exp is not None and self.now() >= exp:
                return Result(p, envelope=text, valid=False, code="LEASE_EXPIRED",
                              detail="This offline license file has expired.")
        return r

    def verify_envelope(self, envelope: Union[str, bytes, Dict[str, Any]], nonce: Optional[str] = None,
                        fingerprint: Optional[str] = None) -> Result:
        """Low-level: verify any signed envelope against the pinned key."""
        p = verify_envelope(envelope, self.public_key, self.product, nonce=nonce, fingerprint=fingerprint,
                            now=self.now())
        return Result(p, envelope=envelope if isinstance(envelope, str) else None)

    def ping(self) -> Dict[str, Any]:
        """``GET /client/ping`` - returns ``{"ok": true, "time": ...}``."""
        status, text = _http.request_with_fallback("GET", self.api_base, self.fallback_api_base, "/client/ping",
                                                   None, self._headers(), self.timeout)
        return _http.raise_for_status(status, text)

    @staticmethod
    def fetch_public_key(product: str, api_base: Optional[str] = None, timeout: float = 10.0,
                         fallback_api_base: Any = _UNSET) -> str:
        """Fetch a product's public key (base64). Helper for tooling only: ship
        the key pinned in your app instead of fetching it at runtime."""
        primary, fallback = _resolve_bases(api_base, fallback_api_base)
        status, text = _http.request_with_fallback("GET", primary, fallback, f"/client/products/{product}/public-key",
                                                   None, None, timeout)
        data = _http.raise_for_status(status, text) or {}
        return str(data.get("public_key"))


def _strip_data(text: str) -> str:
    """Keep only alg/kid/payload/signature (the untrusted ``data`` copy is dropped)."""
    try:
        env = json.loads(text)
        return json.dumps({k: env[k] for k in ("alg", "kid", "payload", "signature") if k in env},
                          separators=(",", ":"))
    except Exception:
        return text


def _hostname() -> Optional[str]:
    try:
        import socket
        return socket.gethostname() or None
    except Exception:
        return None
