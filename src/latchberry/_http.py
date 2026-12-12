"""Tiny urllib-based JSON HTTP helper (no third-party dependencies)."""
from __future__ import annotations

import json
import socket
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Dict, Mapping, Optional, Tuple

from .errors import ApiError, LatchberryError, NetworkError

VERSION = "1.0.1"
USER_AGENT = f"latchberry-python/{VERSION}"


def build_url(base: str, path: str, query: Optional[Mapping[str, Any]] = None) -> str:
    url = base.rstrip("/") + "/" + path.lstrip("/")
    if query:
        q = {k: ("true" if v is True else "false" if v is False else v)
             for k, v in query.items() if v is not None}
        if q:
            url += ("&" if "?" in url else "?") + urllib.parse.urlencode(q)
    return url


def request(method: str, url: str, body: Any = None, headers: Optional[Dict[str, str]] = None,
            timeout: float = 10.0) -> Tuple[int, str]:
    """Send a request and return ``(status, text)``. Raises NetworkError when the
    server cannot be reached. HTTP error statuses are returned, not raised."""
    data = None
    hdrs = {"Accept": "application/json", "User-Agent": USER_AGENT}
    if body is not None:
        data = json.dumps(body, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        hdrs["Content-Type"] = "application/json"
    if headers:
        hdrs.update(headers)
    req = urllib.request.Request(url, data=data, headers=hdrs, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.status, resp.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        try:
            text = e.read().decode("utf-8", "replace")
        except Exception:
            text = ""
        return e.code, text
    except (urllib.error.URLError, socket.timeout, TimeoutError, ConnectionError, OSError) as e:
        reason = getattr(e, "reason", e)
        raise NetworkError(f"Could not reach {url.split('?')[0]}: {reason}") from e


def request_with_fallback(method: str, primary: str, fallback: Optional[str], path: str, body: Any = None,
                          headers: Optional[Dict[str, str]] = None, timeout: float = 10.0) -> Tuple[int, str]:
    """``request`` against ``primary + path``; on a network error, timeout, HTTP 429 or 5xx the
    same request is repeated once against ``fallback + path`` (when a fallback is set). Any other
    answer is final."""
    if fallback:
        try:
            status, text = request(method, primary + path, body, headers, timeout)
            if status != 429 and status < 500:
                return status, text
        except NetworkError:
            pass
        return request(method, fallback + path, body, headers, timeout)
    return request(method, primary + path, body, headers, timeout)


def raise_for_status(status: int, text: str) -> Any:
    """Parse JSON; raise ApiError for non-2xx answers using the contract's
    ``{"error": {"code", "message", "field"}}`` shape."""
    try:
        parsed = json.loads(text) if text else None
    except ValueError:
        parsed = None
    if 200 <= status < 300:
        if parsed is None and text:
            raise LatchberryError("BAD_RESPONSE", "The API returned non-JSON content.", status=status)
        return parsed
    err = parsed.get("error") if isinstance(parsed, dict) else None
    if isinstance(err, dict):
        raise ApiError(str(err.get("code") or "server_error"), str(err.get("message") or ""),
                       status=status, field=err.get("field"), body=parsed)
    default = {400: "invalid_request", 401: "unauthorized", 402: "plan_limit", 403: "forbidden",
               404: "not_found", 409: "conflict", 429: "rate_limited"}.get(status, "server_error")
    raise ApiError(default, f"HTTP {status}", status=status, body=parsed if parsed is not None else text)
