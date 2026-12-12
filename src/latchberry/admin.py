"""Server-side API client. Use only on your backend: it holds your secret key."""
from __future__ import annotations

import urllib.parse
from typing import Any, Dict, Iterator, List, Optional

from . import _http
from .client import ORIGIN_API_BASE

__all__ = ["LatchberryAdmin", "Page"]


class Page(list):  # type: ignore[type-arg]
    """A list of objects plus ``next_cursor`` (None on the last page)."""

    next_cursor: Optional[str] = None

    def __init__(self, items: List[Any], next_cursor: Optional[str] = None) -> None:
        super().__init__(items)
        self.next_cursor = next_cursor


def _q(value: str) -> str:
    return urllib.parse.quote(str(value), safe="")


def _clean(d: Dict[str, Any]) -> Dict[str, Any]:
    return {k: v for k, v in d.items() if v is not None}


class _Resource:
    def __init__(self, admin: "LatchberryAdmin") -> None:
        self._a = admin


class Licenses(_Resource):
    def create(self, product: str, policy: Optional[str] = None, customer_email: Optional[str] = None,
               customer_name: Optional[str] = None, expires_at: Optional[str] = None,
               entitlements: Optional[List[str]] = None, metadata: Optional[Dict[str, Any]] = None,
               send_email: bool = False, key: Optional[str] = None, max_machines: Optional[int] = None,
               **extra: Any) -> Dict[str, Any]:
        """Issue a license. Returns the license dict, including ``key``."""
        body = _clean(dict(product=product, policy=policy, customer_email=customer_email,
                           customer_name=customer_name, expires_at=expires_at, entitlements=entitlements,
                           metadata=metadata, key=key, max_machines=max_machines, **extra))
        body["send_email"] = bool(send_email)
        return self._a.request("POST", "/licenses", body)

    def get(self, id_or_key: str) -> Dict[str, Any]:
        return self._a.request("GET", f"/licenses/{_q(id_or_key)}")

    def list(self, product: Optional[str] = None, status: Optional[str] = None, email: Optional[str] = None,
             q: Optional[str] = None, limit: int = 50, cursor: Optional[str] = None) -> Page:
        return self._a.request_list("/licenses", dict(product=product, status=status, email=email, q=q,
                                                      limit=limit, cursor=cursor))

    def iter(self, **filters: Any) -> Iterator[Dict[str, Any]]:
        """Iterate over every license matching the filters (follows cursors)."""
        cursor = None
        while True:
            page = self.list(cursor=cursor, **filters)
            yield from page
            cursor = page.next_cursor
            if not cursor:
                return

    def update(self, id: str, **fields: Any) -> Dict[str, Any]:
        """PATCH fields: expires_at, max_machines, entitlements, metadata, note."""
        return self._a.request("PATCH", f"/licenses/{_q(id)}", fields)

    def suspend(self, id: str) -> Dict[str, Any]:
        return self._a.request("POST", f"/licenses/{_q(id)}/suspend", {})

    def reinstate(self, id: str) -> Dict[str, Any]:
        return self._a.request("POST", f"/licenses/{_q(id)}/reinstate", {})

    def revoke(self, id: str) -> Dict[str, Any]:
        return self._a.request("POST", f"/licenses/{_q(id)}/revoke", {})

    def renew(self, id: str, days: Optional[int] = None) -> Dict[str, Any]:
        return self._a.request("POST", f"/licenses/{_q(id)}/renew", _clean({"days": days}))

    def reset_machines(self, id: str) -> Dict[str, Any]:
        return self._a.request("POST", f"/licenses/{_q(id)}/reset-machines", {})

    def offline(self, id: str, fingerprint: Optional[str] = None, expires_at: Optional[str] = None) -> Any:
        """Create an offline license file (the returned envelope is the file content)."""
        return self._a.request("POST", f"/licenses/{_q(id)}/offline",
                               _clean({"fingerprint": fingerprint, "expires_at": expires_at}))

    def send(self, id: str) -> Dict[str, Any]:
        """Email the key to the license's customer."""
        return self._a.request("POST", f"/licenses/{_q(id)}/send", {})

    def machines(self, id: str) -> Page:
        return self._a.request_list("/machines", {"license": id})


class Products(_Resource):
    def list(self, limit: Optional[int] = None, cursor: Optional[str] = None) -> Page:
        return self._a.request_list("/products", {"limit": limit, "cursor": cursor})

    def create(self, name: str, platform: Optional[str] = None, url: Optional[str] = None,
               **extra: Any) -> Dict[str, Any]:
        return self._a.request("POST", "/products", _clean(dict(name=name, platform=platform, url=url, **extra)))

    def get(self, id: str) -> Dict[str, Any]:
        return self._a.request("GET", f"/products/{_q(id)}")

    def update(self, id: str, **fields: Any) -> Dict[str, Any]:
        return self._a.request("PATCH", f"/products/{_q(id)}", fields)

    def delete(self, id: str) -> Any:
        return self._a.request("DELETE", f"/products/{_q(id)}")


class Policies(_Resource):
    def list(self, product: Optional[str] = None, limit: Optional[int] = None,
             cursor: Optional[str] = None) -> Page:
        return self._a.request_list("/policies", {"product": product, "limit": limit, "cursor": cursor})

    def create(self, product: str, name: str, max_machines: int = 1, require_fingerprint: bool = True,
               duration_days: Optional[int] = None, trial: bool = False, floating: bool = False,
               offline_grace_hours: int = 72, recheck_hours: int = 6,
               entitlements: Optional[List[str]] = None, **extra: Any) -> Dict[str, Any]:
        """Create a policy. Extra fields: min_version, max_version,
        move_cooldown_hours, key_format, key_prefix."""
        body = dict(product=product, name=name, max_machines=max_machines,
                    require_fingerprint=require_fingerprint, duration_days=duration_days, trial=trial,
                    floating=floating, offline_grace_hours=offline_grace_hours, recheck_hours=recheck_hours,
                    entitlements=entitlements or [], **extra)
        return self._a.request("POST", "/policies", body)

    def get(self, id: str) -> Dict[str, Any]:
        return self._a.request("GET", f"/policies/{_q(id)}")

    def update(self, id: str, **fields: Any) -> Dict[str, Any]:
        return self._a.request("PATCH", f"/policies/{_q(id)}", fields)

    def delete(self, id: str) -> Any:
        return self._a.request("DELETE", f"/policies/{_q(id)}")


class Customers(_Resource):
    def list(self, email: Optional[str] = None, limit: Optional[int] = None,
             cursor: Optional[str] = None) -> Page:
        return self._a.request_list("/customers", {"email": email, "limit": limit, "cursor": cursor})

    def create(self, email: str, name: Optional[str] = None) -> Dict[str, Any]:
        return self._a.request("POST", "/customers", _clean({"email": email, "name": name}))


class Machines(_Resource):
    def list(self, license: str) -> Page:
        return self._a.request_list("/machines", {"license": license})

    def delete(self, id: str) -> Any:
        """Deactivate a machine from the server side."""
        return self._a.request("DELETE", f"/machines/{_q(id)}")


class WebhookEndpoints(_Resource):
    def list(self) -> Page:
        return self._a.request_list("/webhook-endpoints", {})

    def create(self, url: str, events: Optional[List[str]] = None) -> Dict[str, Any]:
        """Register an endpoint. The response contains ``secret`` exactly once."""
        return self._a.request("POST", "/webhook-endpoints", {"url": url, "events": events or ["*"]})

    def delete(self, id: str) -> Any:
        return self._a.request("DELETE", f"/webhook-endpoints/{_q(id)}")


class Events(_Resource):
    def list(self, type: Optional[str] = None, limit: Optional[int] = None) -> Page:
        return self._a.request_list("/events", {"type": type, "limit": limit})


class LatchberryAdmin:
    """Server-side client for the Latchberry REST API.

    Args:
        secret_key: ``lb_live_sk_...`` (or ``lb_test_sk_...`` for test mode).
        api_base: API root, default ``https://latchberry.vercel.app/v1``.
        timeout: HTTP timeout in seconds.

    Example::

        admin = LatchberryAdmin(secret_key=os.environ["LATCHBERRY_SECRET_KEY"])
        lic = admin.licenses.create(product="prod_...", customer_email="buyer@example.com", send_email=True)
        print(lic["key"])
    """

    def __init__(self, secret_key: str, api_base: str = ORIGIN_API_BASE, timeout: float = 30.0) -> None:
        if not secret_key or "_pk_" in secret_key:
            raise ValueError("LatchberryAdmin needs a secret key (lb_live_sk_... or lb_test_sk_...)")
        self.secret_key = secret_key
        self.api_base = (api_base or ORIGIN_API_BASE).rstrip("/")  # origin only, no fallback
        self.timeout = timeout
        self.licenses = Licenses(self)
        self.products = Products(self)
        self.policies = Policies(self)
        self.customers = Customers(self)
        self.machines = Machines(self)
        self.webhook_endpoints = WebhookEndpoints(self)
        self.events = Events(self)

    @property
    def test_mode(self) -> bool:
        return self.secret_key.startswith("lb_test_")

    def _raw(self, method: str, path: str, body: Any = None, query: Optional[Dict[str, Any]] = None) -> Any:
        url = _http.build_url(self.api_base, path, query)
        status, text = _http.request(method, url, body, {"Authorization": f"Bearer {self.secret_key}"},
                                     self.timeout)
        return _http.raise_for_status(status, text)

    def request(self, method: str, path: str, body: Any = None, query: Optional[Dict[str, Any]] = None) -> Any:
        """Call any endpoint and return its ``data`` field."""
        res = self._raw(method, path, body, query)
        return res.get("data", res) if isinstance(res, dict) else res

    def request_list(self, path: str, query: Optional[Dict[str, Any]] = None) -> Page:
        res = self._raw("GET", path, None, query)
        if isinstance(res, dict):
            return Page(list(res.get("data") or []), res.get("next_cursor"))
        return Page(list(res or []))

    def me(self) -> Dict[str, Any]:
        """Workspace, plan and usage."""
        return self.request("GET", "/me")
