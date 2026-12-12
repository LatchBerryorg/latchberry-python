# Latchberry for Python

Official Python SDK for [Latchberry](https://latchberry.vercel.app) software licensing.
Activate and validate license keys, cache Ed25519-signed leases for offline use, verify
offline license files, and manage licenses from your backend.

- **Zero dependencies.** Pure Python, standard library only (`urllib`, `hashlib`, `json`).
- **Fast path:** if [`cryptography`](https://pypi.org/project/cryptography/) is installed it is used
  for Ed25519; otherwise a bundled pure-Python verifier (RFC 8032) is used. Same results either way.
- Python 3.8+, Windows, macOS, Linux. MIT licensed. Fully typed (`py.typed`).

## Install

Today, install straight from our site:

```bash
pip install https://latchberry.vercel.app/sdk/python/latchberry-1.0.1.tar.gz
# or the wheel (no build step, works offline once downloaded):
pip install https://latchberry.vercel.app/sdk/python/latchberry-1.0.1-py3-none-any.whl
# optional faster signature checks:
pip install cryptography
```

From [PyPI](https://pypi.org/project/latchberry/):

```bash
pip install latchberry
```

Check the install:

```bash
python -m latchberry.selftest
```

## Quickstart: inside your app

Get your **product id** and **public key** from the dashboard (Product → Signing key).
The public key is pinned in your app: responses signed by any other key are rejected.

```python
from latchberry import Latchberry, LatchberryError

lb = Latchberry(
    product="prod_8Kx2mQ",
    public_key="<44-char base64 key from the dashboard>",
    version="2.1.0",                                            # optional: your app version
)

key = input("License key: ").strip()

result = lb.activate(key)          # binds this machine (idempotent)
if not result.valid:
    raise SystemExit(f"License problem: {result.code} - {result.detail}")

# On every later start:
result = lb.validate(key)
if result.valid:
    if result.has("pro"):
        enable_pro_features()
else:
    print(result.code, result.detail)   # EXPIRED, SUSPENDED, REVOKED, NOT_ACTIVATED, LEASE_EXPIRED ...
```

`Result` fields: `valid`, `code`, `detail`, `license` (dict), `machine` (dict or None),
`payload` (the full verified payload), `offline`, `cached`, `envelope` (raw signed JSON),
plus helpers `has(entitlement)`, `entitlements`, `expires_at`, `lease_expires_at`, `recheck_after`.
`bool(result)` is `result.valid`.

### Client methods

| Method | What it does |
|---|---|
| `fingerprint()` | sha256 hex of this machine's stable id, salted with the product id |
| `activate(key, fingerprint=None, name=None, version=None, meta=None)` | Bind this device to the license |
| `validate(key, fingerprint=None, version=None, force=False)` | Check the license (cache-aware, see Leases) |
| `deactivate(key, fingerprint=None)` | Free this device's seat and forget the cached lease |
| `heartbeat(key, fingerprint=None)` | Keep a floating seat alive |
| `checkout(key, ttl=None, fingerprint=None)` | Take an offline lease of `ttl` seconds and cache it |
| `verify_offline(file_text, fingerprint=None)` | Verify an offline license file, no network |
| `cached(key)` / `clear_cache(key)` | Inspect / forget cached leases |
| `ping()`, `Latchberry.fetch_public_key(product)` | Helpers |

When `fingerprint` is omitted, the SDK uses `fingerprint()` automatically
(`auto_fingerprint=True`). Pass `fingerprint=""` to send none.

## Leases and offline use

Every answer from the server is a signed envelope with two times:

- `recheck_after` (default issued + 6 h): until then `validate()` returns the cached answer
  without a network call (`result.cached == True`). Use `validate(key, force=True)` to skip the cache.
- `lease_expires_at` (default issued + 72 h, the policy's offline grace): if the server cannot be
  reached (no network, timeout, HTTP 429/5xx), `validate()` returns the cached lease with
  `result.offline == True` until this time, then `valid=False, code="LEASE_EXPIRED"`.

Cached leases live in a per-user cache folder (`%LOCALAPPDATA%\Latchberry\cache`,
`~/Library/Caches/Latchberry`, `~/.cache/latchberry`). Choose another with `cache_dir=...`, or
`cache_dir=False` for memory only. Every cached entry is re-verified (signature, product,
fingerprint) when it is loaded, so editing the cache file cannot unlock anything.

A definitive negative answer (suspended, revoked, expired ...) clears the cache immediately.

For long trips offline, check out a longer lease (capped by the policy):

```python
lb.checkout(key, ttl=7 * 24 * 3600)
```

## Offline license files

For air-gapped machines, create an offline license file in the dashboard (or with
`admin.licenses.offline(...)`) and ship it to the customer:

```python
with open("license.lic", encoding="utf-8") as f:
    result = lb.verify_offline(f.read(), fingerprint=lb.fingerprint())
print(result.valid, result.code)   # LEASE_EXPIRED once the file's expiry has passed
```

## Server side: issue licenses from your backend

Use a **secret key** (`lb_live_sk_...`, or `lb_test_sk_...` for test mode). Never ship it in an app.

```python
import os
from latchberry import LatchberryAdmin

admin = LatchberryAdmin(secret_key=os.environ["LATCHBERRY_SECRET_KEY"])

lic = admin.licenses.create(
    product="prod_8Kx2mQ",
    policy="pol_pro",                     # optional: product default policy otherwise
    customer_email="buyer@example.com",
    customer_name="Sam",
    metadata={"order_id": "PAY-123"},
    send_email=True,                      # Latchberry emails the key to the buyer
)
print(lic["key"])

admin.licenses.suspend(lic["id"]); admin.licenses.reinstate(lic["id"])
admin.licenses.renew(lic["id"], days=365)
admin.licenses.revoke(lic["id"])          # refunds / chargebacks
for l in admin.licenses.iter(product="prod_8Kx2mQ", status="active"):
    print(l["key"], l["customer"])
```

Resources: `licenses` (`create get list iter update suspend reinstate revoke renew
reset_machines offline send machines`), `products` (`list create get update delete`),
`policies` (`list create get update delete`), `customers` (`list create`),
`machines` (`list delete`), `webhook_endpoints` (`list create delete`), `events` (`list`),
`me()`, and `request(method, path, body, query)` for anything else. List calls return a
`Page` (a list with `.next_cursor`).

## Webhooks from Latchberry

```python
from flask import Flask, request
from latchberry import verify_webhook, LatchberryError

app = Flask(__name__)

@app.post("/latchberry/webhook")
def hook():
    try:
        event = verify_webhook(os.environ["LATCHBERRY_WEBHOOK_SECRET"],
                               request.headers.get("Latchberry-Signature"),
                               request.get_data())          # RAW body bytes
    except LatchberryError:
        return "bad signature", 400
    if event["type"] == "license.revoked":
        ...
    return "", 204
```

The header is `t=<unix>,v1=<hex HMAC-SHA256(secret, "<t>.<raw body>")>`; timestamps older than
5 minutes are rejected (`tolerance=` to change).

## Errors

Every error is a `LatchberryError` with a stable `.code` (also `.status`, `.field`, `.message`):

| code | when |
|---|---|
| `BAD_SIGNATURE` | the response / file / cache entry was not signed by your product key (`SignatureError`) |
| `NONCE_MISMATCH` | the response was replayed (`SignatureError`) |
| `PRODUCT_MISMATCH` | signed for another product (`SignatureError`) |
| `FINGERPRINT_MISMATCH` | bound to another device (`SignatureError`) |
| `CLOCK_SKEW` | response issued more than 5 min in the future: the local clock is wrong |
| `NETWORK_ERROR` | server unreachable and no usable cached lease (`NetworkError`) |
| `unauthorized`, `forbidden`, `not_found`, `invalid_request`, `conflict`, `rate_limited`, `plan_limit`, `server_error` | API errors (`ApiError`) |

License states are **not** exceptions: they come back as `result.valid == False` with a
`code` such as `NOT_FOUND`, `EXPIRED`, `SUSPENDED`, `REVOKED`, `NOT_ACTIVATED`,
`TOO_MANY_MACHINES`, `VERSION_BLOCKED`, `COOLDOWN`, `FLOATING_FULL` or `LEASE_EXPIRED`.

## Endpoints and fallback

The client talks to the Cloudflare edge by default: `https://latchberry-edge.latchberry.workers.dev/v1`
(`DEFAULT_API_BASE`). If a call to the edge fails with a network error, a timeout, HTTP 429 or any 5xx,
the SDK repeats the same request once against the origin, `https://latchberry.vercel.app/v1`
(`ORIGIN_API_BASE`). Only if that also fails does it fall back to the cached signed lease. Other answers
(2xx, 4xx except 429) are final and never retried. Both endpoints sign with the same product key, so the
pinned public key verifies either answer. Worst case before the lease is used: 2 x `timeout`.

```python
Latchberry(product, public_key)                                   # edge, then origin
Latchberry(product, public_key, fallback_api_base=None)           # edge only, no fallback
Latchberry(product, public_key, api_base="https://latchberry.vercel.app/v1")  # origin only
Latchberry(product, public_key, api_base="https://a.example/v1", fallback_api_base="https://b.example/v1")
```

Setting `api_base` turns the automatic fallback off unless you also pass `fallback_api_base`.
`fallback_api_base=None` (or `""`) disables it. `LatchberryAdmin` always uses the origin and never falls back.

## Fingerprints

`fingerprint()` = `sha256_hex(product_id + ":" + machine_id.lower())`. The machine id is the
Windows `MachineGuid`, macOS `IOPlatformUUID`, or Linux `/etc/machine-id`; it is never sent
anywhere, only the salted hash. The JavaScript SDK (Node/Electron) computes the same value, so a
Python helper and an Electron app on one machine count as one device.

## Testing

```bash
python -m latchberry.selftest          # shared cross-SDK test vectors, both crypto backends
python tests/test_flow_mock.py         # full flow against the local mock API (needs Node 18+)
python tests/test_fallback_mock.py     # edge -> origin fallback against two mock APIs (needs Node 18+)
```

## Notes

- Default API base: `https://latchberry-edge.latchberry.workers.dev/v1` with fallback to
  `https://latchberry.vercel.app/v1` (see above). Admin default: `https://latchberry.vercel.app/v1`.
- All network calls are synchronous with a 10 s timeout per attempt (`timeout=`). Call them from a worker
  thread in GUI apps.
- The cache file name is `lb_<sha256(product|key)[:40]>.json`, shared with the JS SDK.

MIT License.

## Changelog

- 1.0.1: Default endpoint is the Cloudflare edge; on 429/5xx/timeout/network error the SDK retries once against the origin before using the cached lease. New `fallback_api_base` option.
- 1.0.0: First release.

## Source

https://github.com/LatchBerryorg/latchberry-python
