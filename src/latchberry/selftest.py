"""Self-test against the shared Latchberry test vectors.

Run:  python -m latchberry.selftest
Exit code 0 = every check passed.
"""
from __future__ import annotations

import base64
import json
import shutil
import sys
import tempfile
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple

from . import _ed25519
from ._envelope import parse_time
from .client import Latchberry
from .errors import LatchberryError
from .webhooks import sign_webhook, verify_webhook

RFC8032_PK = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
RFC8032_SIG = ("e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555f"
               "b8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b")


def load_vectors() -> Dict[str, Any]:
    with open(Path(__file__).with_name("vectors.json"), "r", encoding="utf-8") as f:
        return json.load(f)


def _run_case(lb: Latchberry, case: Dict[str, Any]) -> Optional[str]:
    exp = case["expect"]
    try:
        if "offline" in case:
            r = lb.verify_offline(case["offline"], fingerprint=case.get("fingerprint"))
        else:
            r = lb.verify_envelope(case["envelope"], nonce=case.get("nonce"), fingerprint=case.get("fingerprint"))
    except LatchberryError as e:
        if exp.get("verified") is False and e.code == exp.get("error"):
            return None
        return f"raised {e.code}, expected {exp}"
    if exp.get("verified") is False:
        return f"verified, expected error {exp.get('error')}"
    if r.valid != exp["valid"] or r.code != exp["code"]:
        return f"got valid={r.valid} code={r.code}, expected {exp}"
    if "detail" in exp and r.detail != exp["detail"]:
        return f"detail {r.detail!r} != {exp['detail']!r}"
    return None


def run(verbose: bool = True) -> int:
    v = load_vectors()
    now = parse_time(v["now"])
    results: List[Tuple[str, Optional[str]]] = []

    def check(name: str, fn: Callable[[], Optional[str]]) -> None:
        try:
            err = fn()
        except Exception as e:  # pragma: no cover
            err = f"exception {type(e).__name__}: {e}"
        results.append((name, err))

    backends = [("pure-python", _ed25519.verify_pure)]
    if _ed25519._verify_crypto is not None:
        backends.insert(0, ("cryptography", _ed25519._verify_crypto))

    original = _ed25519.verify
    try:
        for bname, fn in backends:
            _ed25519.verify = fn  # type: ignore[assignment]  (_envelope looks it up per call)
            lb = Latchberry(v["product"], v["public_key"], cache_dir=False, clock=lambda: now,
                            auto_fingerprint=False)
            for case in v["cases"]:
                check(f"[{bname}] {case['name']}", lambda c=case: _run_case(lb, c))
    finally:
        _ed25519.verify = original  # type: ignore[assignment]

    check("rfc8032 test 1 (pure)", lambda: None if _ed25519.verify_pure(
        bytes.fromhex(RFC8032_PK), b"", bytes.fromhex(RFC8032_SIG)) else "rejected")
    check("rfc8032 test 1 flipped (pure)", lambda: None if not _ed25519.verify_pure(
        bytes.fromhex(RFC8032_PK), b"x", bytes.fromhex(RFC8032_SIG)) else "accepted")

    # Lease cache semantics (lease_cache note in the vectors)
    # The network is simulated as unreachable (no sockets opened) so the test is fast and offline.
    from . import _http
    from .errors import NetworkError

    def _unreachable(*_a: Any, **_k: Any) -> Any:
        raise NetworkError("simulated: server unreachable")

    real_request = _http.request
    _http.request = _unreachable  # type: ignore[assignment]
    tmp = tempfile.mkdtemp(prefix="lb_selftest_")
    try:
        env = json.dumps(v["cases"][0]["envelope"])
        key = "ABCD-EFGH-JKLM-NPQR"
        clock = {"now": parse_time("2026-12-11T12:01:00Z")}
        lb = Latchberry(v["product"], v["public_key"], api_base="http://127.0.0.1:9/v1", cache_dir=tmp,
                        clock=lambda: clock["now"], auto_fingerprint=False)
        lb._write_slots(key, {"last": env})

        def before_recheck() -> Optional[str]:
            r = lb.validate(key, fingerprint="a3f1c2")
            return None if (r.valid and r.cached and not r.offline) else f"got {r!r}"

        def offline_ok() -> Optional[str]:
            clock["now"] = parse_time("2026-12-13T00:00:00Z")
            r = lb.validate(key, fingerprint="a3f1c2")
            return None if (r.valid and r.offline) else f"got {r!r}"

        def offline_expired() -> Optional[str]:
            clock["now"] = parse_time("2026-12-15T00:00:00Z")
            r = lb.validate(key, fingerprint="a3f1c2")
            return None if (not r.valid and r.code == "LEASE_EXPIRED" and r.offline) else f"got {r!r}"

        def wrong_device() -> Optional[str]:
            clock["now"] = parse_time("2026-12-13T00:00:00Z")
            try:
                lb.validate(key, fingerprint="other-device")
            except LatchberryError as e:
                return None if e.code == "NETWORK_ERROR" else f"raised {e.code}"
            return "a lease bound to another device was accepted"

        def tampered_cache() -> Optional[str]:
            clock["now"] = parse_time("2026-12-13T00:00:00Z")
            bad = dict(v["cases"][1]["envelope"])
            lb._write_slots(key, {"last": json.dumps(bad)})
            try:
                lb.validate(key, fingerprint="a3f1c2")
            except LatchberryError as e:
                return None if e.code == "NETWORK_ERROR" else f"raised {e.code}"
            return "a tampered cache entry was accepted"

        check("lease: cached before recheck_after", before_recheck)
        check("lease: offline fallback within lease", offline_ok)
        check("lease: LEASE_EXPIRED after lease", offline_expired)
        check("lease: other fingerprint ignored", wrong_device)
        check("lease: tampered cache ignored", tampered_cache)
    finally:
        _http.request = real_request  # type: ignore[assignment]
        shutil.rmtree(tmp, ignore_errors=True)

    # Webhooks
    body = b'{"id":"evt_1","type":"license.created","created_at":"2026-12-11T12:00:00.000Z","data":{}}'
    hdr = sign_webhook("whsec_test", body, timestamp=1765454400)

    def wh_ok() -> Optional[str]:
        ev = verify_webhook("whsec_test", hdr, body, now=1765454410)
        return None if ev["type"] == "license.created" else "wrong event"

    def wh_bad(header: str, raw: bytes, now: float) -> Callable[[], Optional[str]]:
        def f() -> Optional[str]:
            try:
                verify_webhook("whsec_test", header, raw, now=now)
            except LatchberryError as e:
                return None if e.code == "BAD_WEBHOOK_SIGNATURE" else e.code
            return "accepted"
        return f

    check("webhook: valid", wh_ok)
    check("webhook: tampered body", wh_bad(hdr, body.replace(b"created", b"revoked", 1), 1765454410))
    check("webhook: stale timestamp", wh_bad(hdr, body, 1765454400 + 3600))
    check("webhook: missing header", wh_bad("", body, 1765454410))
    check("public key decode", lambda: None if len(base64.b64decode(v["public_key"])) == 32 else "bad")

    failed = [r for r in results if r[1]]
    if verbose:
        for name, err in results:
            print(("PASS " if not err else "FAIL ") + name + ("" if not err else f": {err}"))
        print(f"\n{len(results) - len(failed)}/{len(results)} passed "
              f"(crypto backend: {_ed25519.backend})")
    return 1 if failed else 0


def main() -> None:
    sys.exit(run())


if __name__ == "__main__":
    main()
