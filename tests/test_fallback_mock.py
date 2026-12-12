"""1.0.1 edge -> origin fallback (FALLBACK_SPEC.md) against two local mock APIs (needs Node 18+).

Run with pytest, or directly:  python tests/test_fallback_mock.py
"""
from __future__ import annotations

import json
import shutil
import sys
import urllib.request
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "src"))
sys.path.insert(0, str(HERE))

from latchberry import (DEFAULT_API_BASE, ORIGIN_API_BASE, Latchberry, LatchberryAdmin,  # noqa: E402
                        LatchberryError)
from test_flow_mock import PUBLIC_KEY, SECRET, _start_mock  # noqa: E402

CLOSED = "http://127.0.0.1:9/v1"  # nothing listens on the discard port -> connection refused
FP = "fallback-device-1"


def _post(base: str, body: dict) -> None:
    req = urllib.request.Request(base.replace("/v1", "/__control"), data=json.dumps(body).encode(), method="POST")
    urllib.request.urlopen(req).read()


def _hits(base: str) -> int:
    with urllib.request.urlopen(base.replace("/v1", "/__state")) as r:
        return json.loads(r.read())["hits"]


def run_fallback() -> list:
    p_proc, primary = _start_mock()
    f_proc, fallback = _start_mock()
    results = []

    def step(name, fn):
        try:
            err = fn()
        except Exception as e:  # noqa: BLE001
            err = f"exception {type(e).__name__}: {e}"
        results.append((name, err))

    def reset(pmode="normal", fmode="normal"):
        _post(primary, {"mode": pmode, "hits": 0})
        _post(fallback, {"mode": fmode, "hits": 0})

    def client(**kw):
        return Latchberry(product="prod_TEST01", public_key=PUBLIC_KEY, cache_dir=False, timeout=3, **kw)

    try:
        admin = LatchberryAdmin(secret_key=SECRET, api_base=fallback)
        key = admin.licenses.create(product="prod_TEST01")["key"]
        client(api_base=fallback).activate(key, fingerprint=FP)  # license + device live on the fallback only
        lb = client(api_base=primary, fallback_api_base=fallback)

        def on_429():
            reset(pmode="ratelimit")
            r = lb.validate(key, fingerprint=FP, force=True)
            return None if r.valid and not r.offline and _hits(primary) == 1 and _hits(fallback) == 1 else repr(r)
        step("fallback_on_429", on_429)

        def on_503():
            reset(pmode="down")
            r = lb.validate(key, fingerprint=FP, force=True)
            return None if r.valid and not r.offline and _hits(fallback) == 1 else repr(r)
        step("fallback_on_503", on_503)

        def on_refused():
            reset()
            r = client(api_base=CLOSED, fallback_api_base=fallback).validate(key, fingerprint=FP, force=True)
            return None if r.valid and not r.offline and _hits(fallback) == 1 else repr(r)
        step("fallback_on_refused", on_refused)

        def on_4xx(mode, code, status):
            def fn():
                reset(pmode=mode)
                try:
                    lb.validate(key, fingerprint=FP, force=True)
                except LatchberryError as e:
                    return None if e.code == code and e.status == status and _hits(fallback) == 0 else \
                        f"{e.code} fallback hits {_hits(fallback)}"
                return "no error"
            return fn
        step("no_fallback_on_4xx (404)", on_4xx("notfound", "not_found", 404))
        step("no_fallback_on_4xx (400)", on_4xx("badreq", "invalid_request", 400))

        def api_base_set():
            reset(pmode="down")
            only = client(api_base=primary)
            if only.fallback_api_base is not None:
                return f"fallback_api_base={only.fallback_api_base}"
            try:
                only.validate(key, fingerprint=FP, force=True)
            except LatchberryError as e:
                return None if e.is_network and e.status == 503 and _hits(primary) == 1 and _hits(fallback) == 0 \
                    else f"{e.code} fallback hits {_hits(fallback)}"
            return "no error"
        step("no_fallback_when_api_base_set", api_base_set)

        def both_down():
            reset(pmode="down")
            good = lb.validate(key, fingerprint=FP, force=True)  # served by the fallback, lease cached
            _post(fallback, {"mode": "down"})
            r = lb.validate(key, fingerprint=FP, force=True)
            return None if good.valid and r.valid and r.offline and _hits(fallback) == 2 else repr(r)
        step("both_down_uses_lease", both_down)

        def helpers():
            reset(pmode="down")
            p = lb.ping()
            k = Latchberry.fetch_public_key("prod_TEST01", api_base=primary, fallback_api_base=fallback)
            return None if p.get("ok") and k == PUBLIC_KEY and _hits(fallback) == 2 else f"hits {_hits(fallback)}"
        step("fallback used by ping and fetch_public_key", helpers)

        def off():
            a, b = client(fallback_api_base=None), client(fallback_api_base="")
            return None if a.api_base == DEFAULT_API_BASE and a.fallback_api_base is None and \
                b.fallback_api_base is None else "not off"
        step("fallback off with fallback_api_base=None", off)

        def defaults():
            d = client()
            adm = LatchberryAdmin(secret_key=SECRET)
            ok = (d.api_base == "https://latchberry-edge.latchberry.workers.dev/v1" == DEFAULT_API_BASE
                  and d.fallback_api_base == "https://latchberry.vercel.app/v1" == ORIGIN_API_BASE
                  and adm.api_base == ORIGIN_API_BASE)
            return None if ok else f"{d.api_base} {d.fallback_api_base} admin={adm.api_base}"
        step("defaults", defaults)
    finally:
        for proc in (p_proc, f_proc):
            proc.terminate()
            proc.wait(5)
    return results


def test_fallback_against_mocks():  # pytest entry point
    if not shutil.which("node"):
        import pytest
        pytest.skip("node not installed")
    failed = [r for r in run_fallback() if r[1]]
    assert not failed, failed


if __name__ == "__main__":
    res = run_fallback()
    for name, err in res:
        print(("PASS " if not err else "FAIL ") + name + (f": {err}" if err else ""))
    bad = [r for r in res if r[1]]
    print(f"\n{len(res) - len(bad)}/{len(res)} passed (python fallback vs mock servers)")
    sys.exit(1 if bad else 0)
