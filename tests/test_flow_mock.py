"""End-to-end flow of the Python SDK against the local mock API (needs Node 18+).

The mock lives in the JS SDK folder: ../../js/test/mock-server.mjs
Run with pytest, or directly:  python tests/test_flow_mock.py
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
import urllib.request
from datetime import datetime, timedelta, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "src"))

from latchberry import Latchberry, LatchberryAdmin, LatchberryError  # noqa: E402

MOCK = HERE.parent.parent / "js" / "test" / "mock-server.mjs"
SECRET = "lb_test_sk_mock"
PUBLIC_KEY = "ebVWLo/mVPlAeLES6KmLp5AfhTrmlb7X4OORC60ElmQ="


def _start_mock():
    proc = subprocess.Popen(["node", str(MOCK)], stdout=subprocess.PIPE, text=True)
    line = proc.stdout.readline().strip()
    assert line.startswith("LISTENING "), line
    return proc, f"http://127.0.0.1:{line.split()[1]}/v1"


def _control(base: str, mode: str) -> None:
    req = urllib.request.Request(base.replace("/v1", "/__control"), data=json.dumps({"mode": mode}).encode(),
                                 method="POST")
    urllib.request.urlopen(req).read()


def run_flow() -> list:
    proc, base = _start_mock()
    tmp = tempfile.mkdtemp(prefix="lb_py_flow_")
    results = []
    skew = {"d": timedelta(0)}

    def now():
        return datetime.now(timezone.utc) + skew["d"]

    def step(name, fn):
        try:
            err = fn()
        except Exception as e:  # noqa: BLE001
            err = f"exception {type(e).__name__}: {e}"
        results.append((name, err))

    try:
        admin = LatchberryAdmin(secret_key=SECRET, api_base=base)
        lb = Latchberry(product="prod_TEST01", public_key=PUBLIC_KEY, api_base=base, cache_dir=tmp, clock=now,
                        version="2.1.0")
        lic = admin.licenses.create(product="prod_TEST01", customer_email="buyer@example.com", send_email=True)

        step("admin: create license", lambda: None if lic["key"] and lic["customer"]["email"] == "buyer@example.com"
             else str(lic))
        step("admin: list", lambda: None if len(admin.licenses.list(product="prod_TEST01")) == 1 else "bad")

        def bad_secret():
            try:
                LatchberryAdmin(secret_key="lb_test_sk_wrong", api_base=base).me()
            except LatchberryError as e:
                return None if e.code == "unauthorized" and e.status == 401 else e.code
            return "no error"
        step("admin: bad secret -> unauthorized", bad_secret)

        step("client: validate before activation -> NOT_ACTIVATED",
             lambda: None if lb.validate(lic["key"]).code == "NOT_ACTIVATED" else "bad")

        def activate():
            r = lb.activate(lic["key"])
            return None if r.valid and r.has("pro") and r.machine["fingerprint"] == lb.fingerprint() else repr(r)
        step("client: activate", activate)

        def cached():
            r = lb.validate(lic["key"])
            return None if r.valid and r.cached and not r.offline else repr(r)
        step("client: validate from cache", cached)

        def recheck():
            skew["d"] = timedelta(hours=7)
            r = lb.validate(lic["key"])
            skew["d"] = timedelta(0)
            return None if r.valid and not r.cached else repr(r)
        step("client: recheck after recheck_after", recheck)

        def down_offline():
            _control(base, "down")
            skew["d"] = timedelta(days=2)
            r = lb.validate(lic["key"])
            return None if r.valid and r.offline else repr(r)
        step("client: 503 -> offline lease", down_offline)

        def down_expired():
            skew["d"] = timedelta(days=4)
            r = lb.validate(lic["key"])
            skew["d"] = timedelta(0)
            _control(base, "normal")
            return None if not r.valid and r.code == "LEASE_EXPIRED" else repr(r)
        step("client: 503 after lease -> LEASE_EXPIRED", down_expired)

        def forged():
            _control(base, "badsig")
            try:
                lb.validate(lic["key"], force=True)
            except LatchberryError as e:
                return None if e.code == "BAD_SIGNATURE" else e.code
            finally:
                _control(base, "normal")
            return "accepted forged response"
        step("client: forged signature -> BAD_SIGNATURE", forged)

        def replay():
            _control(base, "replay")
            try:
                lb.validate(lic["key"], force=True)
            except LatchberryError as e:
                return None if e.code == "NONCE_MISMATCH" else e.code
            finally:
                _control(base, "normal")
            return "accepted replay"
        step("client: replay -> NONCE_MISMATCH", replay)

        def suspend():
            admin.licenses.suspend(lic["id"])
            r = lb.validate(lic["key"], force=True)
            return None if r.code == "SUSPENDED" and not lb.cached(lic["key"]) else repr(r)
        step("admin suspend -> SUSPENDED + cache cleared", suspend)

        def reinstate():
            admin.licenses.reinstate(lic["id"])
            return None if lb.validate(lic["key"]).valid else "still invalid"
        step("admin reinstate -> VALID", reinstate)

        def checkout():
            r = lb.checkout(lic["key"], ttl=3600)
            secs = (r.lease_expires_at - datetime.now(timezone.utc)).total_seconds()
            return None if r.type == "lease" and 3500 < secs <= 3600 else f"{r.type} {secs}"
        step("client: checkout 1 h lease", checkout)
        step("client: heartbeat", lambda: None if lb.heartbeat(lic["key"]).type == "heartbeat" else "bad")

        def offline_file():
            env = admin.licenses.offline(lic["id"], expires_at="2099-01-01T00:00:00.000Z")
            r = lb.verify_offline(json.dumps(env))
            return None if r.valid and r.type == "offline_license" else r.code
        step("offline file round trip", offline_file)

        def deactivate():
            r = lb.deactivate(lic["key"])
            return None if r.valid and not lb.cached(lic["key"]) else repr(r)
        step("client: deactivate", deactivate)

        step("helper: fetch_public_key", lambda: None if Latchberry.fetch_public_key("prod_TEST01", base) == PUBLIC_KEY
             else "mismatch")
        step("cache folder used", lambda: None if os.path.isdir(tmp) else "no dir")
    finally:
        proc.terminate()
        proc.wait(5)
        shutil.rmtree(tmp, ignore_errors=True)
    return results


def test_flow_against_mock():  # pytest entry point
    if not shutil.which("node"):
        import pytest
        pytest.skip("node not installed")
    failed = [r for r in run_flow() if r[1]]
    assert not failed, failed


if __name__ == "__main__":
    res = run_flow()
    for name, err in res:
        print(("PASS " if not err else "FAIL ") + name + (f": {err}" if err else ""))
    bad = [r for r in res if r[1]]
    print(f"\n{len(res) - len(bad)}/{len(res)} passed (python flow vs mock server)")
    sys.exit(1 if bad else 0)
