#!/usr/bin/env python3
"""Call every GET endpoint of the Server Manager that has no path parameter and report server errors (5xx), invalid JSON and
slow answers. It only reads, but it uses the real data and system queries, so run it as a user with access to SM_DATA_DIR:

    sudo env SM_NO_BG=1 SM_DATA_DIR=/var/lib/server-manager .venv/bin/python tools/smoke_test.py [--slow 8] [--skip PART ...]

In the browser console, `await smokeTest()` also checks that every page and tab renders (app/static/core.js).
Exit code 0 means everything is fine, 1 means problems were found.
"""
import argparse
import os
import sys
import time
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("SM_NO_BG", "1")

HEAVY = ("/api/weblogs", "/api/medialib", "/api/vulns", "/api/updates/minecraft", "/api/mcupgrade", "/api/logs/search")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--slow", type=float, default=8.0, help="report answers slower than this many seconds")
    ap.add_argument("--skip", nargs="*", default=[], help="path parts to skip")
    ap.add_argument("--all", action="store_true", help="also call the heavy reports")
    a = ap.parse_args()
    from app import auth, create_app
    skip = list(a.skip) + ([] if a.all else list(HEAVY))
    with mock.patch.object(auth, "load_users", return_value={"smoke": {"role": "admin"}}), mock.patch.object(auth, "audit"):
        app = create_app()
        c = app.test_client()
        with c.session_transaction() as s:
            s["u"], s["csrf"] = "smoke", "t"
        rules = sorted({r.rule for r in app.url_map.iter_rules() if "GET" in r.methods and "<" not in r.rule and r.rule.startswith("/api/")})
        bad, slow, n = [], [], 0
        for url in rules:
            if any(p in url for p in skip) or url.startswith("/api/auth"):
                continue
            n += 1
            t0 = time.time()
            try:
                r = c.get(url)
                code, ctype = r.status_code, r.content_type or ""
                body_ok = True
                if "json" in ctype:
                    try:
                        r.get_json()
                    except Exception:                       # noqa: BLE001
                        body_ok = False
            except Exception as e:                          # noqa: BLE001
                bad.append((url, f"Ausnahme {type(e).__name__}: {e}"[:160]))
                continue
            dt = time.time() - t0
            if code >= 500:
                bad.append((url, f"HTTP {code}: {(r.get_data(as_text=True) or '')[:120]}"))
            elif not body_ok:
                bad.append((url, "invalid JSON"))
            if dt > a.slow:
                slow.append((url, round(dt, 1)))
    print(f"{n} endpoints checked, {len(bad)} failing, {len(slow)} slow (> {a.slow:g} s)")
    for u, m in bad:
        print("  ERROR", u, m)
    for u, s in slow:
        print("  LANGSAM", u, f"{s} s")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
