import datetime
import ipaddress
import json
import os
import threading
import time

from flask import Blueprint, jsonify, request

from .. import auth, geoip
from .. import cloudflare as cf
from .. import scanblock as core
from ..auth import admin_only, client_ip
from ..config import DATA_DIR

bp = Blueprint("scanblock", __name__, url_prefix="/api/scanblock")

LAST_FILE = os.path.join(DATA_DIR, "scanblock-last.json")
CF_FILE = os.path.join(DATA_DIR, "scanblock-cf.json")
CF_HIST = os.path.join(DATA_DIR, "scanblock-cf-history.json")
CF_HIST_MAX = 30
_lock = threading.RLock()
_run = {"running": False, "started": None, "error": None, "auto": False}
_cf = {"running": False, "done": 0, "total": 0, "error": None, "dirty": False}


def _cf_last():
    try:
        return json.load(open(CF_FILE))
    except Exception:                                   # noqa: BLE001
        return None


def cf_history():
    try:
        return json.load(open(CF_HIST))
    except Exception:                                   # noqa: BLE001
        return []


def _cf_record(entry):
    h = (cf_history() + [entry])[-CF_HIST_MAX:]
    tmp = CF_HIST + ".tmp"
    json.dump(h, open(tmp, "w"), ensure_ascii=False)
    os.replace(tmp, CF_HIST)


def cf_sync():
    desired = {}
    for e in core.load_perm():
        try:
            net = cf.norm(core.check_net(e["net"]))
            cf.rule_for(net)
        except (ValueError, cf.CloudflareError):
            continue
        desired[net] = (e.get("why") or "")[:100]
    existing = cf.list_owned()
    add = [n for n in desired if n not in existing]
    drop = [(n, i) for n, i in existing.items() if n not in desired]
    _cf.update(total=len(add) + len(drop), done=0)
    errors, fails, ok = [], 0, set(n for n in desired if n in existing)
    created = 0
    for n in add:
        try:
            cf.create(n, desired[n])
            ok.add(n)
            created += 1
            fails = 0
        except cf.Duplicate:
            ok.add(n)
            fails = 0
        except cf.CloudflareError as e:
            errors.append(str(e))
            fails += 1
            if fails >= 8:
                errors.append("Aborted after 8 errors in a row")
                break
        _cf["done"] += 1
        time.sleep(0.25)
    removed = 0
    if fails < 8:
        for n, rid in drop:
            try:
                cf.delete(rid)
                removed += 1
            except cf.CloudflareError as e:
                errors.append(f"{n}: {e}")
            _cf["done"] += 1
            time.sleep(0.25)
    res = {"time": int(time.time()), "added": created, "removed": removed, "failed": len(errors),
           "errors": errors[:20], "nets": sorted(ok), "wanted": len(desired)}
    tmp = CF_FILE + ".tmp"
    json.dump(res, open(tmp, "w"), ensure_ascii=False)
    os.replace(tmp, CF_FILE)
    if created or removed or errors:
        _cf_record({k: res[k] for k in ("time", "added", "removed", "failed", "wanted")} | {"error": (errors[0] if errors else "")[:200]})
    return res


def request_cf_sync(force=False):
    with _lock:
        if not force and not core.load_cfg().get("cf_sync"):
            return False
        if _cf["running"]:
            _cf["dirty"] = True
            return True
        _cf.update(running=True, error=None, dirty=False)

    def work():
        try:
            while True:
                res = cf_sync()
                try:
                    from .. import store
                    store.audit("system", "-", "scanblock.cloudflare", f"+{res['added']} / -{res['removed']} rules, {res['failed']} errors")
                except Exception:                       # noqa: BLE001
                    pass
                with _lock:
                    if not _cf["dirty"]:
                        _cf["running"] = False
                        return
                    _cf["dirty"] = False
        except Exception as e:                          # noqa: BLE001
            with _lock:
                _cf.update(running=False, error=f"{type(e).__name__}: {e}")
            try:
                _cf_record(dict(time=int(time.time()), added=0, removed=0, failed=1, wanted=0, error=f"{type(e).__name__}: {e}"[:200]))
            except Exception:                           # noqa: BLE001
                pass

    threading.Thread(target=work, name="scanblock-cf", daemon=True).start()
    return True


def _load_last():
    try:
        return json.load(open(LAST_FILE))
    except Exception:                                   # noqa: BLE001
        return None


def _save_last(res):
    os.makedirs(os.path.dirname(LAST_FILE), exist_ok=True)
    tmp = LAST_FILE + ".tmp"
    json.dump(res, open(tmp, "w"), ensure_ascii=False)
    os.replace(tmp, LAST_FILE)


def _geo(net):
    c = geoip.country(str(net).split("/")[0])
    return {"cc": c[0], "country": c[1]} if c else {"cc": "", "country": ""}


def _decorate(e):
    return {**e, **_geo(e["net"])}


def _client_nets():
    try:
        return [ipaddress.ip_address(client_ip())]
    except ValueError:
        return []


def _protect(net_text):
    net = core.check_net(net_text)
    n = ipaddress.ip_network(net, strict=False)
    if any(a.version == n.version and a in n for a in _client_nets()):
        raise ValueError("That is your current address, it will not be banned.")
    return net


def apply_candidates(nets, auto=False):
    with _lock:
        last = _load_last() or {}
        cand = {c["net"]: c for c in last.get("candidates", [])}
        chosen = [cand[n] for n in nets if n in cand]
        if not chosen:
            raise ValueError("No valid candidates selected (please scan again).")
        if not auto:
            for c in chosen:
                _protect(c["net"])
        merged = core.merge(core.load_perm(), chosen)
        core.save_perm(merged)
        r = core.rebuild()
        if r.returncode != 0:
            raise RuntimeError((r.stderr or r.stdout or "Ban list could not be written").strip())
        done = {c["net"] for c in chosen}
        last["candidates"] = [c for c in last.get("candidates", []) if c["net"] not in done]
        _save_last(last)
    request_cf_sync()
    return len(chosen), sum(c["ips"] for c in chosen)


def scan_due(cfg, now):
    if not cfg["auto_scan"] or now.hour < int(cfg["auto_hour"]):
        return False
    try:
        last = datetime.date.fromisoformat(cfg["last_auto"])
    except ValueError:
        return True
    return (now.date() - last).days >= max(1, int(cfg["auto_days"]))


def notify_scan(res, applied=None):
    from .. import health
    cfg = core.load_cfg()
    if not cfg["notify"]:
        return False
    cands = res.get("candidates", [])
    new = [c for c in cands if c["net"] not in set(cfg["notified"])]
    if not new and not applied:
        return False
    lines = []
    if applied:
        lines.append(f"Banned automatically: {applied[0]} entries ({applied[1]} addresses).")
    if new:
        lines.append(f"{len(new)} new candidates ({sum(c['ips'] for c in new)} addresses) that are not banned yet:")
        for c in sorted(new, key=lambda c: -c["n"])[:10]:
            lines.append(f"• {c['net']} – {c['n']} requests, {c['kind']}: {c['why']}")
        if len(new) > 10:
            lines.append(f"  ... and {len(new) - 10} more")
        lines.append("\nReview and ban: Server Manager → Web server → Scanner blocks.")
    subj = "[Server Manager] Scanner blocks: " + (f"{len(new)} new candidates" if new else "banned automatically")
    if not health.send_notification(subj, "\n".join(lines) + f"\nZeit: {time.strftime('%Y-%m-%d %H:%M')}\n"):
        return False
    cfg = core.load_cfg()
    cfg["notified"] = [c["net"] for c in cands]
    core.save_cfg(cfg)
    return True


def run_scan(auto=False):
    with _lock:
        if _run["running"]:
            return False
        _run.update(running=True, started=time.time(), error=None, auto=auto)

    def work():
        try:
            res = core.scan(verify=True)
            with _lock:
                _save_last(res)
            cfg = core.load_cfg()
            applied = None
            if auto and cfg["auto_apply"] and res["candidates"]:
                applied = apply_candidates([c["net"] for c in res["candidates"]], auto=True)
                from .. import store
                store.audit("system", "-", "scanblock.auto_apply", f"{applied[0]} bans ({applied[1]} addresses) added automatically")
                res = {**res, "candidates": []}
            if auto:
                try:
                    notify_scan(res, applied)
                except Exception:                        # noqa: BLE001
                    pass
        except Exception as e:                           # noqa: BLE001
            _run["error"] = f"{type(e).__name__}: {e}"
        finally:
            with _lock:
                _run["running"] = False

    threading.Thread(target=work, name="scanblock-scan", daemon=True).start()
    return True


def geo_due(cfg, now):
    if not cfg["geo_auto"] or cfg["last_geo"] == now.date().isoformat():
        return False
    age = geoip.info()["age_days"]
    return age is None or age >= 25


_geo_run = {"running": False, "error": None}


def run_geo_update(manual=False):
    with _lock:
        if _geo_run["running"]:
            return False
        _geo_run.update(running=True, error=None)

    def work():
        try:
            r = geoip.update()
            _geo_run["error"] = None if r["ok"] else r["error"]
            from .. import store
            store.audit("system", "-", "scanblock.geo_update", ("manual " if manual else "automatic ") + ("release " + r["month"] if r["ok"] else "failed: " + r["error"]), r["ok"])
        finally:
            with _lock:
                _geo_run["running"] = False
    threading.Thread(target=work, name="geoip-update", daemon=True).start()
    return True


def _scheduler():
    while True:
        time.sleep(300)
        try:
            cfg = core.load_cfg()
            now = datetime.datetime.now()
            if scan_due(cfg, now) and not _run["running"]:
                cfg["last_auto"] = now.date().isoformat()
                core.save_cfg(cfg)
                run_scan(auto=True)
            cfg = core.load_cfg()
            if geo_due(cfg, now) and not _geo_run["running"]:
                cfg["last_geo"] = now.date().isoformat()
                core.save_cfg(cfg)
                run_geo_update()
        except Exception:                                # noqa: BLE001
            pass


@bp.record_once
def _start(state):
    if os.environ.get("SM_NO_BG") != "1":
        threading.Thread(target=_scheduler, name="scanblock-auto", daemon=True).start()


@bp.get("/state")
def state():
    cfg = core.load_cfg()
    last = _load_last()
    perm = core.load_perm()
    act = (last or {}).get("activity", {})
    rows = [_decorate({**e, "n": act.get(e["net"], {}).get("n", 0), "last": act.get(e["net"], {}).get("last", 0)}) for e in perm]
    res = None
    if last:
        res = {k: last[k] for k in ("time", "duration", "ips", "requests", "since", "suspicious_ips", "suspicious_requests", "skipped")}
        res["candidates"] = [_decorate(c) for c in last["candidates"]]
    cfl = _cf_last()
    if cfl:
        synced = set(cfl["nets"])
        for r in rows:
            r["cf"] = cf.norm(r["net"]) in synced
    cloud = {"configured": cf.configured(), "enabled": bool(cfg.get("cf_sync")), "running": _cf["running"], "done": _cf["done"], "total": _cf["total"],
             "error": _cf["error"], "history": list(reversed(cf_history())), "last": {k: cfl[k] for k in ("time", "added", "removed", "failed", "errors", "wanted")} if cfl else None}
    return jsonify(cloudflare=cloud, running=_run["running"], started=_run["started"], error=_run["error"], result=res, permanent=rows,
                   allow=[_decorate(a) for a in cfg["allow"]], settings={k: cfg[k] for k in ("auto_scan", "auto_apply", "auto_hour", "last_auto", "cf_sync", "auto_days", "notify", "geo_auto", "last_geo")},
                   geo=geoip.available(), geo_info=dict(geoip.info(), running=_geo_run["running"], error=_geo_run["error"]))


@bp.post("/scan")
@admin_only
def scan():
    started = run_scan()
    if started:
        auth.audit("scanblock.scan", "Analysis started")
    return jsonify(started=started)


@bp.post("/apply")
@admin_only
def apply():
    b = request.get_json(silent=True) or {}
    nets = b.get("nets")
    if b.get("all"):
        nets = [c["net"] for c in (_load_last() or {}).get("candidates", [])]
    if not isinstance(nets, list) or not nets:
        return jsonify(error="Nothing selected"), 400
    try:
        n, ips = apply_candidates([str(x) for x in nets])
    except (ValueError, RuntimeError) as e:
        return jsonify(error=str(e)), 400
    auth.audit("scanblock.apply", f"{n} bans ({ips} addresses): " + ", ".join(list(map(str, nets))[:8]) + (" …" if len(nets) > 8 else ""))
    return jsonify(ok=True, blocked=n, ips=ips)


@bp.post("/add")
@admin_only
def add():
    b = request.get_json(silent=True) or {}
    try:
        net = _protect(b.get("net", ""))
    except ValueError as e:
        return jsonify(error=str(e)), 400
    why = (b.get("why") or "banned manually").strip()[:120]
    with _lock:
        merged = core.merge(core.load_perm(), [{"net": net, "why": why}])
        core.save_perm(merged)
        r = core.rebuild()
    if r.returncode != 0:
        return jsonify(error=(r.stderr or "Ban list could not be written").strip()), 500
    request_cf_sync()
    auth.audit("scanblock.add", f"{net}: {why}")
    return jsonify(ok=True, net=net)


@bp.post("/unblock")
@admin_only
def unblock():
    b = request.get_json(silent=True) or {}
    net = str(b.get("net", ""))
    with _lock:
        perm = core.load_perm()
        keep = [e for e in perm if e["net"] != net]
        if len(keep) == len(perm):
            return jsonify(error="Entry not found"), 404
        core.save_perm(keep)
        if b.get("allow", True):
            cfg = core.load_cfg()
            if all(a["net"] != net for a in cfg["allow"]):
                cfg["allow"].append({"net": net, "added": datetime.date.today().isoformat(), "note": "entsperrt"})
                core.save_cfg(cfg)
        r = core.rebuild()
    if r.returncode != 0:
        return jsonify(error=(r.stderr or "Ban list could not be written").strip()), 500
    request_cf_sync()
    auth.audit("scanblock.unblock", net)
    return jsonify(ok=True)


@bp.post("/allow")
@admin_only
def allow():
    b = request.get_json(silent=True) or {}
    try:
        net = str(ipaddress.ip_network(str(b.get("net", "")).strip(), strict=False)).replace("/32", "").replace("/128", "")
    except ValueError:
        return jsonify(error="Invalid address"), 400
    with _lock:
        cfg = core.load_cfg()
        if all(a["net"] != net for a in cfg["allow"]):
            cfg["allow"].append({"net": net, "added": datetime.date.today().isoformat(), "note": (b.get("note") or "")[:80]})
            core.save_cfg(cfg)
        last = _load_last()
        if last:
            last["candidates"] = [c for c in last["candidates"] if c["net"] != net]
            _save_last(last)
    auth.audit("scanblock.allow", net)
    return jsonify(ok=True)


@bp.post("/allow/remove")
@admin_only
def allow_remove():
    net = str((request.get_json(silent=True) or {}).get("net", ""))
    with _lock:
        cfg = core.load_cfg()
        cfg["allow"] = [a for a in cfg["allow"] if a["net"] != net]
        core.save_cfg(cfg)
    auth.audit("scanblock.allow_remove", net)
    return jsonify(ok=True)


@bp.post("/settings")
@admin_only
def settings():
    b = request.get_json(silent=True) or {}
    with _lock:
        cfg = core.load_cfg()
        if "auto_scan" in b:
            cfg["auto_scan"] = bool(b["auto_scan"])
        if "auto_apply" in b:
            cfg["auto_apply"] = bool(b["auto_apply"]) and cfg["auto_scan"]
        if not cfg["auto_scan"]:
            cfg["auto_apply"] = False
        if "cf_sync" in b:
            if b["cf_sync"] and not cf.configured():
                return jsonify(error="Cloudflare token is not set up (Settings → Credentials)"), 400
            cfg["cf_sync"] = bool(b["cf_sync"])
        if "auto_hour" in b:
            try:
                cfg["auto_hour"] = max(0, min(23, int(b["auto_hour"])))
            except (TypeError, ValueError):
                return jsonify(error="Invalid time of day"), 400
        if "auto_days" in b:
            try:
                cfg["auto_days"] = max(1, min(30, int(b["auto_days"])))
            except (TypeError, ValueError):
                return jsonify(error="Invalid interval (1–30 days)"), 400
        if "notify" in b:
            cfg["notify"] = bool(b["notify"])
        if "geo_auto" in b:
            cfg["geo_auto"] = bool(b["geo_auto"])
        core.save_cfg(cfg)
    if cfg["cf_sync"]:
        request_cf_sync()
    auth.audit("scanblock.settings", f"Cloudflare {'on' if cfg['cf_sync'] else 'off'}, auto scan {'on' if cfg['auto_scan'] else 'off'}, auto ban {'on' if cfg['auto_apply'] else 'off'}, from {cfg['auto_hour']}:00")
    return jsonify(ok=True)


@bp.post("/geo/update")
@admin_only
def geo_update():
    started = run_geo_update(manual=True)
    return jsonify(ok=True, started=started)


@bp.post("/cloudflare/sync")
@admin_only
def cloudflare_sync():
    if not cf.configured():
        return jsonify(error="Cloudflare token is not set up (Settings → Credentials)"), 400
    started = request_cf_sync(force=True)
    auth.audit("scanblock.cloudflare_sync", "Sync started")
    return jsonify(started=started)
