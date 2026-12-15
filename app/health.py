import importlib
import json
import logging
import threading
import time
import urllib.request
from concurrent.futures import ThreadPoolExecutor, TimeoutError as FutTimeout

from . import features, plugins, secrets_store, store
from .config import CFG
from .util import now_iso, run, status_worst

log = logging.getLogger("health")

PROVIDERS = ["system", "services", "apache", "nginx", "certs", "mail", "docker", "firewall", "minecraft", "media", "mediaconvert", "hwhealth", "updates", "vulns"]
PROVIDER_TIMEOUT = 45

_state = {"result": None, "ts": 0}
_lock = threading.Lock()
_last_status = {}
_last_alert = {}
_pool = ThreadPoolExecutor(max_workers=8, thread_name_prefix="health")


def _run_provider(name):
    try:
        mod = importlib.import_module(f"app.modules.{name}")
        return name, mod.checks(), None
    except Exception as e:
        log.exception("Check provider %s failed", name)
        return name, [], f"{type(e).__name__}: {e}"


def collect(force=False, max_age=20):
    with _lock:
        if not force and _state["result"] and time.time() - _state["ts"] < max_age:
            return _state["result"]
    plugins.load_all()
    futs = {_pool.submit(_run_provider, n): n for n in PROVIDERS + plugins.providers() if features.provider_on(n)}
    checks, errors = [], {}
    for f, n in futs.items():
        try:
            _, res, err = f.result(timeout=PROVIDER_TIMEOUT)
            checks += res
            if err:
                errors[n] = err
                checks.append(dict(id=f"{n}.provider", group="Manager", name=f"Modul {n}", status="unknown", message=err))
        except FutTimeout:
            errors[n] = "Timeout"
            checks.append(dict(id=f"{n}.provider", group="Manager", name=f"Modul {n}", status="unknown",
                               message="Timeout"))
    muted = set(store.kv_get("muted", []))
    for c in checks:
        c["muted"] = c["id"] in muted
        if c["muted"] and c["status"] in ("crit", "warn", "unknown"):
            c["orig_status"], c["status"] = c["status"], "info"
            c["message"] = "(stummgeschaltet) " + c["message"]
    groups = {}
    for c in checks:
        groups.setdefault(c["group"], []).append(c)
    summary = {s: sum(1 for c in checks if c["status"] == s) for s in ("ok", "warn", "crit", "unknown", "info")}
    result = dict(time=now_iso(), status=status_worst(c["status"] for c in checks), summary=summary,
                  groups=[dict(name=g, status=status_worst(c["status"] for c in cs), checks=cs) for g, cs in groups.items()],
                  checks=checks, errors=errors)
    with _lock:
        _state.update(result=result, ts=time.time())
    return result


def track_changes(result):
    now = int(time.time())
    for c in result["checks"]:
        old = _last_status.get(c["id"])
        if old is None:
            _last_status[c["id"]] = c["status"]
            prev = store.kv_get(f"status:{c['id']}")
            if prev and prev != c["status"]:
                store.execute("INSERT INTO events(ts,check_id,name,old,new,message) VALUES(?,?,?,?,?,?)",
                              (now, c["id"], c["name"], prev, c["status"], c["message"]))
                _maybe_alert(c, prev)
        elif old != c["status"]:
            store.execute("INSERT INTO events(ts,check_id,name,old,new,message) VALUES(?,?,?,?,?,?)",
                          (now, c["id"], c["name"], old, c["status"], c["message"]))
            _last_status[c["id"]] = c["status"]
            _maybe_alert(c, old)
        else:
            continue
        store.kv_set(f"status:{c['id']}", c["status"])


def _maybe_alert(c, old):
    a = CFG["alerts"]
    if not a.get("enabled"):
        return
    if c["status"] != "crit" and not (old == "crit" and c["status"] == "ok"):
        return
    key = (c["id"], c["status"])
    if time.time() - _last_alert.get(key, 0) < a["min_minutes_between"] * 60:
        return
    _last_alert[key] = time.time()
    subj = f"[Server-Manager] {'PROBLEM' if c['status'] == 'crit' else 'RECOVERED'}: {c['name']}"
    body = f"{c['group']} / {c['name']}\nStatus: {old} -> {c['status']}\n{c['message']}\nTime: {now_iso()}\n"
    send_notification(subj, body)


def send_notification(subj, body):
    a = CFG["alerts"]
    hook = secrets_store.get("alert_webhook_url") or a.get("webhook_url")
    if not a.get("enabled") or not (a.get("email_to") or hook):
        return False
    try:
        if a.get("email_to"):
            msg = f"To: {a['email_to']}\nFrom: {a['email_from']}\nSubject: {subj}\nContent-Type: text/plain; charset=utf-8\n\n{body}"
            r = run(["/usr/sbin/sendmail", "-t", "-i"], input=msg, sudo=False, timeout=20)
            if not r.ok:
                raise RuntimeError(r.text[:200])
        if hook:
            req = urllib.request.Request(hook, data=json.dumps({"content": f"**{subj}**\n{body}"}).encode(),
                                         headers={"Content-Type": "application/json"})
            urllib.request.urlopen(req, timeout=10).read()
        return True
    except Exception:
        log.exception("Notification failed")
        return False


def recent_events(limit=50):
    return store.query("SELECT * FROM events ORDER BY id DESC LIMIT ?", (limit,))


def metrics_loop():
    from .modules import hwhealth, system
    while True:
        t0 = time.time()
        try:
            system.sample()
        except Exception:
            log.exception("Metrics sampling failed")
        try:
            hwhealth.sample()
        except Exception:
            log.exception("Hardware sampling failed")
        time.sleep(max(1, CFG["monitor"]["metrics_interval_seconds"] - (time.time() - t0)))


def health_loop():
    last_prune = 0
    time.sleep(5)
    while True:
        t0 = time.time()
        try:
            track_changes(collect(force=True))
            if t0 - last_prune > 6 * 3600:
                store.prune()
                last_prune = t0
        except Exception:
            log.exception("Health run failed")
        time.sleep(max(5, CFG["monitor"]["interval_seconds"] - (time.time() - t0)))


def config_watch():
    from . import config
    while True:
        time.sleep(5)
        try:
            if config.check_reload():
                log.info("config.json changed, configuration reloaded")
                _state["ts"] = 0
            elif config.STATUS["error"] and config.STATUS.get("_logged") != config.STATUS["mtime"]:
                config.STATUS["_logged"] = config.STATUS["mtime"]
                log.error("config.json invalid, keeping previous values: %s", config.STATUS["error"])
        except Exception:
            log.exception("Configuration check failed")


def start_monitor():
    threading.Thread(target=config_watch, name="config-watch", daemon=True).start()
    if CFG["monitor"]["enabled"]:
        threading.Thread(target=metrics_loop, name="metrics", daemon=True).start()
        threading.Thread(target=health_loop, name="health", daemon=True).start()
