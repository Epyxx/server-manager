import os
import re
import shutil
import time
from datetime import datetime

from flask import Blueprint, jsonify, request

from .. import auth
from ..auth import admin_only
from ..config import BASE_DIR, CFG
from ..util import human_bytes, run, valid_unit

bp = Blueprint("services", __name__, url_prefix="/api/services")
STATE_DIR = "/var/lib/svc-state"
SYSTEMD_DIR = "/etc/systemd/system"
HELPER = "/usr/local/sbin/svc-state"
TEMPLATE = "svc-autostart@.service"
DROPIN = "remember-state.conf"
TEMPLATE_TEXT = """[Unit]
Description=Start %i at boot only if it was running last time (Server Manager)
After=network-online.target
Wants=network-online.target
ConditionPathExists=/var/lib/svc-state/%i.wanted

[Service]
Type=oneshot
ExecStart=/usr/bin/systemctl --no-block start %i

[Install]
WantedBy=multi-user.target
"""
AUTOSTART_MODES = ("always", "never", "remember")
PROPS = ["Id", "Description", "LoadState", "ActiveState", "SubState", "UnitFileState", "MainPID", "MemoryCurrent",
         "ActiveEnterTimestamp", "NRestarts", "Result", "NextElapseUSecRealtime", "LastTriggerUSec"]


def _parse_blocks(text):
    blocks, cur = [], {}
    for line in text.splitlines():
        if not line.strip():
            if cur:
                blocks.append(cur)
                cur = {}
            continue
        k, _, v = line.partition("=")
        cur[k] = v
    if cur:
        blocks.append(cur)
    return blocks


def unit_name(u):
    return u if "." in u.split("@")[-1] and re.search(r"\.(service|timer|socket|mount)$", u) else u + ".service"


def _full(unit):
    return unit_name(unit)


def _dropin_dir(unit):
    return os.path.join(SYSTEMD_DIR, _full(unit) + ".d")


def remember_enabled(unit):
    return os.path.isfile(os.path.join(_dropin_dir(unit), DROPIN))


def remember_wanted(unit):
    return os.path.exists(os.path.join(STATE_DIR, _full(unit) + ".wanted"))


def can_remember(unit):
    meta = CFG["services"].get(unit, {})
    return (unit_name(unit).endswith(".service") and "@" not in unit and not meta.get("timer") and not meta.get("oneshot")
            and not meta.get("protected"))


def set_autostart(unit, mode):
    if mode not in AUTOSTART_MODES:
        return False, "Unknown mode"
    full = _full(unit)
    inst = f"svc-autostart@{full}.service"
    meta = CFG["services"].get(unit, {})
    if meta.get("protected") and mode != "always":
        return False, f"{unit} is protected: autostart has to stay enabled"
    if mode == "remember" and not can_remember(unit):
        return False, "\"Remember state\" only works for standalone services (no instances, timers or oneshots)"
    msgs = []

    def sc(*args):
        r = run(["systemctl", *args], timeout=60)
        if not r.ok:
            msgs.append(r.text.strip())
        return r.ok

    if mode == "remember":
        os.makedirs(STATE_DIR, mode=0o755, exist_ok=True)
        os.makedirs(os.path.dirname(HELPER), exist_ok=True)
        shutil.copyfile(os.path.join(BASE_DIR, "tools", "svc-state"), HELPER)
        os.chmod(HELPER, 0o755)
        with open(os.path.join(SYSTEMD_DIR, TEMPLATE), "w") as f:
            f.write(TEMPLATE_TEXT)
        os.makedirs(_dropin_dir(unit), exist_ok=True)
        with open(os.path.join(_dropin_dir(unit), DROPIN), "w") as f:
            f.write(f"# Server Manager: autostart mode \"remember state\" (Services page)\n[Service]\n"
                    f"ExecStartPost=-+{HELPER} {full} started\nExecStopPost=-+{HELPER} {full} stopped\n")
        marker = os.path.join(STATE_DIR, full + ".wanted")
        active = run(["systemctl", "is-active", full], sudo=False).out.strip() == "active"
        if active:
            open(marker, "a").close()
        elif os.path.exists(marker):
            os.remove(marker)
        sc("daemon-reload")
        sc("disable", full)
        ok = sc("enable", inst)
    else:
        sc("disable", inst)
        di = os.path.join(_dropin_dir(unit), DROPIN)
        if os.path.isfile(di):
            os.remove(di)
            try:
                os.rmdir(_dropin_dir(unit))
            except OSError:
                pass
        marker = os.path.join(STATE_DIR, full + ".wanted")
        if os.path.exists(marker):
            os.remove(marker)
        sc("daemon-reload")
        ok = sc("enable" if mode == "always" else "disable", full)
    return ok, " ".join(m for m in msgs if m)


def status_all(units=None):
    units = units or list(CFG["services"])
    names = [unit_name(u) for u in units]
    args = ["systemctl", "show"] + [x for p in PROPS for x in ("-p", p)] + names
    r = run(args, sudo=False)
    by_id = {b.get("Id"): b for b in _parse_blocks(r.out)}
    out = []
    for u, n in zip(units, names):
        b = by_id.get(n, {})
        meta = CFG["services"].get(u, {})
        mem = b.get("MemoryCurrent", "")
        pid = int(b.get("MainPID") or 0)
        out.append(dict(
            unit=u, label=meta.get("label", u), group=meta.get("group", "other"), protected=meta.get("protected", False),
            description=b.get("Description", ""), load=b.get("LoadState"), active=b.get("ActiveState", "unknown"),
            sub=b.get("SubState", ""), enabled=b.get("UnitFileState", ""), pid=pid or None,
            memory=int(mem) if mem.isdigit() else None, since=b.get("ActiveEnterTimestamp", ""),
            restarts=int(b.get("NRestarts") or 0), result=b.get("Result", ""), timer=meta.get("timer", False),
            oneshot=meta.get("oneshot", False), next_run=b.get("NextElapseUSecRealtime", ""),
            last_run=b.get("LastTriggerUSec", ""),
            autostart="remember" if remember_enabled(u) else "always" if b.get("UnitFileState") == "enabled" else "never" if b.get("UnitFileState") == "disabled" else "other",
            wanted=remember_wanted(u) if remember_enabled(u) else None, can_remember=can_remember(u)))
    return out


@bp.get("")
def api_list():
    return jsonify(services=status_all())


@bp.get("/all")
def api_all():
    r = run(["systemctl", "list-units", "--type=service", "--all", "--no-legend", "--plain", "--no-pager"], sudo=False)
    rows = []
    for line in r.out.splitlines():
        p = line.split(None, 4)
        if len(p) >= 4:
            rows.append(dict(unit=p[0], load=p[1], active=p[2], sub=p[3], description=p[4] if len(p) > 4 else ""))
    return jsonify(units=rows)


@bp.get("/timers")
def api_timers():
    r = run(["systemctl", "list-timers", "--all", "--no-legend", "--plain", "--no-pager"], sudo=False)
    return jsonify(text=r.out)


@bp.post("/<unit>/autostart")
@admin_only
def api_autostart(unit):
    if unit not in CFG["services"] or not valid_unit(unit):
        return jsonify(error="Service is not in the managed list"), 404
    mode = str((request.get_json(silent=True) or {}).get("mode", ""))
    ok, msg = set_autostart(unit, mode)
    auth.audit("service.autostart", f"{unit} -> {mode}", ok)
    if not ok:
        return jsonify(error=msg or "Autostart could not be changed"), 400
    return jsonify(ok=True, status=status_all([unit])[0])


@bp.post("/<unit>/<action>")
@admin_only
def api_action(unit, action):
    if unit not in CFG["services"] or not valid_unit(unit):
        return jsonify(error="Service is not in the managed list"), 404
    if action not in ("start", "stop", "restart", "reload", "enable", "disable"):
        return jsonify(error="Unknown action"), 400
    meta = CFG["services"][unit]
    if meta.get("protected") and action in ("stop", "disable"):
        return jsonify(error=f"{unit} is protected: stop or disable would endanger access"), 400
    r = run(["systemctl", action, unit_name(unit)], timeout=90)
    auth.audit(f"service.{action}", unit, r.ok)
    st = status_all([unit])[0]
    return jsonify(ok=r.ok, output=r.text, status=st), (200 if r.ok else 500)


RESTART_GRACE = 90          # seconds a unit that was running may be down (restart, package upgrade) before it counts as critical
_up_seen, _down_since = {}, {}


def checks():
    res = []
    now = time.time()
    for s in status_all():
        label = s["label"]
        if s["load"] == "not-found":
            res.append(dict(id=f"svc.{s['unit']}", group="Services", name=label, status="unknown", message="Unit not found"))
            continue
        if s["active"] == "active":
            _up_seen[s["unit"]] = now
            _down_since.pop(s["unit"], None)
        elif s["active"] != "failed" and s["unit"] in _up_seen:
            _down_since.setdefault(s["unit"], now)
        if s["active"] == "active" or (s["oneshot"] and s["active"] in ("active", "inactive") and s["result"] == "success"):
            msg = "running" if s["active"] == "active" else "executed"
            st = "warn" if s["restarts"] > 3 else "ok"
            if st == "warn":
                msg += f", {s['restarts']} restarts"
        elif s["active"] == "failed":
            st, msg = "crit", "failed"
        else:
            st = "crit" if s["enabled"] == "enabled" or (s["autostart"] == "remember" and s["wanted"]) else "info"
            msg = f"{s['active']}/{s['sub']}"
            down = _down_since.get(s["unit"])
            if st == "crit" and down is not None and now - down < RESTART_GRACE:
                st, msg = "warn", f"restarting ({msg})"
        res.append(dict(id=f"svc.{s['unit']}", group="Services", name=label, status=st, message=msg))
    return res
