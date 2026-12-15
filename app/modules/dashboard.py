import time

from flask import Blueprint, jsonify, request

from .. import health, store
from ..auth import admin_only
from . import system

bp = Blueprint("dashboard", __name__, url_prefix="/api/dashboard")


@bp.get("")
def api_dashboard():
    res = health.collect(force=request.args.get("refresh") == "1")
    ov = system.overview()
    return jsonify(health=res, system=dict(
        hostname=ov["hostname"], os=ov["os"], kernel=ov["kernel"], uptime=ov["uptime"], cpu=ov["cpu"], load=ov["load"],
        memory=ov["memory"], disks=ov["disks"], temps=ov["temps"], raid=ov["raid"]),
        events=health.recent_events(15))


@bp.get("/events")
def api_events():
    return jsonify(events=health.recent_events(int(request.args.get("limit", 100))))


@bp.get("/audit")
@admin_only
def api_audit():
    return jsonify(entries=store.query("SELECT * FROM audit ORDER BY id DESC LIMIT ?",
                                       (min(int(request.args.get("limit", 200)), 1000),)))


@bp.post("/mute")
@admin_only
def api_mute():
    from flask import request
    from .. import auth
    d = request.get_json(silent=True) or {}
    cid = str(d.get("id", ""))[:120]
    muted = set(store.kv_get("muted", []))
    (muted.add if d.get("muted") else muted.discard)(cid)
    store.kv_set("muted", sorted(muted))
    auth.audit("dashboard.mute", f"{cid}={bool(d.get('muted'))}")
    return jsonify(ok=True, health=health.collect(force=True))
