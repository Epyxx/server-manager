import json
import os
import re
import socket
import struct
import time
from datetime import datetime, timedelta

from flask import Blueprint, jsonify, request

from .. import auth
from ..auth import admin_only
from ..config import CFG
from ..util import cached, listdir, read_text, run, safe_join, stat_path, tail_lines, file_size
from . import jobs, screenutil

bp = Blueprint("minecraft", __name__, url_prefix="/api/minecraft")
M = lambda: CFG["minecraft"]
P = lambda *a: os.path.join(M()["dir"], *a)
NAME_RE = re.compile(r"^[A-Za-z0-9_.]{2,32}$")


def _varint(n):
    out = b""
    while True:
        b = n & 0x7F
        n >>= 7
        out += bytes([b | (0x80 if n else 0)])
        if not n:
            return out


def _read_varint(sock):
    num = 0
    for i in range(5):
        b = sock.recv(1)
        if not b:
            raise ConnectionError("Connection closed")
        num |= (b[0] & 0x7F) << (7 * i)
        if not b[0] & 0x80:
            return num
    raise ValueError("VarInt too long")


def _flatten(d):
    if d is None:
        return ""
    if isinstance(d, str):
        return d
    if isinstance(d, list):
        return "".join(_flatten(x) for x in d)
    return str(d.get("text", "")) + "".join(_flatten(x) for x in d.get("extra", []))


def ping(host="127.0.0.1", port=None, timeout=4):
    port = port or M()["port"]
    t0 = time.time()
    try:
        s = socket.create_connection((host, port), timeout=timeout)
        s.settimeout(timeout)
        hs = b"\x00" + _varint(767) + _varint(len(host)) + host.encode() + struct.pack(">H", port) + _varint(1)
        s.sendall(_varint(len(hs)) + hs + b"\x01\x00")
        _read_varint(s)
        _read_varint(s)
        n = _read_varint(s)
        data = b""
        while len(data) < n:
            chunk = s.recv(n - len(data))
            if not chunk:
                break
            data += chunk
        s.close()
        j = json.loads(data.decode("utf-8", "replace"))
        motd = re.sub(r"§.", "", _flatten(j.get("description")))
        pl = j.get("players", {})
        return dict(online=True, latency_ms=int((time.time() - t0) * 1000), version=j.get("version", {}).get("name"),
                    protocol=j.get("version", {}).get("protocol"), motd=motd, players_online=pl.get("online"),
                    players_max=pl.get("max"), sample=[x.get("name") for x in pl.get("sample", [])])
    except Exception as e:
        return dict(online=False, error=f"{type(e).__name__}: {e}")


def server_proc():
    return screenutil.find_proc(["paper.jar"], exe="java")


def _log_time(line):
    m = re.match(r"^\[(\d\d):(\d\d):(\d\d)", line)
    if not m:
        return None
    now = datetime.now()
    t = now.replace(hour=int(m.group(1)), minute=int(m.group(2)), second=int(m.group(3)), microsecond=0)
    if t > now:
        t = t - timedelta(days=1)
    return t.timestamp()


@cached(20)
def log_analysis():
    try:
        lines = tail_lines(P("logs", "latest.log"), 5000, window=15000)
    except Exception as e:
        return dict(error=str(e))
    now = time.time()
    online, lag10, errors1h, started, done = {}, 0, 0, None, None
    events = []
    for l in lines:
        ts = _log_time(l)
        if "Starting minecraft server version" in l:
            online.clear()
        if m := re.search(r"Done \(([\d.]+)s\)! For help", l):
            done = float(m.group(1))
        if m := re.search(r"\]: (\S+) joined the game", l):
            online[m.group(1)] = l[1:9]
            events.append(dict(time=l[1:9], player=m.group(1), event="joined"))
        elif m := re.search(r"\]: (\S+) left the game", l):
            online.pop(m.group(1), None)
            events.append(dict(time=l[1:9], player=m.group(1), event="left"))
        if ts and now - ts < 600 and "Can't keep up!" in l:
            lag10 += 1
        if ts and now - ts < 3600 and ("ERROR]" in l or "FATAL]" in l):
            errors1h += 1
    return dict(online=[dict(player=k, since=v) for k, v in online.items()], lag_warnings_10m=lag10, errors_1h=errors1h,
                startup_seconds=done, events=events[-20:])


@bp.get("/tps")
@admin_only
def api_tps():
    ok, out = screenutil.send_command(M()["user"], M()["screen"], "tps", P("logs", "latest.log"), wait=3)
    txt = "\n".join(out)
    m = re.search(r"([\d.]+)\s*,\s*\*?([\d.]+)\s*,\s*\*?([\d.]+)", re.sub(r"\x1b\[[0-9;]*m", "", txt))
    return jsonify(ok=ok, tps=[float(x) for x in m.groups()] if m else None, raw=out)


def backups():
    d = P("backup")
    rows = []
    for f in listdir(d):
        try:
            st = stat_path(os.path.join(d, f))
            rows.append(dict(name=f, size=st.st_size, mtime=int(st.st_mtime)))
        except Exception:
            pass
    return sorted(rows, key=lambda r: -r["mtime"])


def world_dirs():
    out = []
    for f in listdir(M()["dir"]):
        full = P(f)
        if os.path.isdir(full) and os.path.exists(os.path.join(full, "level.dat")):
            out.append(f)
    return out


@cached(900)
def _du(path):
    r = run(["du", "-sb", path], timeout=120)
    return int(r.out.split()[0]) if r.ok and r.out.strip() else None


@cached(900)
def world_sizes():
    return {w: _du(P(w)) for w in world_dirs()}


DIM_LABEL = {"overworld": "Overworld", "the_nether": "Nether", "the_end": "The End"}


def world_list():
    out = []
    sizes = world_sizes()
    for w in world_dirs():
        dims = []
        root = P(w, "dimensions")
        if os.path.isdir(root):
            for ns in sorted(listdir(root)):
                for d in sorted(listdir(os.path.join(root, ns))):
                    path = os.path.join(root, ns, d)
                    if os.path.isdir(path):
                        dims.append(dict(name=DIM_LABEL.get(d) or (d[:1].upper() + d[1:]), folder=f"{ns}:{d}", size=_du(path), sub=True))
        out.append(dict(name=w + (" (gesamt)" if dims else ""), size=sizes.get(w), sub=False))
        out.extend(dims)
    return out


def plugins():
    out = []
    for f in listdir(P("plugins")):
        if f.endswith(".jar"):
            try:
                out.append(dict(name=f, size=stat_path(P("plugins", f)).st_size))
            except Exception:
                out.append(dict(name=f))
    return out


def _json_names(fn):
    try:
        data = json.loads(read_text(P(fn)))
        return [x.get("name") or x.get("uuid") for x in data]
    except Exception:
        return []


def properties():
    keep = ("motd", "max-players", "difficulty", "gamemode", "view-distance", "simulation-distance", "white-list",
            "online-mode", "level-name", "server-port", "enable-rcon", "pvp", "allow-flight", "spawn-protection")
    out = {}
    try:
        for l in read_text(P("server.properties")).splitlines():
            if "=" in l and not l.startswith("#"):
                k, v = l.split("=", 1)
                if k in keep:
                    out[k] = re.sub(r"§.", "", v)
    except Exception:
        pass
    return out


def paper_version():
    for rel in (os.path.join(".paper", "version_history.json"), "version_history.json"):
        try:
            return read_text(P(rel)).strip()[:200]
        except Exception:
            continue
    return None


def backup_status():
    b = backups()
    worlds_b = [x for x in b if x["name"].startswith("worlds_")]
    age_h = (time.time() - worlds_b[0]["mtime"]) / 3600 if worlds_b else None
    return dict(newest=worlds_b[0] if worlds_b else None, age_hours=age_h, count=len(worlds_b),
                total_size=sum(x["size"] for x in b), max_age=M()["backup_max_age_hours"])


@bp.get("/overview")
def api_overview():
    p = server_proc()
    info = screenutil.proc_info(p)
    xmx = re.search(r"-Xmx(\d+)([GM])", info["cmdline"] if info else "")
    return jsonify(
        running=bool(p), process=info, xmx=int(xmx.group(1)) * (1024 ** 3 if xmx.group(2) == "G" else 1024 ** 2) if xmx else None,
        screen=screenutil.has_session(M()["user"], M()["screen"]), ping=ping(), log=log_analysis(), backup=backup_status(),
        backups=backups()[:30], worlds=world_list(), plugins=plugins(),
        properties=properties(), version=paper_version(), whitelist=_json_names("whitelist.json"), ops=_json_names("ops.json"),
        banned=_json_names("banned-players.json"),
        crash_reports=sorted(listdir(P("crash-reports")), reverse=True)[:10])


@bp.get("/crash/<name>")
@admin_only
def api_crash(name):
    try:
        path = safe_join(P("crash-reports"), name)
    except ValueError:
        return jsonify(error="Invalid path"), 400
    return jsonify(text=read_text(path, 200_000))


@bp.get("/log")
@admin_only
def api_log():
    return jsonify(lines=tail_lines(P("logs", "latest.log"), int(request.args.get("lines", 200)), request.args.get("grep") or None))


@bp.post("/command")
@admin_only
def api_command():
    cmd = str((request.get_json(silent=True) or {}).get("command", "")).strip().lstrip("/")
    ok, out = screenutil.send_command(M()["user"], M()["screen"], cmd, P("logs", "latest.log"), wait=2.5)
    auth.audit("minecraft.command", cmd, ok)
    return jsonify(ok=ok, output=out), (200 if ok else 400)


@bp.post("/player/<action>")
@admin_only
def api_player(action):
    d = request.get_json(silent=True) or {}
    name = str(d.get("name", ""))
    if not NAME_RE.match(name):
        return jsonify(error="Invalid player name"), 400
    cmds = {"whitelist_add": f"whitelist add {name}", "whitelist_remove": f"whitelist remove {name}", "kick": f"kick {name}",
            "ban": f"ban {name}", "pardon": f"pardon {name}"}
    if action not in cmds:
        return jsonify(error="Unknown action"), 400
    ok, out = screenutil.send_command(M()["user"], M()["screen"], cmds[action], P("logs", "latest.log"), wait=2)
    auth.audit(f"minecraft.player.{action}", name, ok)
    return jsonify(ok=ok, output=out)


@bp.post("/service/<action>")
@admin_only
def api_service(action):
    if action not in ("start", "stop", "restart", "backup"):
        return jsonify(error="Unknown action"), 400
    auth.audit(f"minecraft.service.{action}", "")
    titles = dict(start="Start Minecraft", stop="Stop Minecraft", restart="Restart Minecraft", backup="Minecraft backup")
    timeout = 3600 if action == "backup" else 400
    jid = jobs.start(titles[action], [M()["init_script"], action], timeout=timeout)
    return jsonify(job=jid)


def checks():
    res = []
    p = server_proc()
    if not p:
        return [dict(id="mc.proc", group="Minecraft", name="Server process", status="crit", message="not running")]
    up = int(time.time() - p.create_time())
    res.append(dict(id="mc.proc", group="Minecraft", name="Server process", status="ok", message=f"running for {up // 3600} h"))
    pg = ping()
    if pg["online"]:
        res.append(dict(id="mc.ping", group="Minecraft", name="Status-Ping", status="ok",
                        message=f"{pg['players_online']}/{pg['players_max']} Spieler, {pg['latency_ms']} ms, {pg['version']}"))
    else:
        res.append(dict(id="mc.ping", group="Minecraft", name="Status-Ping", status="warn" if up < 240 else "crit",
                        message=("still starting... " if up < 240 else "Process is running but not answering: ") + pg["error"]))
    la = log_analysis()
    if "error" not in la:
        res.append(dict(id="mc.lag", group="Minecraft", name="Server load",
                        status="warn" if la["lag_warnings_10m"] >= 3 else "ok",
                        message=f"{la['lag_warnings_10m']}× 'Can't keep up' in the last 10 min"))
    b = backup_status()
    if b["newest"]:
        age = b["age_hours"]
        res.append(dict(id="mc.backup", group="Minecraft", name="World backup",
                        status="crit" if age > b["max_age"] * 2 else "warn" if age > b["max_age"] else "ok",
                        message=f"last backup {age:.0f} h ago ({b['count']} available)"))
    else:
        res.append(dict(id="mc.backup", group="Minecraft", name="World backup", status="crit", message="no backup found"))
    return res
