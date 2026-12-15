import json
import os
import re
import threading
import time
import urllib.request

import psutil
from flask import Blueprint, jsonify, request

from .. import auth
from ..auth import admin_only
from ..config import CFG
from ..util import cached, listdir, read_text, run, safe_join, stat_path, tail_lines, level
from . import screenutil

bp = Blueprint("media", __name__, url_prefix="/api/media")
ROOT = lambda: CFG["paths"]["media"]
JD = lambda *a: os.path.join(CFG["paths"]["jdownloader"], *a)

_async = {}
_alock = threading.Lock()


def async_value(key, fn, ttl=3600):
    with _alock:
        e = _async.get(key)
        fresh = e and e.get("done") and time.time() - e["ts"] < ttl
        if not (e and (e.get("running") or fresh)):
            _async[key] = dict(running=True, ts=e["ts"] if e else 0, value=e["value"] if e else None, done=bool(e and e.get("done")))

            def work():
                try:
                    v = fn()
                except Exception:
                    v = None
                with _alock:
                    _async[key] = dict(running=False, done=True, ts=time.time(), value=v)
            threading.Thread(target=work, daemon=True).start()
        return _async[key]["value"]


def _du(path):
    r = run(["du", "-sb", path], timeout=600)
    return int(r.out.split()[0]) if r.ok and r.out.strip() else None


def jd_proc():
    return screenutil.find_proc(["JDownloader.jar"], exe="java")


def jd_logs_dir():
    base = JD("logs")
    dirs = [d for d in listdir(base) if os.path.isdir(os.path.join(base, d))]
    dirs.sort(key=lambda d: os.path.getmtime(os.path.join(base, d)) if os.path.exists(os.path.join(base, d)) else 0)
    return os.path.join(base, dirs[-1]) if dirs else None


def jd_download_dir():
    try:
        m = re.search(r'"defaultdownloadfolder"\s*:\s*"([^"]+)"', read_text(JD("cfg", "org.jdownloader.settings.GeneralSettings.json")))
        return m.group(1) if m else os.path.join(ROOT(), "_Eingang")
    except Exception:
        return os.path.join(ROOT(), "_Eingang")


def list_dir(path, limit=300):
    rows = []
    for f in listdir(path)[:5000]:
        full = os.path.join(path, f)
        try:
            st = os.stat(full)
        except OSError:
            continue
        rows.append(dict(name=f, dir=os.path.isdir(full), size=None if os.path.isdir(full) else st.st_size, mtime=int(st.st_mtime)))
    rows.sort(key=lambda r: -r["mtime"])
    return rows[:limit]


@bp.get("/jdownloader")
def api_jd():
    p = jd_proc()
    dl = jd_download_dir()
    files = list_dir(dl, 100)
    partial = [f for f in files if f["name"].endswith((".part", ".jdeatingcache", ".jd"))]
    ver = None
    try:
        bj = json.loads(read_text(JD("build.json")))
        ver = bj.get("buildDate")
    except Exception:
        pass
    ld = jd_logs_dir()
    return jsonify(running=bool(p), process=screenutil.proc_info(p), build=ver, download_dir=dl, files=files, partial=len(partial),
                   inbox_size=async_value(("du", dl), lambda: _du(dl), 600),
                   log_dir=os.path.basename(ld) if ld else None,
                   log_files=sorted(f for f in listdir(ld) if ".log" in f and not f.endswith(".lck")) if ld else [])


@bp.get("/jdownloader/log")
@admin_only
def api_jd_log():
    ld = jd_logs_dir()
    name = request.args.get("file", "")
    if not ld:
        return jsonify(lines=[])
    if name:
        try:
            path = safe_join(ld, name)
        except ValueError:
            return jsonify(error="Invalid path"), 400
        return jsonify(lines=tail_lines(path, int(request.args.get("lines", 300)), request.args.get("grep") or None))
    from .logs import read_source
    lines, _ = read_source("unit:jdownloader", int(request.args.get("lines", 300)), request.args.get("grep") or None)
    return jsonify(lines=lines)


def _jf_key():
    from .. import secrets_store
    return secrets_store.get("jellyfin_api_key") or CFG["jellyfin"].get("api_key", "")


def _jf(path, method="GET", timeout=6):
    key = _jf_key()
    req = urllib.request.Request(CFG["jellyfin"]["url"] + path, method=method,
                                 headers={"Authorization": f'MediaBrowser Token="{key}"'} if key else {})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        body = r.read()
        return json.loads(body) if body[:1] in (b"{", b"[") else body.decode(errors="replace")


@cached(15)
def jellyfin_info():
    out = dict(api_key=bool(_jf_key()))
    try:
        pub = _jf("/System/Info/Public")
        out.update(up=True, version=pub.get("Version"), name=pub.get("ServerName"))
        out["health"] = _jf("/health")
    except Exception as e:
        return {**out, "up": False, "error": f"{type(e).__name__}: {e}"}
    if out["api_key"]:
        try:
            sess = _jf("/Sessions?ActiveWithinSeconds=120")
            out["sessions"] = [dict(user=s.get("UserName"), client=s.get("Client"), device=s.get("DeviceName"),
                                    playing=(s.get("NowPlayingItem") or {}).get("Name"),
                                    transcoding=bool(s.get("TranscodingInfo"))) for s in sess if s.get("NowPlayingItem")]
            out["counts"] = _jf("/Items/Counts")
            tasks = _jf("/ScheduledTasks?isHidden=false")
            out["tasks"] = [dict(name=t["Name"], state=t["State"], last=(t.get("LastExecutionResult") or {}).get("Status"),
                                 end=(t.get("LastExecutionResult") or {}).get("EndTimeUtc")) for t in tasks][:15]
        except Exception as e:
            out["api_error"] = f"{type(e).__name__}: {e}"
    return out


def jellyfin_extra():
    dri = os.path.exists("/dev/dri/renderD128")
    r = run(["systemctl", "show", CFG["jellyfin"]["service"], "-p", "ActiveState,MainPID,MemoryCurrent"], sudo=False)
    sv = dict(l.split("=", 1) for l in r.out.splitlines() if "=" in l)
    return dict(hw_device=dri, service=sv.get("ActiveState"), memory=int(sv["MemoryCurrent"]) if sv.get("MemoryCurrent", "").isdigit() else None)


@bp.get("/jellyfin")
def api_jellyfin():
    from . import docker
    related = []
    try:
        related = [dict(name=c["name"], state=c["state"], health=c["health"]) for c in docker.inspect_all()
                   if re.search(r"jelly|seerr|tautulli|plex|sonarr|radarr", c["name"], re.I)]
    except Exception:
        pass
    log_files = []
    for f in sorted(listdir("/var/log/jellyfin"), reverse=True)[:12]:
        log_files.append(f)
    return jsonify(info=jellyfin_info(), extra=jellyfin_extra(), related=related, log_files=log_files,
                   metadata_size=async_value(("du", "/var/lib/jellyfin"), lambda: _du("/var/lib/jellyfin"), 3600))


@bp.get("/jellyfin/log")
@admin_only
def api_jf_log():
    name = request.args.get("file", "")
    if not name:
        files = [f for f in listdir("/var/log/jellyfin") if f.startswith("jellyfin") and f.endswith(".log")]
        if not files:
            return jsonify(lines=[])
        name = sorted(files)[-1]
    try:
        path = safe_join("/var/log/jellyfin", name)
    except ValueError:
        return jsonify(error="Invalid path"), 400
    return jsonify(file=name, lines=tail_lines(path, int(request.args.get("lines", 300)), request.args.get("grep") or None))


@bp.post("/jellyfin/scan")
@admin_only
def api_jf_scan():
    if not _jf_key():
        return jsonify(error="No Jellyfin API key set (Settings → Credentials)"), 400
    try:
        _jf("/Library/Refresh", method="POST")
    except Exception as e:
        return jsonify(error=str(e)), 500
    auth.audit("jellyfin.scan", "")
    return jsonify(ok=True)


def _top_dirs():
    rows = []
    names = CFG["media_dirs"] or sorted(n for n in listdir(ROOT()) if not n.startswith(".") and os.path.isdir(os.path.join(ROOT(), n)))
    for d in names:
        full = os.path.join(ROOT(), d)
        if not os.path.isdir(full):
            continue
        rows.append(dict(name=d, items=len(listdir(full)), size=async_value(("du", full), lambda f=full: _du(f), 3600)))
    return rows


@bp.get("/library")
def api_library():
    if not os.path.isdir(ROOT()):
        return jsonify(error=f"Media folder {ROOT()} not found, adjust the path under Settings → Paths & values"), 404
    du = psutil.disk_usage(ROOT())
    return jsonify(root=ROOT(), dirs=_top_dirs(), disk=dict(total=du.total, used=du.used, free=du.free, percent=du.percent))


@bp.get("/browse")
def api_browse():
    rel = request.args.get("path", "")
    try:
        full = safe_join(ROOT(), rel)
    except ValueError:
        return jsonify(error="Path not allowed"), 400
    if not os.path.isdir(full):
        return jsonify(error="Not a directory"), 404
    rows = list_dir(full, 1000)
    rows.sort(key=lambda r: (not r["dir"], r["name"].lower()))
    return jsonify(path=os.path.relpath(full, ROOT()) if full != os.path.realpath(ROOT()) else "", entries=rows)


@bp.get("/recent")
def api_recent():
    def calc():
        r = run(["find", ROOT(), "-type", "f", "-mtime", "-7", "-printf", "%T@\t%s\t%P\n"], timeout=300)
        rows = []
        for l in r.out.splitlines():
            p = l.split("\t", 2)
            if len(p) == 3:
                rows.append(dict(mtime=int(float(p[0])), size=int(p[1]), path=p[2]))
        rows.sort(key=lambda x: -x["mtime"])
        return rows[:100]
    v = async_value(("recent",), calc, 900)
    return jsonify(files=v, computing=v is None)


def _inside(rel):
    full = safe_join(ROOT(), rel)
    if full == os.path.realpath(ROOT()):
        raise ValueError("The root directory is protected")
    if os.path.relpath(full, ROOT()).split(os.sep)[0] in ("", "."):
        raise ValueError("Invalid path")
    return full


@bp.post("/fs/<action>")
@admin_only
def api_fs(action):
    d = request.get_json(silent=True) or {}
    try:
        if action == "mkdir":
            full = _inside(d.get("path", ""))
            r = run(["mkdir", "-p", "--", full])
        elif action == "move":
            src, dst = _inside(d.get("src", "")), _inside(d.get("dst", ""))
            if os.path.exists(dst):
                return jsonify(error="Target already exists"), 409
            r = run(["mv", "-n", "--", src, dst], timeout=3600)
        elif action == "delete":
            full = _inside(d.get("path", ""))
            if d.get("confirm") != os.path.basename(full):
                return jsonify(error="Confirmation does not match the name"), 400
            if len(os.path.relpath(full, ROOT()).split(os.sep)) < 2:
                return jsonify(error="Main library folders cannot be deleted here"), 400
            r = run(["rm", "-rf", "--", full], timeout=3600)
        else:
            return jsonify(error="Unknown action"), 400
    except ValueError as e:
        return jsonify(error=str(e)), 400
    with _alock:
        _async.clear()
    auth.audit(f"media.fs.{action}", json.dumps({k: v for k, v in d.items() if k != "confirm"}), r.ok)
    return jsonify(ok=r.ok, output=r.text), (200 if r.ok else 500)


def checks():
    res = []
    p = jd_proc()
    res.append(dict(id="media.jd", group="Media", name="jDownloader", status="ok" if p else "crit",
                    message="running" if p else "Process not found"))
    ji = jellyfin_info()
    if ji["up"]:
        healthy = str(ji.get("health", "")).strip() == "Healthy"
        res.append(dict(id="media.jellyfin", group="Media", name="Jellyfin", status="ok" if healthy else "warn",
                        message=f"v{ji.get('version')} – {ji.get('health')}" + (f", {len(ji.get('sessions', []))} active streams" if "sessions" in ji else "")))
    else:
        res.append(dict(id="media.jellyfin", group="Media", name="Jellyfin", status="crit", message=ji.get("error", "not reachable")))
    try:
        du = psutil.disk_usage(ROOT())
        t = CFG["thresholds"]
        res.append(dict(id="media.space", group="Media", name="Media library storage",
                        status=level(du.percent, t["disk_warn"], t["disk_crit"]),
                        message=f"{du.percent:.0f}% used, {du.free / 1024 ** 3:.0f} GiB free"))
    except OSError:
        pass
    return res
