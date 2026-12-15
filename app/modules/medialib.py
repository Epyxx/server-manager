import json
import os
import subprocess
import threading
import time
from concurrent.futures import ThreadPoolExecutor

from flask import Blueprint, jsonify, request

from .. import auth, store
from ..auth import admin_only
from ..config import CFG
from ..util import ENV, IS_ROOT, safe_join, which_nice

bp = Blueprint("medialib", __name__, url_prefix="/api/medialib")

VIDEO_EXT = {".mkv", ".mp4", ".avi", ".m4v", ".mov", ".ts", ".m2ts", ".wmv", ".mpg", ".mpeg", ".webm", ".flv"}
CONV_CONTAINERS = ("mkv", "mp4", "m4v", "avi", "mov", "mpg", "mpeg")
OLD_CODECS = ("h264", "mpeg4", "mpeg2video", "mpeg1video", "msmpeg4v1", "msmpeg4v2", "msmpeg4v3", "vc1", "wmv1", "wmv2", "wmv3")
_IN = lambda t: ",".join("'" + x + "'" for x in t)
RES_ORDER = ["2160p", "1440p", "1080p", "720p", "576p", "480p", "SD"]
CODEC_LABEL = {"h264": "x264 (H.264)", "hevc": "x265 (HEVC)", "av1": "AV1", "mpeg4": "MPEG-4 (XviD/DivX)", "mpeg2video": "MPEG-2",
               "vc1": "VC-1", "vp9": "VP9", "msmpeg4v3": "MS-MPEG4", "wmv3": "WMV", "mpeg1video": "MPEG-1"}
_lock = threading.Lock()
STATE = dict(running=False, cancel=False, total=0, done=0, errors=0, started=None, finished=None, current="", phase="", removed=0,
             new=0, mode="")

store.conn().executescript("""
CREATE TABLE IF NOT EXISTS medialib(
  path TEXT PRIMARY KEY, size INTEGER, mtime INTEGER, ok INTEGER, error TEXT, container TEXT, vcodec TEXT,
  width INTEGER, height INTEGER, res TEXT, pix_fmt TEXT, hdr INTEGER, duration REAL, bitrate INTEGER,
  audio INTEGER, subs INTEGER, langs TEXT, top1 TEXT, top2 TEXT, top3 TEXT, scanned INTEGER);
CREATE INDEX IF NOT EXISTS ix_ml_res ON medialib(res);
CREATE INDEX IF NOT EXISTS ix_ml_codec ON medialib(vcodec);
CREATE INDEX IF NOT EXISTS ix_ml_top ON medialib(top1, top2, top3);
""")


def root():
    return os.path.realpath(CFG["paths"]["media"])


def backup_dir():
    return CFG.get("media_convert", {}).get("backup_dir", os.path.join(CFG["paths"]["media"], "_Backup_Original"))


def res_class(w, h):
    if w >= 3400 or h >= 2000:
        return "2160p"
    if w >= 2400 or h >= 1300:
        return "1440p"
    if w >= 1700 or h >= 900:
        return "1080p"
    if w >= 1100 or h >= 650:
        return "720p"
    if h >= 540:
        return "576p"
    if h >= 400 or w >= 640:
        return "480p"
    return "SD"


def codec_label(c):
    return CODEC_LABEL.get(c, (c or "unknown"))


def probe_file(abs_path):
    cmd = (which_nice() + ["ffprobe", "-v", "error", "-print_format", "json", "-show_streams", "-show_format", abs_path])
    r = subprocess.run(cmd, capture_output=True, timeout=60, env=ENV)
    if r.returncode != 0:
        raise RuntimeError((r.stderr.decode("utf-8", "replace").strip() or "ffprobe failed")[:200])
    d = json.loads(r.stdout.decode("utf-8", "replace"))
    streams = d.get("streams", [])
    vids = [s for s in streams if s.get("codec_type") == "video" and not s.get("disposition", {}).get("attached_pic")]
    if not vids:
        raise RuntimeError("no video track")
    v = vids[0]
    fmt = d.get("format", {})
    dur = float(fmt.get("duration") or v.get("duration") or 0)
    size = int(fmt.get("size") or 0)
    br = int(fmt.get("bit_rate") or (size * 8 / dur if dur else 0))
    w, h = int(v.get("width", 0)), int(v.get("height", 0))
    langs = sorted({(s.get("tags") or {}).get("language", "und") for s in streams if s.get("codec_type") == "audio"})
    return dict(vcodec=v.get("codec_name") or "?", width=w, height=h, res=res_class(w, h), pix_fmt=v.get("pix_fmt", ""),
                hdr=1 if v.get("color_transfer") in ("smpte2084", "arib-std-b67") else 0, duration=dur, bitrate=br,
                audio=sum(1 for s in streams if s.get("codec_type") == "audio"),
                subs=sum(1 for s in streams if s.get("codec_type") == "subtitle"), langs=",".join(langs))


def _row(rel, st, info=None, error=None):
    parts = rel.split(os.sep)[:-1]
    t = (parts + ["", "", ""])[:3]
    i = info or {}
    return (rel, st.st_size, int(st.st_mtime), 0 if error else 1, error, os.path.splitext(rel)[1].lower().lstrip("."),
            i.get("vcodec"), i.get("width"), i.get("height"), i.get("res"), i.get("pix_fmt"), i.get("hdr"), i.get("duration"),
            i.get("bitrate"), i.get("audio"), i.get("subs"), i.get("langs"), t[0], t[1], t[2], int(time.time()))


def upsert_file(rel):
    ab = os.path.join(root(), rel)
    st = os.stat(ab)
    try:
        row = _row(rel, st, probe_file(ab))
    except Exception as e:
        row = _row(rel, st, error=str(e))
    _write([row])


def delete_file(rel):
    store.execute("DELETE FROM medialib WHERE path=?", (rel,))


def _write(rows):
    with store._lock:
        c = store.conn()
        c.executemany("INSERT OR REPLACE INTO medialib VALUES(" + ",".join("?" * 21) + ")", rows)
        c.commit()


def _walk(base, skip):
    stack = [base]
    while stack:
        d = stack.pop()
        try:
            it = list(os.scandir(d))
        except OSError:
            continue
        for e in it:
            if e.name.startswith("."):
                continue
            try:
                if e.is_dir(follow_symlinks=False):
                    if os.path.realpath(e.path) not in skip:
                        stack.append(e.path)
                elif e.is_file() and os.path.splitext(e.name)[1].lower() in VIDEO_EXT and not e.name.endswith(".part"):
                    yield e.path
            except OSError:
                continue


def _scan(full):
    base = root()
    skip = {os.path.realpath(backup_dir())}
    STATE.update(phase="Finding files", total=0, done=0, errors=0, new=0, removed=0, current="")
    existing = {r["path"]: (r["size"], r["mtime"]) for r in store.query("SELECT path,size,mtime FROM medialib")}
    todo, seen = [], set()
    for ab in _walk(base, skip):
        rel = os.path.relpath(ab, base)
        seen.add(rel)
        try:
            st = os.stat(ab)
        except OSError:
            continue
        if full or existing.get(rel) != (st.st_size, int(st.st_mtime)):
            todo.append((rel, ab, st))
        if STATE["cancel"]:
            return
    STATE.update(total=len(todo), phase="Analysing files")
    with ThreadPoolExecutor(max_workers=3) as ex:
        for i in range(0, len(todo), 60):
            if STATE["cancel"]:
                break
            chunk = todo[i:i + 60]

            def job(t):
                rel, ab, st = t
                try:
                    return _row(rel, st, probe_file(ab))
                except Exception as e:
                    return _row(rel, st, error=str(e)[:200])
            rows = list(ex.map(job, chunk))
            _write(rows)
            STATE["done"] += len(rows)
            STATE["errors"] += sum(1 for r in rows if r[3] == 0)
            STATE["current"] = chunk[-1][0]
    if not STATE["cancel"]:
        gone = [p for p in existing if p not in seen]
        for j in range(0, len(gone), 500):
            with store._lock:
                c = store.conn()
                c.executemany("DELETE FROM medialib WHERE path=?", [(p,) for p in gone[j:j + 500]])
                c.commit()
        STATE["removed"] = len(gone)
        STATE["new"] = len(todo)
        store.kv_set("medialib_last_scan", int(time.time()))


def start_scan(full=False):
    with _lock:
        if STATE["running"]:
            return False
        STATE.update(running=True, cancel=False, started=time.time(), finished=None, mode="voll" if full else "inkrementell")

    def run():
        try:
            _scan(full)
        except Exception as e:
            STATE["phase"] = f"Error: {e}"
        finally:
            STATE.update(running=False, finished=time.time(), current="")
    threading.Thread(target=run, name="medialib-scan", daemon=True).start()
    return True


def _where(args, prefix_only=False):
    cond, par = ["ok=1"], []
    path = (args.get("path") or "").strip("/")
    if path:
        cond.append("(path LIKE ? ESCAPE '\\')")
        par.append(path.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "/%")
    if prefix_only:
        return " AND ".join(cond), par
    if args.get("res"):
        cond.append("res=?")
        par.append(args["res"])
    if args.get("codec"):
        cond.append("vcodec=?")
        par.append(args["codec"])
    if args.get("container"):
        cond.append("container=?")
        par.append(args["container"].lower())
    if args.get("q"):
        cond.append("path LIKE ? ESCAPE '\\'")
        par.append("%" + args["q"].replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%")
    if args.get("hdr") in ("0", "1"):
        cond.append("hdr=?")
        par.append(int(args["hdr"]))
    return " AND ".join(cond), par


def convertible_cond(mode):
    if mode == "scale":
        return f"container IN ({_IN(CONV_CONTAINERS)}) AND hdr=0 AND res='1080p'"
    if mode == "codec":
        return f"container IN ({_IN(CONV_CONTAINERS)}) AND hdr=0 AND vcodec IN ({_IN(OLD_CODECS)})"
    raise ValueError("Unknown mode")


def _actual_ratio(mode):
    a = store.kv_get("convert_actual", {}).get(mode)
    if a and a.get("n", 0) >= 3 and a.get("old"):
        return max(0.0, 1 - a["new"] / a["old"]), a["n"]
    return None, 0


def ratio_for(mode, vcodec):
    m, _ = _actual_ratio(mode)
    if m is not None:
        return m
    if mode == "codec":
        return 0.40 if vcodec == "h264" else 0.50
    return 0.62 if vcodec == "h264" else 0.65 if vcodec in OLD_CODECS else 0.35


def savings_estimate(mode, where, par):
    measured, n = _actual_ratio(mode)
    rows = store.query(f"SELECT vcodec, COUNT(*) f, SUM(size) s, SUM(duration) d FROM medialib WHERE {where} AND {convertible_cond(mode)} "
                       f"GROUP BY vcodec", par)
    files = sum(r["f"] for r in rows)
    size = sum(r["s"] or 0 for r in rows)
    dur = sum(r["d"] or 0 for r in rows)
    est = sum((r["s"] or 0) * ratio_for(mode, r["vcodec"]) for r in rows)
    return dict(files=files, size=size, duration=dur, est_saving=int(est), measured=measured is not None, samples=n)


@bp.get("/stats")
def api_stats():
    where, par = _where(request.args, prefix_only=True)
    q = lambda sql, extra=(): store.query(sql, list(par) + list(extra))
    tot = q(f"SELECT COUNT(*) f, COALESCE(SUM(size),0) s, COALESCE(SUM(duration),0) d FROM medialib WHERE {where}")[0]
    bad = store.query("SELECT COUNT(*) c FROM medialib WHERE ok=0")[0]["c"]
    by_res = {r["res"]: r for r in q(f"SELECT res, COUNT(*) files, SUM(size) size, SUM(duration) duration, AVG(bitrate) bitrate FROM medialib WHERE {where} GROUP BY res")}
    by_codec = q(f"SELECT vcodec key, COUNT(*) files, SUM(size) size, SUM(duration) duration, AVG(bitrate) bitrate FROM medialib WHERE {where} GROUP BY vcodec ORDER BY size DESC")
    by_cont = q(f"SELECT container key, COUNT(*) files, SUM(size) size, SUM(duration) duration FROM medialib WHERE {where} GROUP BY container ORDER BY size DESC")
    matrix = q(f"SELECT res, vcodec, COUNT(*) files, SUM(size) size FROM medialib WHERE {where} GROUP BY res, vcodec")
    by_dir = q(f"""SELECT top1||'/'||top2 key, COUNT(*) files, SUM(size) size, SUM(duration) duration,
                   SUM(CASE WHEN vcodec='hevc' THEN 1 ELSE 0 END) hevc, SUM(CASE WHEN vcodec='h264' THEN 1 ELSE 0 END) h264,
                   SUM(CASE WHEN res='1080p' THEN 1 ELSE 0 END) r1080, SUM(CASE WHEN res='720p' THEN 1 ELSE 0 END) r720
                   FROM medialib WHERE {where} GROUP BY top1, top2 ORDER BY size DESC LIMIT 40""")
    titles = q(f"""SELECT top1||'/'||top2||'/'||top3 key, COUNT(*) files, SUM(size) size, SUM(duration) duration,
                   SUM(CASE WHEN vcodec='hevc' THEN 1 ELSE 0 END) hevc, SUM(CASE WHEN vcodec='h264' THEN 1 ELSE 0 END) h264,
                   SUM(CASE WHEN res='1080p' THEN 1 ELSE 0 END) r1080, SUM(CASE WHEN res='720p' THEN 1 ELSE 0 END) r720
                   FROM medialib WHERE {where} AND top3!='' GROUP BY top1, top2, top3 ORDER BY size DESC LIMIT 25""")
    cols = "path, size, duration, res, vcodec, bitrate, width, height"
    biggest = q(f"SELECT {cols} FROM medialib WHERE {where} ORDER BY size DESC LIMIT 15")
    longest = q(f"SELECT {cols} FROM medialib WHERE {where} ORDER BY duration DESC LIMIT 10")
    hungry = q(f"SELECT {cols} FROM medialib WHERE {where} AND duration>600 ORDER BY bitrate DESC LIMIT 10")
    extras = q(f"""SELECT SUM(CASE WHEN audio>1 THEN 1 ELSE 0 END) multi_audio, SUM(CASE WHEN subs>0 THEN 1 ELSE 0 END) with_subs,
                   SUM(hdr) hdr, SUM(CASE WHEN pix_fmt LIKE '%10%' THEN 1 ELSE 0 END) ten_bit,
                   SUM(CASE WHEN container!='mkv' THEN 1 ELSE 0 END) non_mkv,
                   SUM(CASE WHEN container NOT IN ({_IN(CONV_CONTAINERS)}) THEN 1 ELSE 0 END) no_convert FROM medialib WHERE {where}""")[0]
    dur_hist = q(f"""SELECT CASE WHEN duration<1500 THEN 'up to 25 min' WHEN duration<3600 THEN '25–60 min' WHEN duration<5400 THEN '60–90 min'
                     WHEN duration<7200 THEN '90–120 min' ELSE 'over 2 h' END key, COUNT(*) files FROM medialib WHERE {where} GROUP BY key""")
    potential = {m: savings_estimate(m, where, par) for m in ("scale", "codec")}
    other = savings_estimate("codec", where + " AND res!='1080p'", par)
    potential["both"] = dict(files=potential["scale"]["files"] + other["files"], size=potential["scale"]["size"] + other["size"],
                             duration=potential["scale"]["duration"] + other["duration"],
                             est_saving=potential["scale"]["est_saving"] + other["est_saving"])
    return jsonify(
        totals=dict(files=tot["f"], size=tot["s"], duration=tot["d"], bitrate=int(tot["s"] * 8 / tot["d"]) if tot["d"] else 0, unreadable=bad),
        by_res=[dict(key=k, **(by_res.get(k) or {})) for k in RES_ORDER if k in by_res],
        by_codec=[dict(r, label=codec_label(r["key"])) for r in by_codec], by_container=by_cont,
        matrix=matrix, by_dir=by_dir, titles=titles, biggest=biggest, longest=longest, hungry=hungry, extras=extras,
        duration_hist=dur_hist, potential=potential, scan=_scan_status(), backup_dir=backup_dir(), prefix=request.args.get("path", ""))


def _scan_status():
    last = store.kv_get("medialib_last_scan")
    n = store.query("SELECT COUNT(*) c FROM medialib")[0]["c"]
    return dict(**{k: STATE[k] for k in STATE}, last_scan=last, rows=n)


@bp.get("/scan")
def api_scan_status():
    return jsonify(_scan_status())


@bp.post("/scan")
@admin_only
def api_scan_start():
    full = bool((request.get_json(silent=True) or {}).get("full"))
    ok = start_scan(full)
    auth.audit("medialib.scan", "voll" if full else "inkrementell", ok)
    return jsonify(started=ok, status=_scan_status())


@bp.post("/scan/cancel")
@admin_only
def api_scan_cancel():
    STATE["cancel"] = True
    return jsonify(ok=True)


@bp.get("/files")
def api_files():
    where, par = _where(request.args)
    sort = {"size": "size", "duration": "duration", "name": "path", "bitrate": "bitrate", "res": "height", "codec": "vcodec"}.get(
        request.args.get("sort", "size"), "size")
    order = "ASC" if request.args.get("dir") == "asc" else "DESC"
    try:
        limit = max(1, min(int(request.args.get("limit", 100)), 500))
        offset = max(0, int(request.args.get("offset", 0)))
    except ValueError:
        return jsonify(error="Invalid page number"), 400
    conv = request.args.get("convertible")
    if conv in ("scale", "codec"):
        where += " AND " + convertible_cond(conv)
    total = store.query(f"SELECT COUNT(*) c, COALESCE(SUM(size),0) s, COALESCE(SUM(duration),0) d FROM medialib WHERE {where}", par)[0]
    rows = store.query(f"SELECT path,size,duration,res,vcodec,width,height,bitrate,audio,subs,langs,container,hdr,pix_fmt FROM medialib "
                       f"WHERE {where} ORDER BY {sort} {order}, path LIMIT ? OFFSET ?", par + [limit, offset])
    for r in rows:
        r["codec_label"] = codec_label(r["vcodec"])
        ok = r["container"] in CONV_CONTAINERS and not r["hdr"]
        r["can_scale"] = ok and r["res"] == "1080p"
        r["can_codec"] = ok and r["vcodec"] in OLD_CODECS
    return jsonify(total=total["c"], size=total["s"], duration=total["d"], files=rows)


@bp.get("/filters")
def api_filters():
    return jsonify(
        res=[r["res"] for r in store.query("SELECT DISTINCT res FROM medialib WHERE ok=1 AND res IS NOT NULL")],
        codecs=[dict(key=r["vcodec"], label=codec_label(r["vcodec"])) for r in store.query("SELECT DISTINCT vcodec FROM medialib WHERE ok=1")],
        containers=[r["container"] for r in store.query("SELECT DISTINCT container FROM medialib WHERE ok=1")],
        dirs=[r["d"] for r in store.query("SELECT DISTINCT top1||'/'||top2 d FROM medialib WHERE ok=1 AND top1!='' ORDER BY d")],
        res_order=RES_ORDER)


def checks():
    return []
