import collections
import importlib.util
import json
import os
import subprocess
import sys
import threading
import time
import uuid

from flask import Blueprint, jsonify, request

from .. import auth, store
from ..auth import admin_only
from ..config import BASE_DIR, CFG, DATA_DIR
from ..util import ENV, IS_ROOT, run, safe_join, tail_lines
from . import medialib

bp = Blueprint("mediaconvert", __name__, url_prefix="/api/medialib/convert")
CLI = os.path.join(BASE_DIR, "tools", "convert_720p.py")
PRESETS = ["ultrafast", "superfast", "veryfast", "faster", "fast", "medium", "slow", "slower"]
_lock = threading.Lock()
RUN = dict(state="idle")
LOG = collections.deque(maxlen=300)
CONV_DIR = os.path.join(DATA_DIR, "convert")


def _ev_path(run_id):
    return os.path.join(CONV_DIR, f"run-{run_id}.events")


def _err_path(run_id):
    return os.path.join(CONV_DIR, f"run-{run_id}.err")


def _meta_save(meta):
    store.kv_set("convert_active", meta)


def _alive(meta):
    if meta.get("method") == "systemd":
        r = run(["systemctl", "is-active", meta["unit"]], sudo=False, timeout=10)
        return r.out.strip() in ("active", "activating", "deactivating", "reloading")
    pid = meta.get("pid")
    try:
        with open(f"/proc/{pid}/cmdline", "rb") as fh:
            return b"convert_720p" in fh.read() and os.path.exists(f"/proc/{pid}") and \
                open(f"/proc/{pid}/stat").read().split(")")[-1].split()[0] != "Z"
    except (OSError, TypeError):
        return False


def _dfl_threads():
    return int(CFG["media_convert"].get("threads") or max(2, (os.cpu_count() or 4) // 4))


def _cli():
    spec = importlib.util.spec_from_file_location("convert_720p", CLI)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def select_files(sel, mode):
    cond = medialib.convertible_cond(mode)
    cols = "path,size,duration,vcodec,res,container"
    if sel.get("paths"):
        paths = [str(p).strip("/") for p in sel["paths"]][:5000]
        rows, total_found = [], 0
        for i in range(0, len(paths), 400):
            chunk = paths[i:i + 400]
            ph = ",".join("?" * len(chunk))
            found = store.query(f"SELECT {cols}, ({cond}) AS ok FROM medialib WHERE ok=1 AND path IN ({ph})", chunk)
            total_found += len(found)
            rows += [r for r in found if r["ok"]]
        return rows, dict(selected=len(paths), found=total_found, not_convertible=total_found - len(rows))
    where, par = medialib._where(sel.get("filter") or {})
    all_n = store.query(f"SELECT COUNT(*) c FROM medialib WHERE {where}", par)[0]["c"]
    rows = store.query(f"SELECT {cols} FROM medialib WHERE {where} AND {cond} ORDER BY path", par)
    return rows, dict(selected=all_n, found=all_n, not_convertible=all_n - len(rows))


def _ratio(mode, vcodec):
    return medialib.ratio_for(mode, vcodec)


@bp.post("/plan")
def api_plan():
    d = request.get_json(silent=True) or {}
    mode = d.get("mode")
    if mode not in ("scale", "codec"):
        return jsonify(error="Mode must be 'scale' or 'codec'"), 400
    cli = _cli()
    rows, info = select_files(d.get("scope") or {}, mode)
    if d.get("limit"):
        rows = rows[:int(d["limit"])]
    base = medialib.root()
    preview, collisions, unchanged = [], 0, 0
    for r in rows:
        name = os.path.basename(r["path"])
        nn = cli.new_name(name, mode, r["vcodec"])
        if nn == name:
            unchanged += 1
        elif os.path.exists(os.path.join(base, os.path.dirname(r["path"]), nn)):
            collisions += 1
        if len(preview) < 12:
            preview.append(dict(path=r["path"], new_name=nn if nn != name else None, size=r["size"], res=r["res"], vcodec=r["vcodec"],
                                collision=nn != name and os.path.exists(os.path.join(base, os.path.dirname(r["path"]), nn))))
    size = sum(r["size"] or 0 for r in rows)
    est = sum((r["size"] or 0) * _ratio(mode, r["vcodec"]) for r in rows)
    measured, n = medialib._actual_ratio(mode)
    repack = sum(1 for r in rows if r["container"] != "mkv")
    return jsonify(files=len(rows), repack=repack, size=size, duration=sum(r["duration"] or 0 for r in rows), est_saving=int(est),
                   measured=measured is not None, samples=n, preview=preview, collisions=collisions, unchanged_names=unchanged,
                   **info, running=RUN.get("state") == "running")


def _rec(kind, text, ts=None):
    LOG.append(dict(ts=int(ts or time.time()), kind=kind, text=text))


def _apply(e, st, replay):
    k = e.get("ev")
    if k == "analysis":
        st["analysis"] = e
    elif k == "start":
        st["total"] = e["total"]
    elif k == "file_start":
        st["current"] = dict(idx=e["idx"], name=e["name"], new_name=e["new_name"], size=e["size"], width=e["width"], height=e["height"],
                             codec=e["codec"], duration=e["duration"], frac=0, phase="encoding")
        st["idx"] = e["idx"]
    elif k == "progress":
        c = st.get("current") or {}
        c.update(frac=e["frac"], fps=e["fps"], speed=e["speed"], elapsed=e["elapsed"], eta=e["eta"], out_size=e["out_size"],
                 est_size=e["est_size"], phase="encoding")
        st.update(overall_frac=e["overall_frac"], overall_eta=e["overall_eta"], saved=e["saved"], done=e["done"],
                  failed=e["failed"], skipped=e["skipped"])
    elif k == "verify":
        (st.get("current") or {}).update(phase="checking result", frac=1)
    elif k == "file_ok":
        _rec("ok", f"{e['path']}  →  {e['new_name']}  ({medialib_h(e['old_size'])} → {medialib_h(e['new_size'])}, "
                   f"−{(1 - e['new_size'] / max(1, e['old_size'])) * 100:.0f} %)", ts=e.get("ts"))
        if not replay:
            try:
                medialib.delete_file(e["path"])
                medialib.upsert_file(e["new_path"])
                a = store.kv_get("convert_actual", {})
                m = a.setdefault(e["mode"], dict(old=0, new=0, n=0))
                m["old"] += e["old_size"]
                m["new"] += e["new_size"]
                m["n"] += 1
                store.kv_set("convert_actual", a)
            except Exception as ex:
                _rec("info", f"Note: media database could not be updated ({ex})")
        st["ok_files"] = st.get("ok_files", 0) + 1
        st["saved_final"] = st.get("saved_final", 0) + e["old_size"] - e["new_size"]
    elif k == "file_fail":
        _rec("fail", f"{e['path']}: {e['error']}")
        st["fail_files"] = st.get("fail_files", 0) + 1
    elif k == "summary":
        st["summary"] = e
    elif k == "error":
        st["error"] = e.get("message")


def _tail(run_id):
    meta = store.kv_get("convert_active") or {}
    done_upto = meta.get("offset", 0)
    path = _ev_path(run_id)
    for _ in range(40):
        if os.path.exists(path):
            break
        time.sleep(0.25)
    buf, pos, last_alive, alive = b"", 0, 0.0, True
    try:
        fh = open(path, "rb")
    except OSError:
        _finish(run_id, meta)
        return
    with fh:
        while True:
            if time.time() - last_alive > 2:
                alive, last_alive = _alive(meta), time.time()
            chunk = fh.read(1 << 16)
            if not chunk:
                if RUN.get("summary") or not alive:
                    break
                time.sleep(0.5)
                continue
            buf += chunk
            while b"\n" in buf:
                line, buf = buf.split(b"\n", 1)
                pos += len(line) + 1
                try:
                    e = json.loads(line.decode("utf-8", "replace"))
                except ValueError:
                    continue
                _apply(e, RUN, replay=pos <= done_upto)
                if pos > done_upto and e.get("ev") in ("file_ok", "file_fail"):
                    meta["offset"] = done_upto = pos
                    _meta_save(meta)
    _finish(run_id, meta)


def medialib_h(n):
    for u in ("B", "KiB", "MiB", "GiB", "TiB"):
        if abs(n) < 1024 or u == "TiB":
            return f"{n:.0f} {u}" if u == "B" else f"{n:.1f} {u}"
        n /= 1024


def _finish(run_id, meta):
    st = RUN
    s = st.get("summary") or {}
    st["finished"] = time.time()
    st["current"] = None
    if st.get("cancel_requested") or s.get("aborted"):
        st["state"] = "cancelled"
    elif s and not s.get("failed"):
        st["state"] = "done"
    elif s:
        st["state"] = "failed" if not s.get("done") else "partial"
    else:
        st["state"] = "partial" if st.get("ok_files") else "failed"
        st["error"] = st.get("error") or "The conversion process ended unexpectedly (details in the log: " + \
            os.path.join(CONV_DIR, "convert.log") + ")"
    for k in ("done", "failed", "saved"):
        if s:
            st[k] = s.get(k, st.get(k))
    hist = store.kv_get("convert_history", [])
    hist.insert(0, dict(id=run_id, started=st["started"], finished=st["finished"], mode=st["mode"], state=st["state"],
                        done=st.get("done", 0), failed=st.get("failed", 0), saved=st.get("saved", 0), original=st["opts"]["original"],
                        total=st.get("total", 0), root_note=st.get("scope_note", "")))
    store.kv_set("convert_history", hist[:25])
    store.kv_set("convert_active", None)
    _rec("info", f"Run finished: {st['state']}, {st.get('done', 0)} converted, {st.get('failed', 0)} failed, "
                 f"{medialib_h(st.get('saved', 0) or 0)} gespart")
    _cleanup()


def _cleanup(keep=8):
    try:
        runs = sorted((f for f in os.listdir(CONV_DIR) if f.startswith("run-") and f.endswith(".events")),
                      key=lambda f: os.path.getmtime(os.path.join(CONV_DIR, f)), reverse=True)
        for f in runs[keep:]:
            rid = f[4:-7]
            for x in (f, f"run-{rid}.err", f"list-{rid}.txt"):
                try:
                    os.unlink(os.path.join(CONV_DIR, x))
                except OSError:
                    pass
    except OSError:
        pass


def _resume():
    meta = store.kv_get("convert_active")
    if not meta or not meta.get("id"):
        return
    with _lock:
        RUN.clear()
        RUN.update(state="running", id=meta["id"], started=meta["started"], finished=None, mode=meta["mode"], total=meta["total"], idx=0,
                   done=0, failed=0, skipped=0, saved=0, overall_frac=0, overall_eta=None, current=None, ok_files=0, fail_files=0,
                   opts=meta["opts"], scope_note=meta.get("scope_note", ""), resumed=True, cancel_requested=bool(meta.get("cancel_requested")))
        LOG.clear()
        _rec("info", "Server Manager was restarted, the running conversion was picked up again")
    threading.Thread(target=_tail, args=(meta["id"],), daemon=True, name="convert-tail").start()


@bp.post("/start")
@admin_only
def api_start():
    d = request.get_json(silent=True) or {}
    mode = d.get("mode")
    if mode not in ("scale", "codec"):
        return jsonify(error="Mode must be 'scale' or 'codec'"), 400
    o = d.get("options") or {}
    try:
        crf = int(o.get("crf", CFG["media_convert"]["crf"]))
        threads = int(o.get("threads", _dfl_threads()))
        cpu_limit = int(o.get("cpu_limit", CFG["media_convert"].get("cpu_limit", 30)))
        limit = int(d.get("limit") or 0)
    except (TypeError, ValueError):
        return jsonify(error="Invalid number in the options"), 400
    preset = o.get("preset", CFG["media_convert"]["preset"])
    if not 14 <= crf <= 34 or preset not in PRESETS or not 1 <= threads <= (os.cpu_count() or 4) or not 5 <= cpu_limit <= 100:
        return jsonify(error="Options outside the allowed range (CRF 14–34, preset, threads, CPU limit 5–100 %)"), 400
    original = o.get("original")
    if original not in ("backup", "delete"):
        return jsonify(error="Please choose 'Keep original' or 'Delete original'"), 400
    if original == "delete" and d.get("confirm") != "DELETE":
        return jsonify(error="To delete the originals, type DELETE"), 400
    with _lock:
        if RUN.get("state") == "running":
            return jsonify(error="A conversion is already running"), 409
        rows, info = select_files(d.get("scope") or {}, mode)
        if limit:
            rows = rows[:limit]
        if not rows:
            return jsonify(error="No matching files in the selection (scan the library first?)"), 400
        base = medialib.root()
        bdir = None
        if original == "backup":
            bdir = os.path.realpath(o.get("backup_dir") or medialib.backup_dir())
            if not bdir.startswith(base + os.sep):
                return jsonify(error="The backup folder must be inside  " + base), 400
            os.makedirs(bdir, exist_ok=True)
        run_id = uuid.uuid4().hex[:8]
        os.makedirs(CONV_DIR, mode=0o700, exist_ok=True)
        lst = os.path.join(CONV_DIR, f"list-{run_id}.txt")
        with open(lst, "w", encoding="utf-8") as fh:
            fh.write("\n".join(os.path.join(base, r["path"]) for r in rows) + "\n")
        os.chmod(lst, 0o600)
        script = [sys.executable, CLI, base, "--files-from", lst, "--mode", mode, "--crf", str(crf), "--preset", preset,
                  "--threads", str(threads), "--json-progress", "--yes", "--log", os.path.join(CONV_DIR, "convert.log")]
        if o.get("ten_bit"):
            script.append("--ten-bit")
        if o.get("deep_verify"):
            script.append("--deep-verify")
        script += ["--backup-dir", bdir] if bdir else ["--delete"]
        evp, errp = _ev_path(run_id), _err_path(run_id)
        for f in (evp, errp):
            open(f, "ab").close()
            os.chmod(f, 0o600)
        unit = f"sm-convert-{run_id}"
        meta = dict(id=run_id, unit=unit, method="systemd", started=time.time(), mode=mode, total=len(rows), offset=0,
                    scope_note=f"{len(rows)} file(s)",
                    opts=dict(crf=crf, preset=preset, threads=threads, cpu_limit=cpu_limit, ten_bit=bool(o.get("ten_bit")), original=original, backup_dir=bdir))
        sd = run(["systemd-run", f"--unit={unit}", "--collect", "--quiet", "--description=Server Manager conversion " + run_id,
                  "-p", "Nice=19", "-p", "IOSchedulingClass=idle", "-p", f"CPUQuota={cpu_limit * (os.cpu_count() or 1)}%", "-p", "TimeoutStopSec=90", "-p", f"WorkingDirectory={BASE_DIR}",
                  "-p", f"StandardOutput=append:{evp}", "-p", f"StandardError=append:{errp}",
                  f"--setenv=PATH={ENV['PATH']}", "--setenv=LC_ALL=C.UTF-8", "--"] + script, timeout=30)
        if sd.rc == 127:
            meta["method"] = "detached"
            argv = (["sudo", "-n"] if not IS_ROOT else []) + script
            with open(evp, "ab") as o1, open(errp, "ab") as o2:
                proc = subprocess.Popen(argv, stdout=o1, stderr=o2, stdin=subprocess.DEVNULL, env=ENV, start_new_session=True)
            meta["pid"] = proc.pid
        elif sd.rc != 0:
            return jsonify(error="Conversion could not be started: " + (sd.err.strip() or sd.out.strip())[:300]), 500
        LOG.clear()
        RUN.clear()
        RUN.update(state="running", id=run_id, started=meta["started"], finished=None, mode=mode, total=len(rows), idx=0, done=0, failed=0,
                   skipped=0, saved=0, overall_frac=0, overall_eta=None, current=None, ok_files=0, fail_files=0, opts=meta["opts"],
                   scope_note=meta["scope_note"])
        _meta_save(meta)
        threading.Thread(target=_tail, args=(run_id,), daemon=True, name="convert-tail").start()
    _rec("info", f"Start: {len(rows)} file(s), mode {'1080p → 720p + x265' if mode == 'scale' else 'codec → x265'}, "
                 f"CRF {crf}, preset {preset}, {'original saved in ' + bdir if bdir else 'original will be deleted'}")
    auth.audit("media.convert.start", f"{mode} {len(rows)} files, original={original}")
    return jsonify(ok=True, id=run_id, files=len(rows))


@bp.post("/cancel")
@admin_only
def api_cancel():
    meta = store.kv_get("convert_active")
    if RUN.get("state") != "running" or not meta:
        return jsonify(error="No conversion is running"), 400
    RUN["cancel_requested"] = True
    meta["cancel_requested"] = True
    _meta_save(meta)
    if meta.get("method") == "systemd":
        r = run(["systemctl", "kill", "--kill-who=main", "--signal=SIGINT", meta["unit"]], timeout=10)
    else:
        r = run(["kill", "-INT", str(meta.get("pid"))], timeout=10)
    _rec("info", "Cancel requested, the current file stays unchanged, finished files stay converted")
    auth.audit("media.convert.cancel", meta.get("unit") or str(meta.get("pid")), r.ok)
    return jsonify(ok=True)


@bp.get("/status")
def api_status():
    st = {k: v for k, v in RUN.items() if k != "stderr"}
    err = []
    if RUN.get("id"):
        try:
            err = [l for l in tail_lines(_err_path(RUN["id"]), 5)] if os.path.exists(_err_path(RUN["id"])) else []
        except Exception:
            err = []
    return jsonify(run=st, log=list(LOG)[-60:], history=store.kv_get("convert_history", []),
                   stderr=err, backup_dir=medialib.backup_dir(),
                   defaults=dict(crf=CFG["media_convert"]["crf"], preset=CFG["media_convert"]["preset"],
                                 threads=_dfl_threads(), cpu_limit=CFG["media_convert"].get("cpu_limit", 30), max_threads=os.cpu_count() or 4, presets=PRESETS),
                   actual=store.kv_get("convert_actual", {}))


def checks():
    if RUN.get("state") == "running":
        return [dict(id="media.convert", group="Media", name="Konvertierung", status="ok",
                     message=f"running: file {RUN.get('idx', 0)}/{RUN.get('total', 0)} ({(RUN.get('overall_frac') or 0) * 100:.0f} %)")]
    return []


try:
    _resume()
except Exception:
    pass
