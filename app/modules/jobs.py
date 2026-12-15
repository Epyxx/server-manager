import subprocess
import threading
import time
import uuid

from flask import Blueprint, jsonify

from .. import auth
from ..auth import admin_only
from ..util import ENV, IS_ROOT

bp = Blueprint("jobs", __name__, url_prefix="/api/jobs")
JOBS = {}
_lock = threading.Lock()
MAX_JOBS = 40
MAX_OUT = 200_000


def start(title, argv, timeout=900, user=None, on_done=None, input=None):
    argv = [str(a) for a in argv]
    if user:
        argv = ["sudo", "-n", "-u", user] + argv
    elif not IS_ROOT:
        argv = ["sudo", "-n"] + argv
    jid = uuid.uuid4().hex[:10]
    job = dict(id=jid, title=title, state="running", started=time.time(), finished=None, rc=None, output=[], cmd=" ".join(argv))
    with _lock:
        JOBS[jid] = job
        for old in sorted(JOBS, key=lambda k: JOBS[k]["started"])[:-MAX_JOBS]:
            JOBS.pop(old, None)

    def worker():
        size = 0
        try:
            p = subprocess.Popen(argv, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, env=ENV,
                                 stdin=subprocess.PIPE if input else subprocess.DEVNULL, text=True, bufsize=1)
            if input:
                p.stdin.write(input)
                p.stdin.close()
            timer = threading.Timer(timeout, p.kill)
            timer.start()
            for line in p.stdout:
                size += len(line)
                if size < MAX_OUT:
                    job["output"].append(line.rstrip("\n"))
            p.wait()
            timer.cancel()
            job["rc"] = p.returncode
            job["state"] = "done" if p.returncode == 0 else "failed"
        except Exception as e:
            job["output"].append(f"Error: {e}")
            job["state"] = "failed"
        job["finished"] = time.time()
        if on_done:
            try:
                on_done(job)
            except Exception:
                pass

    threading.Thread(target=worker, daemon=True, name=f"job-{jid}").start()
    return jid


def _view(j, since=0):
    return dict(id=j["id"], title=j["title"], state=j["state"], rc=j["rc"], started=j["started"], finished=j["finished"],
                output=j["output"][since:], total_lines=len(j["output"]))


@bp.get("")
@admin_only
def api_list():
    with _lock:
        rows = sorted(JOBS.values(), key=lambda j: -j["started"])
    return jsonify(jobs=[{k: v for k, v in _view(j).items() if k != "output"} for j in rows])


@bp.get("/<jid>")
@admin_only
def api_get(jid):
    from flask import request
    j = JOBS.get(jid)
    if not j:
        return jsonify(error="Job not found"), 404
    return jsonify(_view(j, int(request.args.get("since", 0))))
