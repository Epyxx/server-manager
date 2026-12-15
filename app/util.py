import functools
import os
import re
import shutil
import subprocess
import tempfile
import threading
import time
from datetime import datetime

IS_ROOT = os.geteuid() == 0
SYS_PATH = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
ENV = {**os.environ, "PATH": SYS_PATH, "LC_ALL": "C.UTF-8", "LANG": "C.UTF-8"}


class CmdResult:
    __slots__ = ("rc", "out", "err")

    def __init__(self, rc, out, err):
        self.rc, self.out, self.err = rc, out, err

    @property
    def ok(self):
        return self.rc == 0

    @property
    def text(self):
        return (self.out + ("\n" + self.err if self.err.strip() else "")).strip()


def run(argv, timeout=20, sudo=True, user=None, input=None, cwd=None):
    argv = [str(a) for a in argv]
    if user:
        argv = ["sudo", "-n", "-u", user] + argv
    elif sudo and not IS_ROOT:
        argv = ["sudo", "-n"] + argv
    try:
        p = subprocess.run(argv, capture_output=True, timeout=timeout, env=ENV,
                           input=input.encode() if isinstance(input, str) else input, cwd=cwd)
        return CmdResult(p.returncode, p.stdout.decode("utf-8", "replace"),
                         p.stderr.decode("utf-8", "replace"))
    except subprocess.TimeoutExpired:
        return CmdResult(124, "", f"Timed out after {timeout}s")
    except FileNotFoundError as e:
        return CmdResult(127, "", str(e))


def which_nice():
    pre = []
    if shutil.which("nice"):
        pre += ["nice", "-n", "19"]
    if shutil.which("ionice"):
        pre += ["ionice", "-c", "3"]
    return pre


def have(cmd):
    return shutil.which(cmd, path=SYS_PATH) is not None


def read_text(path, max_bytes=2_000_000):
    try:
        with open(path, "rb") as fh:
            data = fh.read(max_bytes + 1)
    except PermissionError:
        r = run(["head", "-c", str(max_bytes + 1), path], timeout=15)
        if not r.ok:
            raise PermissionError(r.err.strip() or path)
        data = r.out.encode()
    return data[:max_bytes].decode("utf-8", "replace")


def exists(path):
    try:
        return os.path.exists(path)
    except PermissionError:
        return run(["test", "-e", path]).ok


def listdir(path):
    try:
        return sorted(os.listdir(path))
    except PermissionError:
        r = run(["ls", "-1A", path])
        return sorted(r.out.splitlines()) if r.ok else []


def stat_path(path):
    try:
        return os.stat(path)
    except PermissionError:
        r = run(["stat", "-c", "%s %Y", path])
        if r.ok:
            s, m = r.out.split()
            return type("S", (), {"st_size": int(s), "st_mtime": int(m)})()
        raise


def write_text(path, content):
    if IS_ROOT or os.access(os.path.dirname(path) or ".", os.W_OK) and (not os.path.exists(path) or os.access(path, os.W_OK)):
        st = os.stat(path) if os.path.exists(path) else None
        fd, tmp = tempfile.mkstemp(dir=os.path.dirname(path) or ".", prefix=".sm-")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write(content)
            if st:
                os.chmod(tmp, st.st_mode & 0o7777)
                if IS_ROOT:
                    os.chown(tmp, st.st_uid, st.st_gid)
            os.replace(tmp, path)
        finally:
            if os.path.exists(tmp):
                os.unlink(tmp)
        return
    r = run(["tee", path], input=content)
    if not r.ok:
        raise PermissionError(r.err.strip())


def tail_lines(path, lines=200, grep=None, window=20000):
    lines = max(1, min(int(lines), 5000))
    n = window if grep else lines
    r = run(["tail", "-n", str(n), path], timeout=20)
    if not r.ok and not r.out:
        raise FileNotFoundError(r.err.strip() or path)
    out = r.out.splitlines()
    if grep:
        g = grep.lower()
        out = [l for l in out if g in l.lower()]
    return out[-lines:]


def file_size(path):
    try:
        return os.path.getsize(path)
    except (PermissionError, FileNotFoundError):
        r = run(["stat", "-c", "%s", path])
        return int(r.out) if r.ok and r.out.strip().isdigit() else None


_cache = {}
_cache_lock = threading.Lock()


def cached(ttl, key=None):
    def deco(fn):
        @functools.wraps(fn)
        def wrapper(*a, **kw):
            k = (key or fn.__qualname__, a, tuple(sorted(kw.items())))
            now = time.time()
            with _cache_lock:
                hit = _cache.get(k)
                if hit and now - hit[0] < ttl:
                    return hit[1]
            val = fn(*a, **kw)
            with _cache_lock:
                _cache[k] = (now, val)
            return val
        wrapper.clear = lambda: [_cache.pop(k) for k in list(_cache) if k[0] == (key or fn.__qualname__)]
        return wrapper
    return deco


def clear_cache():
    with _cache_lock:
        _cache.clear()


def human_bytes(n):
    if n is None:
        return "–"
    n = float(n)
    for unit in ("B", "KiB", "MiB", "GiB", "TiB"):
        if abs(n) < 1024:
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024
    return f"{n:.1f} PiB"


def status_worst(statuses):
    order = {"ok": 0, "info": 0, "unknown": 1, "warn": 2, "crit": 3}
    worst = "ok"
    for s in statuses:
        if order.get(s, 1) > order[worst]:
            worst = s
    return worst


def level(value, warn, crit):
    return "crit" if value >= crit else "warn" if value >= warn else "ok"


def now_iso():
    return datetime.now().astimezone().isoformat(timespec="seconds")


_DOMAIN_RE = re.compile(r"^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")
_UNIT_RE = re.compile(r"^[A-Za-z0-9@:._\\-]+$")


def valid_domain(d):
    return bool(_DOMAIN_RE.match(d or ""))


def valid_unit(u):
    return bool(_UNIT_RE.match(u or ""))


def safe_join(root, *parts):
    root_real = os.path.realpath(root)
    p = os.path.realpath(os.path.join(root_real, *[x.lstrip("/") for x in parts]))
    if p != root_real and not p.startswith(root_real + os.sep):
        raise ValueError("Path outside the allowed area")
    return p


def uptime_str(seconds):
    seconds = int(seconds)
    d, r = divmod(seconds, 86400)
    h, r = divmod(r, 3600)
    m = r // 60
    return (f"{d}d " if d else "") + f"{h}h {m}m"
