import os
import re
import time

import psutil

from ..util import file_size, run, tail_lines

NAME_RE = re.compile(r"^[A-Za-z0-9_.\-]+$")


def sessions(user):
    r = run(["screen", "-ls"], user=user, timeout=10)
    return re.findall(r"^\s*(\d+)\.(\S+)\s+.*?\((Attached|Detached)\)", r.out, re.M)


def has_session(user, name):
    return any(n == name for _, n, _ in sessions(user))


def valid_command(cmd):
    if not cmd or len(cmd) > 250:
        return False
    if "\\" in cmd or any(ord(c) < 32 or ord(c) == 127 for c in cmd):
        return False
    return True


def send_command(user, session, cmd, log_path=None, wait=2.5, terminator="\r"):
    if not NAME_RE.match(session) or not valid_command(cmd):
        return False, ["Invalid command (no line breaks or backslashes, 250 characters at most)"]
    if not has_session(user, session):
        return False, [f"screen session '{session}' is not running"]
    before = file_size(log_path) if log_path else None
    r = run(["screen", "-p", "0", "-S", session, "-X", "stuff", cmd + terminator], user=user, timeout=10)
    if not r.ok:
        return False, [r.text]
    new = []
    if log_path and before is not None:
        deadline = time.time() + wait
        while time.time() < deadline:
            time.sleep(0.4)
            size = file_size(log_path)
            if size and size > before:
                time.sleep(0.4)
                size = file_size(log_path)
                rr = run(["tail", "-c", str(min(size - before, 20000)), log_path], timeout=10)
                new = rr.out.splitlines()
                break
    return True, new


def find_proc(match, user=None, exe=None):
    for p in psutil.process_iter(["pid", "name", "cmdline", "username"]):
        try:
            cmd = p.info["cmdline"] or []
            if not cmd:
                continue
            if exe and os.path.basename(cmd[0]) != exe:
                continue
            if not exe and cmd[0].startswith(("SCREEN", "screen", "bash", "sh", "sudo")):
                continue
            if all(m in " ".join(cmd) for m in match) and (user is None or p.info["username"] == user):
                return p
        except psutil.Error:
            continue
    return None


def proc_info(p):
    if not p:
        return None
    try:
        with p.oneshot():
            mi = p.memory_info()
            return dict(pid=p.pid, user=p.username(), started=p.create_time(), uptime=int(time.time() - p.create_time()),
                        rss=mi.rss, cpu=p.cpu_percent(0.3), threads=p.num_threads(), cmdline=" ".join(p.cmdline())[:400])
    except psutil.Error:
        return None
