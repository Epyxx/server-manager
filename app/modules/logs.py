import os
import re

from flask import Blueprint, jsonify, request

from .. import plugins
from ..auth import admin_only, login_required
from ..config import CFG
from ..util import listdir, run, safe_join, tail_lines, valid_unit

bp = Blueprint("logs", __name__, url_prefix="/api/logs")

STATIC = {}


def _static():
    p = CFG["paths"]
    STATIC.clear()
    items = [
        ("journal", "Systemjournal (alles)", "System", "journal", None),
        ("kernel", "Kernel (dmesg)", "System", "cmd", ["journalctl", "-k", "-o", "short-iso", "--no-pager", "-n", "{n}"]),
        ("auth", "Anmeldungen (auth.log)", "System", "file", p["auth_log"]),
        ("apache.error", "Apache - default host error", "Apache", "file", os.path.join(p["apache_log_dir"], "error_default.log")),
        ("apache.access", "Apache - default host access", "Apache", "file", os.path.join(p["apache_log_dir"], "access_default.log")),
        ("mail", "Mail (mail.log)", "Mail", "file", p["mail_log"]),
        ("fail2ban", "Fail2ban", "Security", "file", p["fail2ban_log"]),
        ("letsencrypt", "Let's Encrypt / Certbot", "Certificates", "file", p["letsencrypt_log"]),
        ("minecraft", "Minecraft – latest.log", "Games", "file", os.path.join(CFG["minecraft"]["dir"], "logs", "latest.log")),
    ]
    for i, label, group, kind, target in items:
        STATIC[i] = (label, group, kind, target)


def sources():
    _static()
    out = [dict(id=i, label=v[0], group=v[1]) for i, v in STATIC.items()]
    for u, meta in CFG["services"].items():
        if not meta.get("timer"):
            out.append(dict(id=f"unit:{u}", label=f"Service: {meta.get('label', u)}", group="Services (journal)"))
    out.append(dict(id="unit:minecraft", label="Service: Minecraft (init script)", group="Services (journal)"))
    return out


def dynamic_sources():
    out = []
    for f in listdir(CFG["paths"]["apache_log_dir"]):
        if re.match(r"^(access|error)_.*\.log(\.\d+(\.gz)?)?$", f) and f not in ("error_default.log", "access_default.log"):
            out.append(dict(id=f"apache:{f}", label=f"Apache – {f}", group="Apache (vHosts)"))
    for f in listdir(CFG["paths"]["nginx_log_dir"]):
        if re.match(r"^[\w.-]+\.log(\.\d+(\.gz)?)?$", f):
            out.append(dict(id=f"nginx:{f}", label=f"Nginx – {f}", group="Nginx"))
    for kind, d in CFG["paths"].get("extra_log_dirs", {}).items():
        for f in listdir(d):
            if ".log" in f:
                out.append(dict(id=f"{kind}:{f}", label=f"{kind} – {f}", group=f"Logs: {kind}"))
    mc = os.path.join(CFG["minecraft"]["dir"], "logs")
    for f in sorted(listdir(mc), reverse=True)[:15]:
        if f != "latest.log":
            out.append(dict(id=f"minecraft:{f}", label=f"Minecraft – {f}", group="Minecraft (Archiv)"))
    out += plugins.log_sources()
    r = run(["docker", "ps", "-a", "--format", "{{.Names}}"], timeout=10)
    for n in sorted(r.out.split()):
        out.append(dict(id=f"docker:{n}", label=f"Container: {n}", group="Docker"))
    return out


_ID_OK = re.compile(r"^[\w.@:\- ,+]+$")


def read_source(source, lines=300, grep=None, priority=None):
    _static()
    lines = max(10, min(int(lines), 5000))
    if not source or not _ID_OK.match(source):
        raise ValueError("Invalid source")
    if source in STATIC:
        label, _, kind, target = STATIC[source]
        if kind == "file":
            return _file(target, lines, grep), label
        if kind == "journal":
            return _journal(None, lines, grep, priority), label
        if kind == "cmd":
            args = [a.replace("{n}", str(lines if not grep else 20000)) for a in target]
            out = run(args, timeout=30).out.splitlines()
            return _filter(out, grep, lines), label
    kind, _, name = source.partition(":")
    if kind == "unit":
        if name == "minecraft":
            return _journal("minecraft.service", lines, grep, priority), source
        if name not in CFG["services"] or not valid_unit(name):
            raise ValueError("Service not allowed")
        return _journal(name if "." in name.split("@")[-1] else name + ".service", lines, grep, priority), source
    if kind in CFG["paths"].get("extra_log_dirs", {}):
        return _file(safe_join(CFG["paths"]["extra_log_dirs"][kind], name), lines, grep), source
    if kind == "apache":
        return _file(safe_join(CFG["paths"]["apache_log_dir"], name), lines, grep), source
    if kind == "nginx":
        return _file(safe_join(CFG["paths"]["nginx_log_dir"], name), lines, grep), source
    if kind == "minecraft":
        return _file(safe_join(os.path.join(CFG["minecraft"]["dir"], "logs"), name), lines, grep), source
    hit = plugins.read_log(kind, name, lines, grep)
    if hit is not None:
        return hit
    if kind == "docker":
        if not re.match(r"^[\w.\-]+$", name):
            raise ValueError("Invalid container name")
        r = run(["docker", "logs", "--tail", str(lines if not grep else 20000), "--timestamps", name], timeout=30)
        return _filter((r.out + r.err).splitlines(), grep, lines), source
    raise ValueError("Unknown source")


def _filter(lines, grep, n):
    if grep:
        g = grep.lower()
        lines = [l for l in lines if g in l.lower()]
    return lines[-n:]


def _file(path, lines, grep):
    if path.endswith(".gz"):
        r = run(["zcat", path], timeout=30)
        return _filter(r.out.splitlines(), grep, lines)
    return tail_lines(path, lines, grep)


def _journal(unit, lines, grep, priority):
    args = ["journalctl", "--no-pager", "-o", "short-iso", "-n", str(lines if not grep else 20000)]
    if unit:
        args += ["-u", unit]
    if priority in ("0", "1", "2", "3", "4", "5", "6", "7", "err", "warning", "notice", "info", "debug", "crit", "alert", "emerg"):
        args += ["-p", priority]
    r = run(args, timeout=30)
    return _filter(r.out.splitlines(), grep, lines)


@bp.get("/sources")
@admin_only
def api_sources():
    return jsonify(sources=sources() + dynamic_sources())


@bp.get("/read")
@admin_only
def api_read():
    try:
        lines, label = read_source(request.args.get("source", ""), request.args.get("lines", 300),
                                   request.args.get("grep") or None, request.args.get("priority"))
    except (ValueError, PermissionError, FileNotFoundError) as e:
        return jsonify(error=str(e)), 400
    return jsonify(label=label, lines=lines)
