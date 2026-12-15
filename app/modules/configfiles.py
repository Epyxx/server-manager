import os
import re
import sys
import threading
import time

from flask import Blueprint, jsonify, request

from .. import auth, plugins
from ..auth import admin_only
from ..config import CFG, DATA_DIR
from ..util import listdir, read_text, run, stat_path, write_text, exists

bp = Blueprint("configs", __name__, url_prefix="/api/configs")
BACKUP_DIR = os.path.join(DATA_DIR, "backups")
_locks = {}
MAX_BYTES = 1_000_000


def _cmd(argv, timeout=60):
    def f(_path=None):
        r = run(argv, timeout=timeout)
        return r.ok, r.text
    return f


def _postmap(path):
    r = run(["postmap", path], timeout=30)
    return r.ok, r.text


def _yaml_ok(path):
    try:
        import yaml
        yaml.safe_load(read_text(path))
        return True, "YAML is valid"
    except ImportError:
        return True, "YAML check skipped (PyYAML missing)"
    except Exception as e:
        return False, f"Invalid YAML: {e}"


def _props_ok(path):
    for i, l in enumerate(read_text(path).splitlines(), 1):
        if l.strip() and not l.lstrip().startswith("#") and "=" not in l:
            return False, f"Line {i} is not key=value: {l[:60]}"
    return True, "ok"


def registry():
    p, mc = CFG["paths"], CFG["minecraft"]["dir"]
    reg = {}

    def add(id_, label, group, path, validate=None, apply=None, readonly=False, note=""):
        reg[id_] = dict(id=id_, label=label, group=group, path=path, validate=validate, apply=apply,
                        readonly=readonly, note=note)

    apache_test = _cmd(["apache2ctl", "configtest"])
    apache_reload = _cmd(["systemctl", "reload", "apache2"])
    add("apache.main", "apache2.conf", "Apache", "/etc/apache2/apache2.conf", apache_test, apache_reload)
    add("apache.ports", "ports.conf", "Apache", "/etc/apache2/ports.conf", apache_test, apache_reload)
    for f in listdir(p["apache_sites_available"]):
        if f.endswith(".conf"):
            add(f"apache.site.{f}", f, "Apache vHosts", os.path.join(p["apache_sites_available"], f),
                apache_test, apache_reload)
    nginx_test = _cmd(["nginx", "-t"])
    nginx_reload = _cmd(["systemctl", "reload", "nginx"])
    if os.path.exists("/etc/nginx/nginx.conf"):
        add("nginx.main", "nginx.conf", "Nginx", "/etc/nginx/nginx.conf", nginx_test, nginx_reload)
        for f in listdir(p["nginx_sites_available"]):
            add(f"nginx.site.{f}", f, "Nginx vHosts", os.path.join(p["nginx_sites_available"], f), nginx_test, nginx_reload)
        for f in listdir(p["nginx_conf_d"]):
            if f.endswith(".conf"):
                add(f"nginx.conf.{f}", f, "Nginx conf.d", os.path.join(p["nginx_conf_d"], f), nginx_test, nginx_reload)
    pf = p["postfix_dir"]
    pf_check = _cmd(["postfix", "check"])
    pf_reload = _cmd(["postfix", "reload"])
    add("postfix.main", "main.cf", "Postfix", f"{pf}/main.cf", pf_check, pf_reload)
    add("postfix.master", "master.cf", "Postfix", f"{pf}/master.cf", pf_check, pf_reload)
    add("postfix.virtual", "virtual (aliases)", "Postfix", f"{pf}/virtual", lambda path: _postmap(path), pf_reload,
        note="Compiled with postmap automatically after saving.")
    add("postfix.vmailbox", "vmailbox (mailboxes)", "Postfix", f"{pf}/vmailbox", lambda path: _postmap(path), pf_reload)
    add("dovecot.main", "dovecot.conf", "Dovecot", "/etc/dovecot/dovecot.conf", _cmd(["doveconf", "-n"]),
        _cmd(["doveadm", "reload"]))
    for f in listdir("/etc/dovecot/conf.d"):
        if f.endswith(".conf") or f.endswith(".ext"):
            add(f"dovecot.conf.d.{f}", f, "Dovecot conf.d", f"/etc/dovecot/conf.d/{f}", _cmd(["doveconf", "-n"]),
                _cmd(["doveadm", "reload"]))
    f2b = _cmd(["fail2ban-client", "-t"])
    f2b_reload = _cmd(["fail2ban-client", "reload"])
    add("fail2ban.jail.local", "jail.local", "Fail2ban", "/etc/fail2ban/jail.local", f2b, f2b_reload)
    for f in listdir("/etc/fail2ban/jail.d"):
        if f.endswith(".local") or f.endswith(".conf"):
            add(f"fail2ban.jail.d.{f}", f, "Fail2ban", f"/etc/fail2ban/jail.d/{f}", f2b, f2b_reload)
    add("mc.properties", "server.properties", "Minecraft", f"{mc}/server.properties", _props_ok,
        note="Changes only take effect after the Minecraft server restarts.")
    for name in ("bukkit.yml", "spigot.yml", "commands.yml", "permissions.yml"):
        add(f"mc.{name}", name, "Minecraft", f"{mc}/{name}", _yaml_ok, note="Takes effect after a restart.")
    add("mc.paper-global", "config/paper-global.yml", "Minecraft", f"{mc}/config/paper-global.yml", _yaml_ok)
    for f in listdir(os.path.join(p["letsencrypt"], "renewal")):
        if f.endswith(".conf"):
            add(f"le.renewal.{f}", f, "Let's Encrypt (read only)", os.path.join(p["letsencrypt"], "renewal", f), readonly=True)
    add("fw.rules4", "rules.v4", "Firewall (read only)", p["rules_v4"], readonly=True,
        note="Please make changes through the Firewall page (it has a safety rollback).")
    add("fw.rules6", "rules.v6", "Firewall (read only)", "/etc/iptables/rules.v6", readonly=True)
    add("sys.sshd", "sshd_config", "System (read only)", "/etc/ssh/sshd_config", readonly=True)
    add("sys.fstab", "fstab", "System (read only)", "/etc/fstab", readonly=True)
    add("sys.crontab", "crontab", "System (read only)", "/etc/crontab", readonly=True)
    add("sys.hosts", "hosts", "System (read only)", "/etc/hosts", readonly=True)
    plugins.config_files(add, sys.modules[__name__])
    return {k: v for k, v in reg.items() if exists(v["path"])}


def _lock(id_):
    return _locks.setdefault(id_, threading.Lock())


def list_backups(id_):
    d = os.path.join(BACKUP_DIR, id_)
    if not os.path.isdir(d):
        return []
    rows = []
    for f in sorted(os.listdir(d), reverse=True):
        st = os.stat(os.path.join(d, f))
        rows.append(dict(name=f, size=st.st_size, mtime=int(st.st_mtime)))
    return rows[:50]


def _backup(id_, content):
    d = os.path.join(BACKUP_DIR, id_)
    os.makedirs(d, mode=0o700, exist_ok=True)
    name = time.strftime("%Y%m%d-%H%M%S") + ".bak"
    fd = os.open(os.path.join(d, name), os.O_WRONLY | os.O_CREAT, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(content)
    for old in sorted(os.listdir(d))[:-60]:
        os.unlink(os.path.join(d, old))
    return name


def save_config(entry, content, apply=True, base_mtime=None, force=False):
    if len(content.encode()) > MAX_BYTES:
        return False, "File too large"
    if "\x00" in content:
        return False, "Binary data not allowed"
    path = entry["path"]
    with _lock(entry["id"]):
        old = read_text(path)
        cur_mtime = int(stat_path(path).st_mtime)
        if base_mtime and not force and int(base_mtime) != cur_mtime:
            return False, "The file changed in the meantime (another editor?). Please reload."
        if content == old:
            return True, "No changes"
        _backup(entry["id"], old)
        write_text(path, content)
        msgs = []
        if entry["validate"]:
            ok, msg = entry["validate"](path)
            if not ok:
                write_text(path, old)
                if entry["validate"]:
                    entry["validate"](path)
                return False, f"Validation failed, change rolled back:\n{msg}"
            msgs.append(f"Validation ok.  {msg[:300]}".strip())
        if apply and entry["apply"]:
            ok, msg = entry["apply"](path)
            if not ok:
                return True, "Saved, but applying or reloading failed:\n" + msg
            msgs.append("Configuration reloaded.")
        elif entry.get("note"):
            msgs.append(entry["note"])
        return True, "\n".join(msgs) or "Saved"


@bp.get("")
@admin_only
def api_list():
    out = []
    for e in registry().values():
        try:
            st = stat_path(e["path"])
            size, mtime = st.st_size, int(st.st_mtime)
        except Exception:
            size = mtime = None
        out.append(dict(id=e["id"], label=e["label"], group=e["group"], path=e["path"], readonly=e["readonly"],
                        size=size, mtime=mtime))
    return jsonify(files=out)


@bp.get("/<id_>")
@admin_only
def api_get(id_):
    e = registry().get(id_)
    if not e:
        return jsonify(error="Unknown configuration"), 404
    try:
        content = read_text(e["path"], MAX_BYTES)
        mtime = int(stat_path(e["path"]).st_mtime)
    except Exception as ex:
        return jsonify(error=str(ex)), 500
    return jsonify(id=id_, label=e["label"], path=e["path"], readonly=e["readonly"], note=e["note"], content=content,
                   mtime=mtime, backups=list_backups(id_), can_apply=bool(e["apply"]))


@bp.put("/<id_>")
@admin_only
def api_put(id_):
    e = registry().get(id_)
    if not e:
        return jsonify(error="Unknown configuration"), 404
    if e["readonly"]:
        return jsonify(error="This file is read-only"), 403
    d = request.get_json(silent=True) or {}
    ok, msg = save_config(e, str(d.get("content", "")), apply=bool(d.get("apply", True)),
                          base_mtime=d.get("mtime"), force=bool(d.get("force")))
    auth.audit("config.save", f"{id_} ({e['path']}): {msg[:200]}", ok)
    return jsonify(ok=ok, message=msg), (200 if ok else 409)


@bp.get("/<id_>/backup/<name>")
@admin_only
def api_backup_get(id_, name):
    if id_ not in registry() or not re.match(r"^[\d-]+\.bak$", name):
        return jsonify(error="Not found"), 404
    p = os.path.join(BACKUP_DIR, id_, name)
    if not os.path.exists(p):
        return jsonify(error="Not found"), 404
    return jsonify(content=open(p, encoding="utf-8").read())
