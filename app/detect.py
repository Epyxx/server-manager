import copy
import json
import os
import re
import shutil
import socket
import time

from . import config as cfgmod
from .util import run

SYSTEMD_UNIT_DIRS = ("/etc/systemd/system", "/lib/systemd/system", "/usr/lib/systemd/system")
MEDIA_CANDIDATES = ("/srv/media", "/srv/jellyfin", "/mnt/media", "/data/media", "/home/media", "/media/media")
MC_CANDIDATES = ("/opt/minecraft", "/srv/minecraft", "/home/minecraft", "/opt/minecraft-server", "/srv/mc")


def _isdir(p):
    return os.path.isdir(p)


def _isfile(p):
    return os.path.isfile(p)


def _have(cmd):
    return shutil.which(cmd, path="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin") is not None


def default_iface():
    try:
        with open("/proc/net/route") as fh:
            next(fh)
            best = None
            for line in fh:
                f = line.split()
                if len(f) > 7 and f[1] == "00000000" and int(f[3], 16) & 2:
                    metric = int(f[6])
                    if best is None or metric < best[0]:
                        best = (metric, f[0])
            if best:
                return best[1]
    except (OSError, StopIteration, ValueError):
        pass
    try:
        import psutil
        for name, addrs in psutil.net_if_addrs().items():
            if name != "lo" and not name.startswith(("docker", "br-", "veth", "virbr")) and any(a.family == socket.AF_INET for a in addrs):
                return name
    except Exception:
        pass
    return ""


def interfaces():
    try:
        import psutil
        return sorted(n for n in psutil.net_if_addrs() if n != "lo")
    except Exception:
        return []


def unit_files():
    out = set()
    r = run(["systemctl", "list-unit-files", "--no-legend", "--no-pager", "--plain"], timeout=15, sudo=False)
    if r.ok:
        for line in r.out.splitlines():
            if line.split():
                out.add(line.split()[0])
    if not out:
        for d in SYSTEMD_UNIT_DIRS:
            try:
                out.update(os.listdir(d))
            except OSError:
                pass
    return out


def _unit_name(unit):
    base = unit.split("@")[0] if unit.endswith("@-") else unit
    return base if base.endswith((".service", ".timer", ".socket")) else base + ".service"


def _owner(path):
    try:
        import pwd
        return pwd.getpwuid(os.stat(path).st_uid).pw_name
    except Exception:
        return ""


def _read_props(path):
    out = {}
    try:
        for line in open(path, encoding="utf-8", errors="replace"):
            if "=" in line and not line.lstrip().startswith("#"):
                k, v = line.split("=", 1)
                out[k.strip()] = v.strip()
    except OSError:
        pass
    return out


def _first_dir(cands):
    for c in cands:
        if _isdir(c):
            return c
    return ""


def _docker_containers():
    if not _have("docker"):
        return []
    r = run(["docker", "ps", "-a", "--format", "{{.Names}}\t{{.Image}}"], timeout=10)
    if not r.ok:
        return []
    return [tuple(l.split("\t", 1)) for l in r.out.splitlines() if "\t" in l]


def detect():
    d = cfgmod.DEFAULTS
    cfg, report, feats = {}, [], {}
    paths = {}

    def note(area, text, status="ok"):
        report.append(dict(area=area, text=text, status=status))

    iface = default_iface()
    if iface:
        cfg["public_iface"] = iface
        note("Network", f"Public interface: {iface} (default route)")
    else:
        note("Network", "No default route found, please pick the interface in Settings", "warn")
    fqdn = socket.getfqdn()
    if "." in fqdn and not fqdn.endswith((".localdomain", ".local", ".lan")):
        cfg.setdefault("alerts", {})["email_from"] = f"server-manager@{fqdn}"

    units = unit_files()

    apache = _have("apache2ctl") or _have("apache2")
    feats["apache"] = apache
    if apache:
        for key, p in (("apache_sites_available", "/etc/apache2/sites-available"), ("apache_sites_enabled", "/etc/apache2/sites-enabled"),
                       ("apache_log_dir", "/var/log/apache2")):
            if _isdir(p):
                paths[key] = p
        if _isdir("/etc/letsencrypt"):
            paths["letsencrypt"] = "/etc/letsencrypt"
        note("Apache", "Apache found (vhosts, logs and certificates are managed)")
    else:
        note("Apache", "Not installed, web server and certificate pages hidden", "info")

    mail = _isfile("/etc/postfix/main.cf")
    feats["mail"] = mail
    if mail:
        paths["postfix_dir"] = "/etc/postfix"
        for key, cands in (("dovecot_users", ("/etc/dovecot/users", "/etc/dovecot/passwd")), ("mail_vhosts", ("/var/mail/vhosts", "/var/vmail")),
                           ("mail_log", ("/var/log/mail.log", "/var/log/maillog"))):
            for c in cands:
                if os.path.exists(c):
                    paths[key] = c
                    break
        note("Mail", "Postfix found" + (", Dovecot-Benutzerdatei: " + paths["dovecot_users"] if "dovecot_users" in paths else ""))
    else:
        note("Mail", "No Postfix found, mail page hidden", "info")

    docker = _have("docker")
    feats["docker"] = docker
    note("Docker", "Docker found" if docker else "Not installed, Docker page hidden", "ok" if docker else "info")

    ufw = _have("ufw")
    nft = _have("nft")
    fw = _have("iptables") or ufw or nft
    feats["firewall"] = fw
    if fw:
        if _isfile("/etc/iptables/rules.v4"):
            paths["rules_v4"] = "/etc/iptables/rules.v4"
        what = "ufw" if ufw else "iptables" if _have("iptables") else "nftables"
        extra = "" if what != "iptables" or "rules_v4" in paths else " (no persistent rules file /etc/iptables/rules.v4, iptables-persistent is recommended)"
        note("Firewall", what + " gefunden" + extra, "ok" if not extra else "warn")
    else:
        note("Firewall", "No iptables, nftables or ufw found, firewall page hidden", "info")

    nginx = _have("nginx")
    feats["nginx"] = nginx
    if nginx:
        for key, p in (("nginx_sites_available", "/etc/nginx/sites-available"), ("nginx_sites_enabled", "/etc/nginx/sites-enabled"),
                       ("nginx_conf_d", "/etc/nginx/conf.d"), ("nginx_log_dir", "/var/log/nginx")):
            if _isdir(p):
                paths[key] = p
        note("Nginx", "Nginx found" + (", vHosts in " + paths["nginx_sites_enabled"] if "nginx_sites_enabled" in paths else ""))
    else:
        note("Nginx", "Not installed, Nginx page hidden", "info")

    f2b = _have("fail2ban-client")
    feats["fail2ban"] = f2b
    if f2b:
        for key, p in (("fail2ban_log", "/var/log/fail2ban.log"), ("auth_log", "/var/log/auth.log")):
            if _isfile(p):
                paths[key] = p
        note("Fail2ban", "Fail2ban found")
    else:
        note("Fail2ban", "Not installed, Fail2ban page hidden", "info")
    if _isfile("/var/log/letsencrypt/letsencrypt.log"):
        paths["letsencrypt_log"] = "/var/log/letsencrypt/letsencrypt.log"

    mc_dir = ""
    for c in MC_CANDIDATES:
        if _isfile(os.path.join(c, "server.properties")):
            mc_dir = c
            break
    if mc_dir:
        props = _read_props(os.path.join(mc_dir, "server.properties"))
        mc = dict(dir=mc_dir, user=_owner(mc_dir) or "minecraft")
        try:
            mc["port"] = int(props.get("server-port") or 25565)
        except ValueError:
            pass
        if _isfile("/etc/init.d/minecraft"):
            mc["init_script"] = "/etc/init.d/minecraft"
        cfg["minecraft"] = mc
        paths["minecraft"] = mc_dir
        note("Minecraft", f"Server found: {mc_dir} (user {mc['user']}, port {mc.get('port', 25565)})"
             + ("" if "init_script" in mc else " (no init script /etc/init.d/minecraft, adjust the start/stop buttons in Settings if needed)"),
             "ok" if "init_script" in mc else "warn")
    else:
        note("Minecraft", "No Minecraft server (server.properties) found, page hidden", "info")
    feats["minecraft"] = bool(mc_dir)

    containers = _docker_containers()
    jf = {}
    jf_c = next((n for n, img in containers if "jellyfin" in n.lower() or "jellyfin" in img.lower()), "")
    if "jellyfin.service" in units or jf_c:
        jf = dict(service="jellyfin" if "jellyfin.service" in units else "", container="" if "jellyfin.service" in units else jf_c)
        cfg["jellyfin"] = jf
        note("Media", "Jellyfin found (" + ("service" if jf["service"] else "container " + jf_c) + "). Enter the API key under Settings → Credentials")
    jd = _first_dir(("/opt/jdownloader", "/opt/JDownloader", "/opt/jd2", "/srv/jdownloader"))
    if jd:
        paths["jdownloader"] = jd
        note("Media", f"jDownloader found:  {jd}")
    media = _first_dir(MEDIA_CANDIDATES)
    if media:
        paths["media"] = media
        note("Media", f"Medienordner: {media}")
    feats["media"] = bool(jf or jd or media)
    if not feats["media"]:
        note("Media", "No Jellyfin, jDownloader or media folder found, media page hidden", "info")
    if media:
        cfg.setdefault("media_convert", {})["backup_dir"] = os.path.join(media, "_Backup_Original")

    if paths:
        cfg["paths"] = paths

    cat = copy.deepcopy(d["services"])
    svcs = {}
    for unit, meta in cat.items():
        if _unit_name(unit) in units or (unit == "ssh" and "sshd.service" in units):
            svcs[unit] = meta
    if "ssh" not in svcs and "sshd.service" in units:
        svcs["sshd"] = dict(cat["ssh"])
    cfg["services"] = svcs
    missing = sorted(set(cat) - set(svcs))
    note("Services", f"{len(svcs)} known services installed and monitored" + (f"; not installed:  {', '.join(missing)}" if missing else ""))
    if _isdir("/opt/netdata") or "netdata.service" in units:
        note("Services", "Netdata found (CPU temperature history)")

    cfg["features"] = feats
    return dict(config=cfg, features=feats, report=report, iface_options=interfaces(), at=int(time.time()))


def _flatten(d, prefix=""):
    out = {}
    for k, v in d.items():
        if isinstance(v, dict) and k not in cfgmod.FREEFORM:
            out.update(_flatten(v, prefix + k + "."))
        else:
            out[prefix + k] = v
    return out


def _unflatten(flat):
    out = {}
    for k, v in flat.items():
        node = out
        parts = k.split(".")
        for p in parts[:-1]:
            node = node.setdefault(p, {})
        node[parts[-1]] = v
    return out


def read_config_file():
    try:
        with open(cfgmod.CONFIG_PATH, encoding="utf-8") as fh:
            data = json.load(fh)
        return cfgmod._expand_dotted(data) if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def write_config_file(data):
    os.makedirs(cfgmod.DATA_DIR, mode=0o700, exist_ok=True)
    tmp = cfgmod.CONFIG_PATH + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        json.dump(data, fh, indent=2, ensure_ascii=False)
        fh.write("\n")
    if os.path.exists(cfgmod.CONFIG_PATH):
        try:
            shutil.copyfile(cfgmod.CONFIG_PATH, cfgmod.CONFIG_PATH + ".bak")
            os.chmod(cfgmod.CONFIG_PATH + ".bak", 0o600)
        except OSError:
            pass
    os.replace(tmp, cfgmod.CONFIG_PATH)


def merge_result(existing, result, force=False):
    cur = _flatten(existing)
    new = _flatten(result["config"])
    changed = []
    for k, v in new.items():
        if k in cur and not force and cur[k] != v:
            continue
        if cur.get(k) != v:
            cur[k] = v
            changed.append(k)
    cur["setup.detected_at"] = result["at"]
    return _unflatten(cur), changed


def write_config(force=False):
    res = detect()
    data, changed = merge_result(read_config_file(), res, force=force)
    write_config_file(data)
    cfgmod.reload()
    res["changed"] = changed
    return res


def first_run_needed():
    return not (cfgmod.CFG.get("setup") or {}).get("detected_at")
