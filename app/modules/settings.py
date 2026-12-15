import os
import re

from flask import Blueprint, Response, jsonify, request

from .. import auth, backup, cloudflare, detect, features, plugins, scanblock, secrets_store, version
from .. import config as cfgmod
from ..auth import admin_only
from ..config import CFG, DEFAULTS

bp = Blueprint("settings", __name__, url_prefix="/api/settings")

# type: str | path | int | float | bool | lines (list, one per line) | iface
FIELDS = [
    ("General", "public_iface", "iface", "Public network interface", "Empty means automatic (interface of the default route). Used for firewall rules and the network display."),
    ("General", "secure_cookies", "bool", "Cookies over HTTPS only", "Turn on as soon as the manager runs behind TLS (Apache or another reverse proxy)."),
    ("General", "session_hours", "int", "Session length (hours)", ""),
    ("General", "trusted_proxies", "lines", "Trusted proxies", "Addresses whose X-Forwarded-For header is trusted (one per line)."),
    ("General", "netdata_url", "str", "Netdata-URL", "Optional: local Netdata API for the temperature history."),
    ("General", "selfupdate.check", "bool", "Check for a new version", "Asks the public GitHub API at most every 6 hours whether the repository is newer (display only, no credentials)."),
    ("General", "selfupdate.repo", "str", "Repository to check", "Empty means taken from the git remote \"origin\"; otherwise owner/name."),
    ("General", "firewall.backend", "str", "Firewall system", "auto, iptables, nftables or ufw. \"auto\" detects it itself."),
    ("General", "own_networks", "lines", "Own networks (never ban)", "In addition to this server's addresses and private networks, for example 203.0.113.0/24."),
    ("Paths", "paths.apache_sites_available", "path", "Apache: sites-available", ""),
    ("Paths", "paths.apache_sites_enabled", "path", "Apache: sites-enabled", ""),
    ("Paths", "paths.apache_log_dir", "path", "Apache: Log-Verzeichnis", ""),
    ("Paths", "paths.letsencrypt", "path", "Let's Encrypt", ""),
    ("Paths", "paths.letsencrypt_log", "path", "Let's-Encrypt-Log", ""),
    ("Paths", "paths.postfix_dir", "path", "Postfix-Verzeichnis", ""),
    ("Paths", "paths.dovecot_users", "path", "Dovecot-Benutzerdatei", ""),
    ("Paths", "paths.mail_vhosts", "path", "Mail-Verzeichnis (vhosts)", ""),
    ("Paths", "paths.mail_log", "path", "Mail-Log", ""),
    ("Paths", "paths.fail2ban_log", "path", "Fail2ban-Log", ""),
    ("Paths", "paths.auth_log", "path", "Auth-/SSH-Log", ""),
    ("Paths", "paths.rules_v4", "path", "Persistent iptables rules", ""),
    ("Paths", "paths.media", "path", "Media library", "Root folder for the file manager, statistics and conversion."),
    ("Paths", "paths.jdownloader", "path", "jDownloader", ""),
    ("Paths", "media_convert.backup_dir", "path", "Backup of originals (conversion)", "Empty means the subfolder _Backup_Original of the media library."),
    ("Paths", "media_dirs", "lines", "Media subfolders", "Subfolders of the library that are scanned (empty means all)."),
    ("Minecraft", "minecraft.dir", "path", "Server directory", ""),
    ("Minecraft", "minecraft.user", "str", "User", "Unix user the server runs as."),
    ("Minecraft", "minecraft.screen", "str", "Screen session", "Name of the screen session used for console commands."),
    ("Minecraft", "minecraft.port", "int", "Port", ""),
    ("Minecraft", "minecraft.init_script", "path", "Init script", "Script with start/stop/restart."),
    ("Minecraft", "minecraft.backup_max_age_hours", "int", "Backup alert after (hours)", ""),
    ("Jellyfin", "jellyfin.url", "str", "URL", "Local address, for example http://127.0.0.1:8096. The API key goes under Credentials."),
    ("Jellyfin", "jellyfin.service", "str", "systemd service", "Leave empty if Jellyfin runs as a Docker container."),
    ("Jellyfin", "jellyfin.container", "str", "Docker-Container", "Leave empty if Jellyfin runs as a service."),
    ("Alerts", "alerts.enabled", "bool", "Notifications enabled", "Mail or webhook on critical states and new Docker images."),
    ("Alerts", "alerts.email_to", "str", "Recipient (email)", "Empty means no mail. Sent through /usr/sbin/sendmail (for example Postfix)."),
    ("Alerts", "alerts.email_from", "str", "Absender (E-Mail)", ""),
    ("Alerts", "alerts.min_minutes_between", "int", "Minimum time between alerts (minutes)", ""),
    ("Alerts", "alerts.docker_updates", "bool", "Notify about new Docker images", ""),
    ("Thresholds", "thresholds.disk_warn", "int", "Festplatte: Warnung (%)", ""),
    ("Thresholds", "thresholds.disk_crit", "int", "Festplatte: kritisch (%)", ""),
    ("Thresholds", "thresholds.mem_warn", "int", "Arbeitsspeicher: Warnung (%)", ""),
    ("Thresholds", "thresholds.mem_crit", "int", "Arbeitsspeicher: kritisch (%)", ""),
    ("Thresholds", "thresholds.temp_warn", "int", "Temperatur: Warnung (°C)", ""),
    ("Thresholds", "thresholds.temp_crit", "int", "Temperatur: kritisch (°C)", ""),
    ("Thresholds", "thresholds.cert_warn_days", "int", "Certificate: warning (days)", ""),
    ("Thresholds", "thresholds.cert_crit_days", "int", "Certificate: critical (days)", ""),
]
FIELD = {f[1]: f for f in FIELDS}


def _get(key, root=None):
    node = CFG if root is None else root
    for p in key.split("."):
        if not isinstance(node, dict) or p not in node:
            return None
        node = node[p]
    return node


def _coerce(typ, v):
    if typ == "bool":
        if isinstance(v, bool):
            return v
        raise ValueError("Yes/no expected")
    if typ == "int":
        try:
            n = int(v)
        except (TypeError, ValueError):
            raise ValueError("Whole number expected")
        if not 0 <= n <= 10_000_000:
            raise ValueError("Number outside the allowed range")
        return n
    if typ == "lines":
        if isinstance(v, str):
            v = v.splitlines()
        if not isinstance(v, list) or len(v) > 500:
            raise ValueError("List expected")
        out = []
        for x in v:
            x = str(x).strip()
            if x:
                if len(x) > 300 or "\x00" in x:
                    raise ValueError("Invalid list entry")
                out.append(x)
        return out
    v = "" if v is None else str(v).strip()
    if len(v) > 500 or any(c in v for c in "\x00\r\n"):
        raise ValueError("Invalid text")
    if typ == "path" and v and not v.startswith("/"):
        raise ValueError("Absolute path expected (starts with /)")
    if typ == "path" and ".." in v.split("/"):
        raise ValueError("Path must not contain \"..\"")
    return v


def _view():
    groups = {}
    for grp, key, typ, label, hint in FIELDS:
        val = _get(key)
        dflt = _get(key, DEFAULTS)
        item = dict(key=key, type=typ, label=label, hint=hint, value=val, default=dflt, modified=val != dflt)
        if typ == "path" and val:
            item["exists"] = os.path.exists(val)
        if typ == "iface":
            item["options"] = detect.interfaces()
            item["effective"] = val or detect.default_iface()
        groups.setdefault(grp, []).append(item)
    return groups


@bp.get("/")
def overview():
    feats = {f: dict(label=lbl, enabled=features.enabled(f)) for f, (lbl, _) in features.FEATURES.items()}
    out = dict(version=version.summary(admin=(auth.current_user() or {}).get("role") == "admin"), secure_cookies=bool(CFG.get("secure_cookies")), features=feats, hidden_pages=features.hidden_pages(), plugins=plugins.summary(), admin_ips_managed=plugins.provides("admin_ips"), log_dirs=dict(CFG["paths"].get("extra_log_dirs") or {}))
    if (auth.current_user() or {}).get("role") != "admin":
        return jsonify(out)
    st = secrets_store.status()
    legacy = cloudflare.legacy_available()
    out.update(groups=_view(), secrets=[dict(name=n, label=lbl, hint=h, set=st[n], adoptable=(not st[n]) and legacy.get(n, False)) for n, (lbl, h) in secrets_store.NAMES.items()],
               services=_services_view(), service_groups=SERVICE_GROUPS,
               admin_ips=scanblock.admin_ips(), detected_at=(CFG.get("setup") or {}).get("detected_at"),
               config_error=cfgmod.STATUS.get("error"), unknown=cfgmod.STATUS.get("unknown"),
               restart_needed=cfgmod.STATUS.get("restart_needed"), config_path=cfgmod.CONFIG_PATH, secrets_path=secrets_store.PATH)
    return jsonify(out)


SERVICE_GROUPS = ["web", "mail", "db", "docker", "security", "media", "system", "game", "other"]
SERVICE_FLAGS = ("protected", "oneshot", "timer")


def _unit_files():
    from ..util import cached, run

    @cached(60)
    def _list():
        r = run(["systemctl", "list-unit-files", "--no-legend", "--no-pager", "--plain"], sudo=False, timeout=15)
        return {l.split()[0] for l in r.out.splitlines() if l.split()} if r.ok else set()
    return _list()


def _services_view():
    known = _unit_files()
    out = []
    for unit, meta in CFG["services"].items():
        base = unit if re.search(r"\.(service|timer|socket|mount)$", unit) else unit + ".service"
        tmpl = re.sub(r"@[^.]*(?=\.)", "@", base)
        out.append(dict(unit=unit, label=meta.get("label", unit), group=meta.get("group", "other"), alias=meta.get("alias", ""),
                        flags=[f for f in SERVICE_FLAGS if meta.get(f)], missing=bool(known) and base not in known and tmpl not in known))
    return out


@bp.post("/services")
@admin_only
def save_services():
    from ..util import valid_unit
    items = (request.get_json(silent=True) or {}).get("services")
    if not isinstance(items, list) or len(items) > 300:
        return jsonify(error="List expected"), 400
    new = {}
    for it in items:
        if not isinstance(it, dict):
            return jsonify(error="Invalid entry"), 400
        unit = str(it.get("unit", "")).strip()
        if not unit or len(unit) > 100 or not valid_unit(unit):
            return jsonify(error=f"Invalid unit name: {unit[:60]}"), 400
        label = str(it.get("label") or unit).strip()[:80]
        group = str(it.get("group") or "other").strip()
        if not re.fullmatch(r"[a-z0-9_-]{1,20}", group):
            return jsonify(error=f"{unit}: group may only contain lowercase letters, digits, - and _"), 400
        meta = {"label": label, "group": group}
        for fl in it.get("flags") or []:
            if fl not in SERVICE_FLAGS:
                return jsonify(error=f"{unit}: unknown property {fl}"), 400
            meta[fl] = True
        alias = str(it.get("alias") or "").strip()
        if alias:
            if not valid_unit(alias):
                return jsonify(error=f"{unit}: invalid alias"), 400
            meta["alias"] = alias
        if unit in new:
            return jsonify(error=f"{unit} appears twice"), 400
        new[unit] = meta
    data = detect.read_config_file()
    data["services"] = new
    detect.write_config_file(data)
    cfgmod.reload()
    auth.audit("settings.services", f"{len(new)} services")
    return jsonify(ok=True, count=len(new))


@bp.post("/adopt-cloudflare")
@admin_only
def adopt_cloudflare():
    try:
        taken = cloudflare.adopt_legacy()
    except ValueError as e:
        return jsonify(error=str(e)), 400
    if not taken:
        return jsonify(error="Nothing to adopt was found in the Fail2ban file"), 404
    auth.audit("settings.secret", "Cloudflare adopted from the Fail2ban file: " + ", ".join(taken))
    return jsonify(ok=True, taken=taken)


@bp.get("/version")
def get_version():
    return jsonify(version.summary(admin=(auth.current_user() or {}).get("role") == "admin"))


@bp.post("/version/check")
@admin_only
def check_version():
    return jsonify(update=version.update_info(force=True))


@bp.post("/backup")
@admin_only
def make_backup():
    pw = (request.get_json(silent=True) or {}).get("passphrase")
    try:
        blob = backup.create(pw)
    except backup.BackupError as e:
        return jsonify(error=str(e)), 400
    auth.audit("settings.backup", f"{len(blob)} Byte")
    name = "server-manager-" + __import__("time").strftime("%Y%m%d-%H%M") + ".smbk"
    return Response(blob, mimetype="application/octet-stream", headers={"Content-Disposition": f'attachment; filename="{name}"', "Cache-Control": "no-store"})


@bp.post("/config")
@admin_only
def save_config():
    values = (request.get_json(silent=True) or {}).get("values")
    if not isinstance(values, dict) or not values:
        return jsonify(error="No values given"), 400
    clean = {}
    for k, v in values.items():
        f = FIELD.get(k)
        if not f:
            return jsonify(error=f"Unknown setting: {k}"), 400
        try:
            clean[k] = _coerce("str" if f[2] == "iface" else f[2], v)
        except ValueError as e:
            return jsonify(error=f"{f[3]}: {e}"), 400
    if "public_iface" in clean and clean["public_iface"] and clean["public_iface"] not in detect.interfaces():
        return jsonify(error="This network interface does not exist on the server"), 400
    data = detect.read_config_file()
    flat = detect._flatten(data)
    flat.update(clean)
    detect.write_config_file(detect._unflatten(flat))
    cfgmod.reload()
    auth.audit("settings.save", ", ".join(sorted(clean)))
    return jsonify(ok=True, changed=sorted(clean), restart_needed=cfgmod.STATUS.get("restart_needed"))


@bp.post("/features")
@admin_only
def save_features():
    body = (request.get_json(silent=True) or {}).get("features")
    if not isinstance(body, dict) or any(k not in features.FEATURES or not isinstance(v, bool) for k, v in body.items()):
        return jsonify(error="Invalid input"), 400
    data = detect.read_config_file()
    cur = dict(data.get("features") or CFG.get("features") or {})
    cur.update(body)
    data["features"] = cur
    detect.write_config_file(data)
    cfgmod.reload()
    auth.audit("settings.features", ", ".join(f"{k}={'on' if v else 'off'}" for k, v in sorted(body.items())))
    return jsonify(ok=True)


@bp.post("/secret")
@admin_only
def save_secret():
    b = request.get_json(silent=True) or {}
    name = b.get("name")
    if name not in secrets_store.NAMES:
        return jsonify(error="Unknown secret"), 400
    try:
        if b.get("delete"):
            secrets_store.delete(name)
            auth.audit("settings.secret", f"{name}: deleted")
        else:
            secrets_store.set_value(name, b.get("value"))
            auth.audit("settings.secret", f"{name}: gesetzt")
    except ValueError as e:
        return jsonify(error=str(e)), 400
    try:
        from ..util import clear_cache
        clear_cache()
    except Exception:
        pass
    return jsonify(ok=True, set=secrets_store.status()[name])


IP_LINE = re.compile(r"^[0-9a-fA-F:.]+(/\d{1,3})?$")


@bp.post("/admin-ips")
@admin_only
def save_admin_ips():
    import ipaddress
    if plugins.provides("admin_ips"):
        return jsonify(error="The admin addresses are managed by a plugin (see the Admin IPs page)"), 409
    ips = (request.get_json(silent=True) or {}).get("ips")
    if not isinstance(ips, list) or len(ips) > 100:
        return jsonify(error="List expected"), 400
    clean = []
    for x in ips:
        x = str(x).split("#")[0].strip()
        if not x:
            continue
        try:
            net = ipaddress.ip_network(x, strict=False)
        except ValueError:
            return jsonify(error=f"Not a valid address: {x[:60]}"), 400
        if net.num_addresses > 2 ** (8 if net.version == 4 else 64):
            return jsonify(error=f"{x}: network too large"), 400
        clean.append(str(net.network_address) if net.num_addresses == 1 else str(net))
    path = scanblock.ADMIN_FILE
    try:
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as fh:
            fh.write("# Admin addresses (never banned), managed by Server Manager (Settings)\n" + "".join(c + "\n" for c in clean))
        os.chmod(path, 0o644)
    except OSError as e:
        return jsonify(error=f"{path} not writable: {e.strerror}"), 500
    auth.audit("settings.admin_ips", f"{len(clean)} address(es)")
    return jsonify(ok=True, ips=clean, note="For Fail2ban also add them to jail.local under ignoreip, unless Fail2ban already reads this file.")


@bp.post("/detect")
@admin_only
def run_detect():
    b = request.get_json(silent=True) or {}
    if b.get("apply"):
        res = detect.write_config(force=bool(b.get("force")))
        auth.audit("settings.detect", f"applied ({len(res.get('changed', []))} values, force={bool(b.get('force'))})")
    else:
        res = detect.detect()
        _, changed = detect.merge_result(detect.read_config_file(), res, force=bool(b.get("force")))
        res["changed"] = changed
    res.pop("config", None)
    return jsonify(res)


def checks():
    return []
