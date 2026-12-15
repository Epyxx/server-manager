import copy
import json
import os
import time

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DATA_DIR = os.environ.get("SM_DATA_DIR", os.path.join(BASE_DIR, "data"))

DEFAULTS = {
    "listen_host": "127.0.0.1",
    "listen_port": 8437,
    "secure_cookies": False,
    "trusted_proxies": ["127.0.0.1", "::1"],
    "session_hours": 12,
    "public_iface": "",
    "hostname_probe_timeout": 4,
    "netdata_url": "http://127.0.0.1:19999",

    "services": {
        "apache2":              {"label": "Apache web server",   "group": "web"},
        "nginx":                {"label": "Nginx web server",    "group": "web"},
        "postfix@-":            {"label": "Postfix (SMTP)",     "group": "mail", "alias": "postfix"},
        "dovecot":              {"label": "Dovecot (IMAP)",     "group": "mail"},
        "rspamd":               {"label": "Rspamd (spam filter)", "group": "mail"},
        "opendkim":             {"label": "OpenDKIM",           "group": "mail"},
        "mariadb":              {"label": "MariaDB",            "group": "db"},
        "redis-server":         {"label": "Redis",              "group": "db"},
        "docker":               {"label": "Docker Engine",      "group": "docker"},
        "fail2ban":             {"label": "Fail2ban",           "group": "security"},
        "netfilter-persistent": {"label": "Firewall persistence", "group": "security", "oneshot": True},
        "ssh":                  {"label": "OpenSSH",            "group": "security", "protected": True},
        "jdownloader":          {"label": "jDownloader",        "group": "media"},
        "jellyfin":             {"label": "Jellyfin",           "group": "media"},
        "netdata":              {"label": "Netdata",            "group": "system"},
        "cron":                 {"label": "Cron",               "group": "system"},
        "certbot.timer":        {"label": "Certbot renewal", "group": "web", "timer": True},
    },

    "paths": {
        "apache_sites_available": "/etc/apache2/sites-available",
        "apache_sites_enabled": "/etc/apache2/sites-enabled",
        "apache_log_dir": "/var/log/apache2",
        "nginx_sites_available": "/etc/nginx/sites-available",
        "nginx_sites_enabled": "/etc/nginx/sites-enabled",
        "nginx_conf_d": "/etc/nginx/conf.d",
        "nginx_log_dir": "/var/log/nginx",
        "extra_log_dirs": {},
        "letsencrypt": "/etc/letsencrypt",
        "postfix_dir": "/etc/postfix",
        "dovecot_users": "/etc/dovecot/users",
        "mail_vhosts": "/var/mail/vhosts",
        "mail_log": "/var/log/mail.log",
        "fail2ban_log": "/var/log/fail2ban.log",
        "auth_log": "/var/log/auth.log",
        "letsencrypt_log": "/var/log/letsencrypt/letsencrypt.log",
        "rules_v4": "/etc/iptables/rules.v4",
        "minecraft": "/opt/minecraft",
        "jdownloader": "/opt/jdownloader",
        "media": "/srv/media",
    },

    "minecraft": {
        "user": "minecraft",
        "screen": "minecraft",
        "dir": "/opt/minecraft",
        "port": 25565,
        "init_script": "/etc/init.d/minecraft",
        "backup_max_age_hours": 26,
    },
    "jellyfin": {
        "url": "http://127.0.0.1:8096",
        "api_key": "",
        "service": "jellyfin",
        "container": "jellyfin",
    },
    "media_dirs": [],
    "media_convert": {"backup_dir": "", "crf": 23, "preset": "medium",
                      "cpu_limit": 30,
                      "threads": None},

    "firewall": {"known_public_ports": None, "backend": "auto"},

    "thresholds": {
        "disk_warn": 85, "disk_crit": 95,
        "mem_warn": 90, "mem_crit": 97,
        "swap_warn": 60, "swap_crit": 90,
        "load_warn_factor": 1.0, "load_crit_factor": 2.0,
        "temp_warn": 75, "temp_crit": 90,
        "heat_warn": 90, "heat_crit": 95, "heat_minutes": 5, "heat_throttle_crit_pct": 10,
        "cert_warn_days": 21, "cert_crit_days": 7,
        "mail_queue_warn": 50, "mail_queue_crit": 200,
        "cpu_pressure_warn": 25, "cpu_pressure_crit": 60,
        "unclean_boot_warn_days": 2,
    },

    "vulns": {"enabled": True, "check_hours": 4, "crit_days": 14, "epss_high": 0.5, "epss_medium": 0.1,
              "ignore_sources": [],
              "ignore_cves": []},

    "alerts": {
        "enabled": False,
        "email_to": "",
        "email_from": "server-manager@localhost",
        "webhook_url": "",
        "min_minutes_between": 30,
        "docker_updates": True,
    },

    "updates": {
        "check_hours": 6,
        "plugin_channels": ["release"],
        "upgrade_backup_dir": "/var/backups/minecraft-upgrades",
        "docker_no_update": [],
        "rollback_days": 14,
        "docker_guarded": ["node"],
        "keep_upgrade_backups": 2,
        "countdown_seconds": 60,
        "start_timeout": 900,
        "plugin_sources": {"Vault": {"github": "MilkBowl/Vault"}, "BlockLocker": {"github": "rutgerkok/BlockLocker"},
                           "CyberWorldReset": {"github": "Kihsomray/CyberWorldReset", "prereleases": True, "mc": "1.8 - 26.3"},
                           "Essentials": {"jenkins": "https://ci.ender.zone/job/EssentialsX", "artifact": "^EssentialsX-\\d", "mc": "1.8.8 - 26.3"},
                           "EssentialsChat": {"jenkins": "https://ci.ender.zone/job/EssentialsX", "artifact": "^EssentialsXChat-\\d", "mc": "1.8.8 - 26.3"}},
    },

    "monitor": {"enabled": True, "interval_seconds": 30, "metrics_interval_seconds": 10},

    "features": {},
    "selfupdate": {"check": True, "repo": "", "branch": "main"},
    "setup": {"detected_at": None},
    "own_networks": [],
}


def _merge(base, over):
    for k, v in over.items():
        if isinstance(v, dict) and isinstance(base.get(k), dict) and k != "services":
            _merge(base[k], v)
        else:
            base[k] = v
    return base


CONFIG_PATH = os.path.join(DATA_DIR, "config.json")
RESTART_KEYS = ("listen_host", "listen_port")
STATUS = {"mtime": None, "loaded": None, "error": None, "restart_needed": [], "unknown": []}
_hooks = []


FREEFORM = ("services", "extra_log_dirs", "plugin_sources", "features")


def _expand_dotted(data):
    out = {}
    for k, v in data.items():
        if isinstance(v, dict):
            v = _expand_dotted(v)
        parts = k.split(".") if isinstance(k, str) and "." in k and k.split(".")[0] in DEFAULTS else [k]
        node = out
        for part in parts[:-1]:
            node = node.setdefault(part, {})
        if isinstance(v, dict) and isinstance(node.get(parts[-1]), dict):
            _merge(node[parts[-1]], v)
        else:
            node[parts[-1]] = v
    return out


def unknown_keys(data, defaults=None, prefix=""):
    defaults = DEFAULTS if defaults is None else defaults
    bad = []
    for k, v in data.items():
        if k not in defaults:
            bad.append(prefix + k)
        elif isinstance(v, dict) and isinstance(defaults[k], dict) and k not in FREEFORM:
            bad += unknown_keys(v, defaults[k], prefix + k + ".")
    return bad


def load():
    cfg = copy.deepcopy(DEFAULTS)
    if os.path.exists(CONFIG_PATH):
        with open(CONFIG_PATH, encoding="utf-8") as fh:
            data = json.load(fh)
        if not isinstance(data, dict):
            raise ValueError("config.json must be a JSON object")
        data = _expand_dotted(data)
        STATUS["unknown"] = unknown_keys(data)
        _merge(cfg, data)
    else:
        STATUS["unknown"] = []
    return cfg


def _stamp():
    try:
        st = os.stat(CONFIG_PATH)
        return (st.st_mtime_ns, st.st_size)
    except OSError:
        return None


CFG = {}


def _apply(new):
    for k, v in new.items():
        CFG[k] = v
    for k in [k for k in CFG if k not in new]:
        del CFG[k]


def on_reload(fn):
    _hooks.append(fn)


def check_reload():
    stamp = _stamp()
    if stamp == STATUS["mtime"]:
        return False
    STATUS["mtime"] = stamp
    try:
        new = load()
    except Exception as e:
        STATUS["error"] = f"{type(e).__name__}: {e}"
        return False
    _apply(new)
    STATUS.update(loaded=time.time(), error=None,
                  restart_needed=sorted(k for k in RESTART_KEYS if BOOT.get(k) != CFG.get(k)))
    for fn in _hooks:
        try:
            fn()
        except Exception:
            pass
    return True


def refresh():
    _apply(load())
    return CFG


def reload():
    STATUS["mtime"] = None
    check_reload()
    return CFG


def _boot():
    global BOOT
    try:
        _apply(load())
        STATUS["error"] = None
    except Exception as e:
        raise SystemExit(f"config.json is invalid ({CONFIG_PATH}): {e}")
    STATUS.update(mtime=_stamp(), loaded=time.time())
    BOOT = {k: CFG.get(k) for k in RESTART_KEYS}


BOOT = {}
_boot()
