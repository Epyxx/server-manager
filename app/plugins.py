import copy
import importlib.util
import json
import logging
import os
import re
import stat
import sys

from . import config as cfgmod

log = logging.getLogger("plugins")
NAME_RE = re.compile(r"^[a-z][a-z0-9_]{1,30}$")
BUILTIN = {"system", "services", "jobs", "logs", "configfiles", "dashboard", "apache", "certs", "mail", "docker", "firewall", "minecraft",
           "media", "medialib", "mediaconvert", "hwhealth", "updates", "mcupgrade", "vulns", "fail2ban", "weblogs", "scanblock", "settings",
           "screenutil", "twitchtoken_"}
LOADED = {}
_state = {"done": False}


def plugins_dir():
    return os.environ.get("SM_PLUGINS_DIR") or os.path.join(cfgmod.DATA_DIR, "plugins")


def _safe(path):
    try:
        st = os.lstat(path)
    except OSError:
        return False
    return st.st_uid in (0, os.getuid()) and not st.st_mode & (stat.S_IWGRP | stat.S_IWOTH)


def _inside(base, rel):
    full = os.path.realpath(os.path.join(base, rel))
    return full if full == base or full.startswith(base + os.sep) else None


def _load_one(root, name):
    d = os.path.join(root, name)
    info = dict(name=name, title=name, dir=d, module=None, scripts=[], provides=[], error=None)
    try:
        if not NAME_RE.match(name) or name in BUILTIN:
            raise ValueError("invalid or reserved name")
        base = os.path.realpath(d)
        if not _safe(d) or not _safe(os.path.join(d, "plugin.json")):
            raise PermissionError("folder or plugin.json is not owned by root or the manager user, or is writable by others")
        man = json.load(open(os.path.join(d, "plugin.json"), encoding="utf-8"))
        info["title"] = str(man.get("title") or name)
        info["provides"] = [str(x) for x in man.get("provides", [])]
        for rel in man.get("scripts", []):
            p = _inside(base, rel)
            if not p or not os.path.isfile(p) or not _safe(p):
                raise ValueError(f"script {rel!r} is missing or unsafe")
            info["scripts"].append(p)
        defaults = man.get("config_defaults") or {}
        if not isinstance(defaults, dict) or any(k in cfgmod.DEFAULTS for k in defaults):
            raise ValueError("config_defaults may only contain new top-level keys")
        mod_rel = man.get("module")
        if mod_rel:
            p = _inside(base, mod_rel)
            if not p or not os.path.isfile(p) or not _safe(p):
                raise ValueError(f"module {mod_rel!r} is missing or unsafe")
            spec = importlib.util.spec_from_file_location(f"app.modules.{name}", p)
            mod = importlib.util.module_from_spec(spec)
            for k, v in defaults.items():
                cfgmod.DEFAULTS[k] = copy.deepcopy(v)
            cfgmod.refresh()
            sys.modules[spec.name] = mod
            try:
                spec.loader.exec_module(mod)
            except BaseException:
                sys.modules.pop(spec.name, None)
                raise
            info["module"] = mod
        else:
            for k, v in defaults.items():
                cfgmod.DEFAULTS[k] = copy.deepcopy(v)
    except Exception as e:
        info["error"] = f"{type(e).__name__}: {e}"
        info["module"], info["scripts"] = None, []
        log.error("Plugin %s not loaded: %s", name, info["error"])
    return info


def load_all():
    if _state["done"]:
        return LOADED
    _state["done"] = True
    root = plugins_dir()
    try:
        names = sorted(n for n in os.listdir(root) if os.path.isfile(os.path.join(root, n, "plugin.json")))
    except OSError:
        return LOADED
    if not _safe(root):
        log.error("Plugin folder %s is writable by others or owned by another user, no plugins loaded", root)
        return LOADED
    for n in names:
        LOADED[n] = _load_one(root, n)
    cfgmod.refresh()
    return LOADED


def register_blueprints(app):
    for n, i in LOADED.items():
        bp = getattr(i["module"], "bp", None)
        if bp is not None:
            try:
                app.register_blueprint(bp)
            except Exception as e:
                i["error"] = f"{type(e).__name__}: {e}"
                log.error("Plugin %s: blueprint not registered: %s", n, e)


def providers():
    return [n for n, i in LOADED.items() if i["module"] is not None and callable(getattr(i["module"], "checks", None))]


def provides(feature):
    return any(feature in i["provides"] and not i["error"] for i in LOADED.values())


def scripts_js():
    out = []
    for n, i in LOADED.items():
        for p in i["scripts"]:
            try:
                out.append(f"/* Plugin {n}: {os.path.basename(p)} */\n" + open(p, encoding="utf-8").read())
            except OSError:
                pass
    return "\n".join(out)


def summary():
    return [dict(name=n, title=i["title"], error=i["error"], provides=i["provides"]) for n, i in LOADED.items()]


def _hook(name):
    for n, i in LOADED.items():
        f = getattr(i["module"], name, None) if i["module"] is not None else None
        if callable(f):
            yield n, f


def log_sources():
    out = []
    for n, f in _hook("log_sources"):
        try:
            out += f()
        except Exception:
            log.exception("Plugin %s: log_sources", n)
    return out


def read_log(kind, name, lines, grep):
    for n, f in _hook("read_log"):
        r = f(kind, name, lines, grep)
        if r is not None:
            return r
    return None


def config_files(add, configfiles):
    for n, f in _hook("config_files"):
        try:
            f(add, configfiles)
        except Exception:
            log.exception("Plugin %s: config_files", n)
