import ipaddress
import re
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime

from flask import Blueprint, jsonify, request

from .. import auth
from ..auth import admin_only, client_ip
from ..config import CFG
from ..util import cached, run

bp = Blueprint("fail2ban", __name__, url_prefix="/api/f2b")

LOG_BYTES = 6_000_000
AUTH_BYTES = 3_000_000
JAIL_CONF = "/etc/fail2ban/jail.conf"
_pool = ThreadPoolExecutor(max_workers=6, thread_name_prefix="f2b")

RE_LOG = re.compile(r"^(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d),\d+ fail2ban\.(\w+)\s+\[\d+\]: (\w+)\s+(?:\[([^\]]+)\] )?(.*)$")
RE_BANTIME = re.compile(r"^(\S+)\s+(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d) \+ (-?\d+) = (\S+ \S+)")
RE_SSH_USER = re.compile(r"(?:Invalid user (\S+)|Failed \S+ for (?:invalid user )?(\S+)|Connection closed by (?:invalid|authenticating) user (\S+)) from (\S+)")


def _ts(s):
    try:
        return int(time.mktime(time.strptime(s[:19], "%Y-%m-%d %H:%M:%S")))
    except (ValueError, OverflowError):
        return 0


def _tail(path, nbytes):
    r = run(["tail", "-c", str(nbytes), path], timeout=20)
    return r.out.splitlines() if r.out else []


def _get(*args, timeout=10):
    return run(["fail2ban-client", "get", *args], timeout=timeout)


def _bullets(text):
    return [l.lstrip("- `|").strip() for l in text.splitlines() if l.strip().startswith(("-", "`-", "|-"))]


@cached(300)
def _jail_conf(jail):
    keys = ["maxretry", "findtime", "bantime", "bantime.increment", "ignoreip", "logpath", "actions", "failregex", "ignoreregex"]
    raw = dict(_pool.map(lambda k: (k, _get(jail, k).out.strip()), keys))
    actions = raw["actions"].splitlines()[-1].strip() if raw["actions"] else ""
    return dict(
        maxretry=_int(raw["maxretry"]), findtime=_int(raw["findtime"]), bantime=_int(raw["bantime"]),
        increment=raw["bantime.increment"].strip().lower() == "true",
        ignoreip=_bullets(raw["ignoreip"]), logpath=_bullets(raw["logpath"]),
        actions=[a.strip() for a in actions.split(",") if a.strip()],
        failregex=len(_bullets(raw["failregex"])), ignoreregex=len(_bullets(raw["ignoreregex"])),
    )


def _int(s):
    try:
        return int(str(s).strip())
    except ValueError:
        return None


@cached(600)
def _jail_files():
    import glob
    import configparser
    files = [JAIL_CONF] + sorted(glob.glob("/etc/fail2ban/jail.d/*.conf")) + ["/etc/fail2ban/jail.local"] + sorted(glob.glob("/etc/fail2ban/jail.d/*.local"))
    cp = configparser.RawConfigParser(strict=False, interpolation=None)
    cp.optionxform = str
    for f in files:
        r = run(["cat", f], timeout=5)
        if r.ok:
            try:
                cp.read_string(r.out)
            except configparser.Error:
                pass
    out = {}
    for s in cp.sections():
        out[s] = dict(cp.items(s))
        out[s]["_default"] = dict(cp.defaults())
    return out


def _clean(v):
    return re.sub(r"%\([^)]*\)s", "", v or "").strip()


def _jail_state(jail):
    s = run(["fail2ban-client", "status", jail], timeout=15).out
    g = lambda k: int((re.search(rf"{k}:\s*(\d+)", s) or [0, 0])[1])
    bans = []
    r = _get(jail, "banip", "--with-time", timeout=15)
    for line in r.out.splitlines():
        m = RE_BANTIME.match(line.strip())
        if m:
            bans.append(dict(ip=m.group(1), jail=jail, since=_ts(m.group(2)), duration=int(m.group(3)), until=_ts(m.group(4))))
    return dict(failed=g("Currently failed"), total_failed=g("Total failed"), banned=g("Currently banned"), total_banned=g("Total banned"), bans=bans)


def _status():
    r = run(["fail2ban-client", "status"], timeout=15)
    if not r.ok:
        return None, r.text[:300]
    m = re.search(r"Jail list:\s*(.*)", r.out)
    return [j.strip() for j in m.group(1).split(",") if j.strip()] if m else [], None


@cached(20)
def _log_events():
    found, bans = [], []
    for line in _tail(CFG["paths"]["fail2ban_log"], LOG_BYTES):
        m = RE_LOG.match(line)
        if not m:
            continue
        stamp, comp, level, jail, rest = m.groups()
        if not jail:
            continue
        if rest.startswith("Found "):
            if comp != "filter":
                continue
            ip = rest.split()[1].rstrip(",")
            found.append(dict(t=_ts(stamp), jail=jail, ip=ip))
        elif (comp == "actions" and rest.split(" ", 1)[0] in ("Ban", "Unban", "Restore")) or rest.startswith("Increase Ban"):
            parts = rest.split()
            if rest.startswith("Restore Ban"):
                kind, ip, extra = "restore", parts[2].rstrip(","), ""
            elif rest.startswith("Increase Ban"):
                kind, ip, extra = "increase", parts[2].rstrip(","), " ".join(parts[3:]).strip("()")
            elif parts[0] == "Ban":
                kind, ip, extra = "ban", parts[1].rstrip(","), ""
            else:
                kind, ip, extra = "unban", parts[1].rstrip(","), ""
            bans.append(dict(t=_ts(stamp), jail=jail, ip=ip, kind=kind, extra=extra))
    return found, bans


@cached(60)
def _ssh_users():
    users = {}
    for line in _tail("/var/log/auth.log", AUTH_BYTES):
        if "sshd" not in line:
            continue
        m = RE_SSH_USER.search(line)
        if m:
            u = m.group(1) or m.group(2) or m.group(3)
            ip = m.group(4)
            lst = users.setdefault(ip, [])
            if u not in lst:
                lst.append(u)
    return users


@cached(8)
def overview():
    jails, err = _status()
    if jails is None:
        return dict(running=False, error=err, jails=[], bans=[])
    states = dict(zip(jails, _pool.map(_jail_state, jails)))
    files = _jail_files()
    out_j, all_bans = [], []
    for n in jails:
        c = dict(_jail_conf(n))
        sec = files.get(n, {})
        c["filter"] = _clean(sec.get("filter")) or n
        c["port"] = _clean(sec.get("port"))
        c["backend"] = _clean(sec.get("backend") or sec.get("_default", {}).get("backend"))
        st = states[n]
        all_bans += st["bans"]
        out_j.append(dict(name=n, **{k: st[k] for k in ("failed", "total_failed", "banned", "total_banned")}, **c))
    active = set(jails)
    inactive = sorted(s for s in files if s not in active and s not in ("DEFAULT", "INCLUDES") and not s.startswith("_"))
    return dict(running=True, jails=out_j, bans=all_bans, inactive=inactive)


def _ignored(ip, entries):
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    for e in entries:
        try:
            if "-" in e and "/" not in e:
                lo, hi = (ipaddress.ip_address(x.strip()) for x in e.split("-", 1))
                if lo.version == a.version and lo <= a <= hi:
                    return True
            elif a.version == ipaddress.ip_network(e, strict=False).version and a in ipaddress.ip_network(e, strict=False):
                return True
        except ValueError:
            continue
    return False


@bp.get("/")
def api_overview():
    o = dict(overview())
    me = client_ip()
    now = int(time.time())
    from .. import scanblock
    admins = scanblock.admin_ips()
    me_admin = _ignored(me, admins)
    o["admin_ips"] = admins
    o["me"] = dict(ip=me, banned_in=[b["jail"] for b in o.get("bans", []) if b["ip"] == me], admin=me_admin,
                   ignored_in=[j["name"] for j in o.get("jails", []) if me_admin or _ignored(me, j.get("ignoreip", []))])
    o["now"] = now
    return jsonify(o)


@bp.get("/activity")
def api_activity():
    found, bans = _log_events()
    now = int(time.time())
    banned_now = {(b["ip"], b["jail"]) for b in overview().get("bans", [])}
    banned_ips = {ip for ip, _ in banned_now}
    users = _ssh_users()
    since24 = now - 86400
    f24 = [f for f in found if f["t"] >= since24]
    hours = {}
    for f in f24:
        h = (now - f["t"]) // 3600
        hours.setdefault(int(h), {}).setdefault(f["jail"], 0)
        hours[int(h)][f["jail"]] += 1
    series = [dict(h=h, jails=hours.get(h, {})) for h in range(23, -1, -1)]
    top = {}
    for f in f24:
        t = top.setdefault(f["ip"], dict(ip=f["ip"], n=0, jails=set(), last=0))
        t["n"] += 1
        t["jails"].add(f["jail"])
        t["last"] = max(t["last"], f["t"])
    top = sorted(top.values(), key=lambda t: -t["n"])[:15]
    for t in top:
        t["jails"] = sorted(t["jails"])
        t["banned"] = t["ip"] in banned_ips
        t["users"] = users.get(t["ip"], [])[:5]
    recent = []
    for f in reversed(found[-150:]):
        recent.append(dict(f, banned=(f["ip"], f["jail"]) in banned_now, users=(users.get(f["ip"], [])[:3] if f["jail"] == "sshd" else [])))
    per_jail = {}
    for f in f24:
        per_jail[f["jail"]] = per_jail.get(f["jail"], 0) + 1
    ban24 = {}
    for b in bans:
        if b["kind"] == "ban" and b["t"] >= since24:
            ban24[b["jail"]] = ban24.get(b["jail"], 0) + 1
    return jsonify(now=now, series=series, top=top, recent=recent, found24=len(f24), per_jail=per_jail, bans24=sum(ban24.values()),
                   ban24=ban24, history=list(reversed(bans[-120:])), covered_since=(found[0]["t"] if found else None))


def _ip():
    d = request.get_json(silent=True) or {}
    try:
        return str(ipaddress.ip_address(str(d.get("ip", "")).strip())), d
    except ValueError:
        return None, d


def _jail_names():
    return _status()[0] or []


def _after():
    _log_events.clear()
    _jail_conf.clear()
    overview.clear()


@bp.post("/unban")
@admin_only
def api_unban():
    ip, d = _ip()
    if not ip:
        return jsonify(error="Invalid IP address"), 400
    jail = d.get("jail")
    if jail:
        if jail not in _jail_names():
            return jsonify(error="Unbekannter Jail"), 400
        r = run(["fail2ban-client", "set", jail, "unbanip", ip], timeout=15)
    else:
        r = run(["fail2ban-client", "unban", ip], timeout=15)
    _after()
    auth.audit("fail2ban.unban", f"{ip} ({jail or 'all jails'})", r.ok)
    return jsonify(ok=r.ok, output=r.text)


@bp.post("/unban-all")
@admin_only
def api_unban_all():
    d = request.get_json(silent=True) or {}
    jail = d.get("jail")
    if jail:
        if jail not in _jail_names():
            return jsonify(error="Unbekannter Jail"), 400
        ips = [b["ip"] for b in _jail_state(jail)["bans"]]
        rs = [run(["fail2ban-client", "set", jail, "unbanip", ip], timeout=15) for ip in ips]
        ok, n = all(r.ok for r in rs), len(ips)
    else:
        r = run(["fail2ban-client", "unban", "--all"], timeout=60)
        ok = r.ok
        n = _int(r.out.strip().splitlines()[-1]) if r.out.strip() else 0
    _after()
    auth.audit("fail2ban.unban_all", f"{jail or 'all jails'}: {n} IP(s)", ok)
    return jsonify(ok=ok, count=n)


@bp.post("/ban")
@admin_only
def api_ban():
    ip, d = _ip()
    if not ip:
        return jsonify(error="Invalid IP address"), 400
    jail = d.get("jail")
    if jail not in _jail_names():
        return jsonify(error="Unbekannter Jail"), 400
    if ip == client_ip():
        return jsonify(error="That is your own address, you would lock yourself out"), 400
    if ipaddress.ip_address(ip).is_loopback:
        return jsonify(error="Loopback cannot be banned"), 400
    r = run(["fail2ban-client", "set", jail, "banip", ip], timeout=15)
    _after()
    auth.audit("fail2ban.ban", f"{ip} ({jail})", r.ok)
    return jsonify(ok=r.ok, output=r.text)
