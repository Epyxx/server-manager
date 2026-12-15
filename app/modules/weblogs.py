import bisect
import calendar
import collections
import gzip
import os
import pickle
import re
import threading
import time

from flask import Blueprint, jsonify, request

from .. import geoip
from ..config import CFG, DATA_DIR
from ..util import cached, listdir

bp = Blueprint("weblogs", __name__, url_prefix="/api/weblogs")

RANGES = {"24h": 24, "7d": 168}
FILE_RE = re.compile(r"^(access|error)_(.+?)\.log(?:\.(\d+)(?:\.gz)?)?$")
ACCESS_RE = re.compile(r'^(\S+) \S+ \S+ \[([^\]]+)\] "((?:[^"\\]|\\.)*)" (\d{3}) (\S+) "(?:[^"\\]|\\.)*" "((?:[^"\\]|\\.)*)"(?: (\d+))?')
REQ_RE = re.compile(r"^([A-Z]+) (\S+)")
ERROR_RE = re.compile(r"^\[([^\]]+)\] \[([^:\]]+):([^\]]+)\](?: \[pid \d+(?::tid \d+)?\])?(?: \[client ([^\]]+)\])? ?(.*)$")
MONTHS = {m: i for i, m in enumerate(["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"], 1)}
INTERNAL_IPS = {"127.0.0.1", "::1"}
BOT_RE = re.compile(r"bot|crawl|spider|slurp|facebookexternalhit|preview|headless|monitor|uptime|check|fetch|scan|archiver|feed", re.I)
TOOL_RE = re.compile(r"curl|wget|python|go-http|java/|okhttp|libwww|httpclient|axios|scrapy|postman|zgrab|masscan|nmap|aiohttp|requests", re.I)
LEVEL_GROUP = {"error": "error", "crit": "error", "alert": "error", "emerg": "error", "warn": "warn", "notice": "notice", "info": "notice", "debug": "notice"}
MAX_PATHS = 40
MAX_RECENT = 15
EDGES_MS = [1, 2, 5, 10, 20, 50, 100, 200, 500, 1000, 2000, 5000, 10000, 30000, 60000]
N_BUCKETS = len(EDGES_MS) + 1
CACHE_VERSION = 2
STATUS_CLASSES = ("s2", "s3", "s4", "s5")

_cache = {}
_lock = threading.Lock()
_parse_lock = threading.RLock()
_day_cache = {}


def log_dir():
    return CFG["paths"]["apache_log_dir"]


def _access_ts(s):
    day = s[:11]
    base = _day_cache.get(day)
    if base is None:
        base = _day_cache[day] = calendar.timegm((int(s[7:11]), MONTHS[s[3:6]], int(s[:2]), 0, 0, 0))
    off = 0
    if len(s) >= 26 and s[21] in "+-":
        off = (int(s[22:24]) * 3600 + int(s[24:26]) * 60) * (1 if s[21] == "+" else -1)
    return base + int(s[12:14]) * 3600 + int(s[15:17]) * 60 + int(s[18:20]) - off


def _error_ts(s):
    p = s.split()
    day = " ".join(p[1:3]) + " " + p[-1]
    base = _day_cache.get(("e", day))
    if base is None:
        base = _day_cache[("e", day)] = time.mktime((int(p[-1]), MONTHS[p[1]], int(p[2]), 0, 0, 0, 0, 0, -1))
    h, m, sec = p[3].split(".")[0].split(":")
    return int(base) + int(h) * 3600 + int(m) * 60 + int(sec)


_ua_cache = {}


def _ua_class(ua):
    c = _ua_cache.get(ua)
    if c is not None:
        return c
    if not ua or ua == "-":
        c = "leer"
    elif TOOL_RE.search(ua):
        c = "Skript/Tool"
    elif BOT_RE.search(ua):
        c = "Bot/Crawler"
    elif ua.startswith(("Mozilla/", "Opera/")):
        c = "Browser"
    else:
        c = "Sonstige"
    if len(_ua_cache) > 20000:
        _ua_cache.clear()
    _ua_cache[ua] = c
    return c


def _trim(c, n=MAX_PATHS):
    return collections.Counter(dict(c.most_common(n))) if len(c) > n else c


def _open(path):
    if path.endswith(".gz"):
        return gzip.open(path, "rt", encoding="utf-8", errors="replace")
    return open(path, "r", encoding="utf-8", errors="replace")


def parse_access(lines):
    hours = {}
    internal = 0
    for line in lines:
        m = ACCESS_RE.match(line)
        if not m:
            continue
        ip, tstr, req, status, size, ua, dur = m.groups()
        if ip in INTERNAL_IPS or ua == "server-manager-probe":
            internal += 1
            continue
        try:
            ts = _access_ts(tstr)
        except (ValueError, KeyError, IndexError):
            continue
        h = ts - ts % 3600
        d = hours.get(h)
        if d is None:
            d = hours[h] = dict(n=0, b=0, s2=0, s3=0, s4=0, s5=0, ips=collections.Counter(), paths=collections.Counter(),
                                p404=collections.Counter(), p5=collections.Counter(), codes=collections.Counter(),
                                meth=collections.Counter(), ua=collections.Counter(), last=0,
                                hist=[0] * N_BUCKETS, dn=0, dsum=0, pdur=collections.Counter(), pcnt=collections.Counter())
        d["n"] += 1
        d["last"] = max(d["last"], ts)
        if size.isdigit():
            d["b"] += int(size)
        code = int(status)
        cls = code // 100
        if 2 <= cls <= 5:
            d["s%d" % cls] += 1
        d["codes"][code] += 1
        d["ips"][ip] += 1
        rm = REQ_RE.match(req)
        method, path = (rm.group(1), rm.group(2).split("?", 1)[0][:120]) if rm else ("?", "(invalid request)")
        d["meth"][method] += 1
        d["paths"][path] += 1
        if code == 404:
            d["p404"][path] += 1
        elif code >= 500:
            d["p5"][path] += 1
        d["ua"][_ua_class(ua)] += 1
        if dur is not None:
            ms = int(dur) // 1000
            d["hist"][bisect.bisect_right(EDGES_MS, ms)] += 1
            d["dn"] += 1
            d["dsum"] += ms
            d["pdur"][path] += ms
            d["pcnt"][path] += 1
    for d in hours.values():
        for k in ("paths", "p404", "p5"):
            d[k] = _trim(d[k])
        d["pdur"] = _trim(d["pdur"])
        d["pcnt"] = collections.Counter({k: d["pcnt"][k] for k in d["pdur"]})
    return dict(hours=hours, internal=internal)


IP_RE = re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}(?::\d+)?\b")
NUM_RE = re.compile(r"\b\d{4,}\b")


def norm_msg(rest):
    rest = re.sub(r", referer: .*$", "", rest)
    rest = IP_RE.sub("<ip>", rest)
    rest = NUM_RE.sub("N", rest)
    return rest[:200]


def parse_error(lines):
    hours = {}
    recent = collections.deque(maxlen=MAX_RECENT)
    for line in lines:
        m = ERROR_RE.match(line)
        if not m:
            continue
        tstr, mod, level, client, rest = m.groups()
        try:
            ts = _error_ts(tstr)
        except (ValueError, KeyError, IndexError):
            continue
        ip = None
        if client:
            ip = client.rsplit(":", 1)[0] if client.count(":") == 1 or (client.count(":") > 1 and client.rsplit(":", 1)[1].isdigit()) else client
        if ip in INTERNAL_IPS:
            continue
        h = ts - ts % 3600
        d = hours.get(h)
        if d is None:
            d = hours[h] = dict(n=0, error=0, warn=0, notice=0, msg=collections.Counter(), ips=collections.Counter(), mod=collections.Counter())
        d["n"] += 1
        grp = LEVEL_GROUP.get(level.split()[0], "notice")
        d[grp] += 1
        nm = norm_msg(rest)
        d["msg"][(grp, nm)] += 1
        d["mod"][mod] += 1
        if ip:
            d["ips"][ip] += 1
        recent.append((ts, grp, (mod + ": " + rest)[:240]))
    for d in hours.values():
        d["msg"] = _trim(d["msg"])
        d["ips"] = _trim(d["ips"], 100)
    return dict(hours=hours, recent=list(recent))


CACHE_FILE = os.path.join(DATA_DIR, "weblogs-cache.pkl")
_loaded = False
_dirty = False


def _merge(dst, src):
    for h, d in src["hours"].items():
        t = dst["hours"].get(h)
        if t is None:
            dst["hours"][h] = d
            continue
        for k, v in d.items():
            if isinstance(v, collections.Counter):
                t[k].update(v)
            elif isinstance(v, list):
                t[k] = [a + b for a, b in zip(t[k], v)]
            elif k == "last":
                t[k] = max(t[k], v)
            else:
                t[k] += v
        for k in ("paths", "p404", "p5", "msg"):
            if k in t:
                t[k] = _trim(t[k])
        if "pdur" in t:
            t["pdur"] = _trim(t["pdur"])
            t["pcnt"] = collections.Counter({k: t["pcnt"][k] for k in t["pdur"]})
        if "ips" in t and "msg" in t:
            t["ips"] = _trim(t["ips"], 100)
    if "internal" in src:
        dst["internal"] = dst.get("internal", 0) + src["internal"]
    if "recent" in src:
        dst["recent"] = (dst.get("recent", []) + src["recent"])[-MAX_RECENT:]


def _load_cache():
    global _loaded
    if _loaded:
        return
    _loaded = True
    try:
        with open(CACHE_FILE, "rb") as fh:
            data = pickle.load(fh)
        if isinstance(data, dict) and data.get("v") == CACHE_VERSION:
            _cache.update(data["data"])
    except (OSError, pickle.UnpicklingError, EOFError, AttributeError, ValueError):
        pass


def save_cache():
    global _dirty
    with _lock:
        if not _dirty:
            return
        data = {p: v for p, v in _cache.items() if not p.endswith(".log")}
        _dirty = False
    tmp = CACHE_FILE + ".tmp"
    try:
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "wb") as fh:
            pickle.dump({"v": CACHE_VERSION, "data": data}, fh, protocol=pickle.HIGHEST_PROTOCOL)
        os.replace(tmp, CACHE_FILE)
    except OSError:
        pass


def _parse(kind, lines):
    return parse_access(lines) if kind == "access" else parse_error(lines)


def _file_summary(kind, path):
    with _parse_lock:
        return _file_summary_locked(kind, path)


def _file_summary_locked(kind, path):
    global _dirty
    try:
        st = os.stat(path)
    except OSError:
        return None
    with _lock:
        _load_cache()
        hit = _cache.get(path)
    sig = (st.st_ino, st.st_size, int(st.st_mtime))
    if path.endswith(".gz"):
        if hit and hit[0][1:] == sig[1:]:
            return hit[1]
        try:
            with _open(path) as fh:
                summary = _parse(kind, fh)
        except (OSError, EOFError) as e:
            summary = dict(hours={}, error=str(e)[:100])
        with _lock:
            _cache[path] = (sig, summary, st.st_size)
            _dirty = True
        return summary
    if hit and hit[0][0] == st.st_ino and hit[2] <= st.st_size:
        if hit[0] == sig:
            return hit[1]
        summary, offset = hit[1], hit[2]
    else:
        summary, offset = dict(hours={}), 0
    try:
        with open(path, "rb") as fh:
            fh.seek(offset)
            data = fh.read()
    except OSError:
        return summary
    cut = data.rfind(b"\n") + 1
    if cut:
        new = _parse(kind, data[:cut].decode("utf-8", "replace").splitlines())
        if offset == 0:
            summary = new
        else:
            _merge(summary, new)
    with _lock:
        _cache[path] = (sig, summary, offset + cut)
        if not path.endswith(".log"):
            _dirty = True
        for p in [p for p in _cache if not os.path.exists(p)]:
            _cache.pop(p, None)
            _dirty = True
    return summary


def discover():
    out = {}
    d = log_dir()
    for f in listdir(d):
        m = FILE_RE.match(f)
        if m:
            out.setdefault(m.group(2), {"access": [], "error": []})[m.group(1)].append(os.path.join(d, f))
    return out


def window(rng, now=None):
    now = int(now or time.time())
    n = RANGES[rng]
    last = now - now % 3600
    return last - (n - 1) * 3600, last


def _empty_site():
    return dict(n=0, b=0, s2=0, s3=0, s4=0, s5=0, ips=collections.Counter(), paths=collections.Counter(), p404=collections.Counter(),
                p5=collections.Counter(), codes=collections.Counter(), meth=collections.Counter(), ua=collections.Counter(),
                hourly={}, last=0, first=None, hist=[0] * N_BUCKETS, dn=0, dsum=0, pdur=collections.Counter(), pcnt=collections.Counter(), e_n=0, e_error=0, e_warn=0, e_notice=0, msg=collections.Counter(), e_ips=collections.Counter(),
                mod=collections.Counter(), e_hourly={}, recent=[])


def aggregate(vhost, files, start, end):
    with _parse_lock:
        return _aggregate(files, start, end)


def _aggregate(files, start, end):
    a = _empty_site()
    for path in files["access"]:
        try:
            if os.stat(path).st_mtime < start:
                continue
        except OSError:
            continue
        s = _file_summary("access", path)
        for h, d in (s or {}).get("hours", {}).items():
            if not start <= h <= end:
                continue
            a["n"] += d["n"]
            a["b"] += d["b"]
            for k in STATUS_CLASSES:
                a[k] += d[k]
            for k in ("ips", "paths", "p404", "p5", "codes", "meth", "ua"):
                a[k].update(d[k])
            a["last"] = max(a["last"], d["last"])
            if "hist" in d:
                a["hist"] = [x + y for x, y in zip(a["hist"], d["hist"])]
                a["dn"] += d["dn"]
                a["dsum"] += d["dsum"]
                a["pdur"].update(d["pdur"])
                a["pcnt"].update(d["pcnt"])
            a["first"] = h if a["first"] is None else min(a["first"], h)
            hh = a["hourly"].setdefault(h, [0, 0, 0])
            hh[0] += d["n"]
            hh[1] += d["s4"]
            hh[2] += d["s5"]
    for path in files["error"]:
        try:
            if os.stat(path).st_mtime < start:
                continue
        except OSError:
            continue
        s = _file_summary("error", path)
        for h, d in (s or {}).get("hours", {}).items():
            if not start <= h <= end:
                continue
            a["e_n"] += d["n"]
            for k in ("error", "warn", "notice"):
                a["e_" + k] += d[k]
            a["msg"].update(d["msg"])
            a["e_ips"].update(d["ips"])
            a["mod"].update(d["mod"])
            a["e_hourly"][h] = a["e_hourly"].get(h, 0) + d["n"]
        a["recent"].extend(r for r in (s or {}).get("recent", []) if start <= r[0] - r[0] % 3600 <= end)
    a["recent"].sort()
    a["recent"] = a["recent"][-10:]
    return a


def _label(vhost):
    return "Default host (IP access / unknown hosts)" if vhost == "default" else vhost


def percentile(hist, q):
    total = sum(hist)
    if not total:
        return None
    need, acc = total * q, 0
    for i, n in enumerate(hist):
        acc += n
        if acc >= need:
            return EDGES_MS[i] if i < len(EDGES_MS) else 10 ** 9
    return 10 ** 9


def _timing(a):
    h = a["hist"]
    slow = lambda ms: sum(h[bisect.bisect_right(EDGES_MS, ms):])
    return dict(timed=a["dn"], avg_ms=round(a["dsum"] / a["dn"]) if a["dn"] else None, p50=percentile(h, .5), p95=percentile(h, .95),
                p99=percentile(h, .99), slow_1s=slow(1000), slow_5s=slow(5000))


def _site_row(vhost, a):
    peak = max(a["hourly"].items(), key=lambda kv: kv[1][0], default=(None, [0]))
    return dict(name=vhost, label=_label(vhost), requests=a["n"], unique_ips=len(a["ips"]), bytes=a["b"], s2=a["s2"], s3=a["s3"], s4=a["s4"],
                s5=a["s5"], bots=sum(v for k, v in a["ua"].items() if k in ("Bot/Crawler", "Skript/Tool")), last=a["last"] or None,
                peak_hour=peak[0], peak_requests=peak[1][0], err_total=a["e_n"], err_error=a["e_error"], err_warn=a["e_warn"], **_timing(a))


def _series(a, start, end):
    return [dict(t=t, n=(a["hourly"].get(t) or [0, 0, 0])[0], s4=(a["hourly"].get(t) or [0, 0, 0])[1],
                 s5=(a["hourly"].get(t) or [0, 0, 0])[2], e=a["e_hourly"].get(t, 0)) for t in range(start, end + 1, 3600)]


def _tops(c, n=15):
    return [[k, v] for k, v in c.most_common(n)]


def _tops_geo(c, n=15):
    out = []
    for ip, v in c.most_common(n):
        g = geoip.country(ip)
        out.append([ip, v, g[0] if g else "", g[1] if g else ""])
    return out


def _countries(ips, n=12):
    req, uniq, names, unknown = collections.Counter(), collections.Counter(), {}, 0
    for ip, v in ips.items():
        g = geoip.country(ip)
        if not g:
            unknown += v
            continue
        req[g[0]] += v
        uniq[g[0]] += 1
        names[g[0]] = g[1]
    return [[c, names[c], v, uniq[c]] for c, v in req.most_common(n)], unknown


@cached(30)
def overview(rng):
    start, end = window(rng)
    sites = discover()
    rows, total = [], _empty_site()
    for vhost, files in sites.items():
        a = aggregate(vhost, files, start, end)
        if not (a["n"] or a["e_n"]):
            rows.append(_site_row(vhost, a))
            continue
        rows.append(_site_row(vhost, a))
        total["n"] += a["n"]
        total["b"] += a["b"]
        for k in STATUS_CLASSES:
            total[k] += a[k]
        total["ips"].update(a["ips"].keys())
        total["e_n"] += a["e_n"]
        total["e_error"] += a["e_error"]
        for t, v in a["hourly"].items():
            hh = total["hourly"].setdefault(t, [0, 0, 0])
            for i in range(3):
                hh[i] += v[i]
        for t, v in a["e_hourly"].items():
            total["e_hourly"][t] = total["e_hourly"].get(t, 0) + v
    rows.sort(key=lambda r: (-r["requests"], r["name"]))
    save_cache()
    return dict(range=rng, start=start, end=end, generated=int(time.time()),
                totals=dict(requests=total["n"], unique_ips=len(total["ips"]), bytes=total["b"], s2=total["s2"], s3=total["s3"], s4=total["s4"],
                            s5=total["s5"], err_total=total["e_n"], err_error=total["e_error"], vhosts=sum(1 for r in rows if r["requests"])),
                hourly=_series(total, start, end), vhosts=rows)


@cached(30)
def detail(vhost, rng):
    start, end = window(rng)
    files = discover().get(vhost)
    if files is None:
        return None
    a = aggregate(vhost, files, start, end)
    row = _site_row(vhost, a)
    countries, unknown = _countries(a["ips"])
    return dict(range=rng, start=start, end=end, generated=int(time.time()), site=row, hourly=_series(a, start, end),
                countries=countries, countries_unknown=unknown, geo=geoip.available(), geo_note=geoip.ATTRIBUTION,
                codes=_tops(a["codes"], 12), methods=_tops(a["meth"], 8), ua=_tops(a["ua"], 6), top_paths=_tops(a["paths"]),
                top_ips=_tops_geo(a["ips"]), top_404=_tops(a["p404"], 10), top_5xx=_tops(a["p5"], 10), first=a["first"],
                timing=dict(_timing(a), hist=a["hist"], edges=EDGES_MS,
                            slowest=sorted(([p, round(ms / a["pcnt"][p]), a["pcnt"][p], ms] for p, ms in a["pdur"].most_common(60)
                                            if a["pcnt"][p] >= 2), key=lambda r: -r[1])[:10]),
                errors=dict(total=a["e_n"], error=a["e_error"], warn=a["e_warn"], notice=a["e_notice"],
                            top=[[lv, msg, n] for (lv, msg), n in a["msg"].most_common(15)], ips=_tops_geo(a["e_ips"], 10),
                            modules=_tops(a["mod"], 6), recent=[dict(t=t, level=lv, msg=msg) for t, lv, msg in a["recent"]]))


def _range():
    r = request.args.get("range", "24h")
    return r if r in RANGES else "24h"


@bp.get("/overview")
def api_overview():
    return jsonify(overview(_range()))


@bp.get("/vhost/<name>")
def api_vhost(name):
    if not re.fullmatch(r"[A-Za-z0-9._-]{1,120}", name):
        return jsonify(error="Invalid name"), 400
    d = detail(name, _range())
    if d is None:
        return jsonify(error="There are no log files for this vhost"), 404
    return jsonify(d)


def warm():
    try:
        overview("7d")
        save_cache()
    except Exception:                                      # noqa: BLE001
        pass


@bp.record_once
def _start_warmup(state):
    if os.environ.get("SM_NO_BG") != "1":
        threading.Thread(target=warm, name="weblogs-warm", daemon=True).start()
