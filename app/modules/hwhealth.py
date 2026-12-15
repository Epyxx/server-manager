import collections
import datetime as dt
import json
import os
import re
import threading
import time
import urllib.request

from flask import Blueprint, jsonify, request

from .. import auth, config, store
from ..auth import admin_only
from ..config import CFG
from ..util import cached, run

bp = Blueprint("hwhealth", __name__, url_prefix="/api/hw")
_lock = threading.Lock()
_prev = {}
_heat = collections.deque()
_heat_lock = threading.Lock()
_scan_state = {"last": 0}

store.conn().executescript("""
CREATE TABLE IF NOT EXISTS hw_daily(day TEXT PRIMARY KEY, temp_max REAL, temp_avg REAL, n INTEGER, hot_seconds INTEGER,
    throttle_ms INTEGER, throttle_count INTEGER, load_max REAL, src TEXT);
CREATE TABLE IF NOT EXISTS boots(boot_id TEXT PRIMARY KEY, first INTEGER, last INTEGER, clean INTEGER, kernel TEXT);
""")
_have = {r[1] for r in store.conn().execute("PRAGMA table_info(hw_daily)")}
for _col, _typ in (("busy_n", "INTEGER"), ("freq_busy_avg", "REAL"), ("freq_busy_min", "REAL"), ("below_base_s", "INTEGER"),
                   ("pwr_n", "INTEGER"), ("pwr_avg", "REAL"), ("pwr_max", "REAL")):
    if _col not in _have:
        store.conn().execute(f"ALTER TABLE hw_daily ADD COLUMN {_col} {_typ}")
store.conn().commit()


def _thr():
    return CFG["thresholds"]


def cpu_temp():
    from . import system
    t = [x["current"] for x in system.temps() if x["chip"] in ("coretemp", "k10temp") and
         ("Package" in x["label"] or x["label"] in ("Tctl", "Tdie"))]
    if not t:
        t = [x["current"] for x in system.temps() if x["chip"] in ("coretemp", "k10temp")]
    return max(t) if t else None


def throttle_counters():
    seen, cnt, ms = set(), 0, 0
    base = "/sys/devices/system/cpu"
    try:
        cpus = [d for d in os.listdir(base) if re.fullmatch(r"cpu\d+", d)]
    except OSError:
        return None
    for c in cpus:
        d = f"{base}/{c}/thermal_throttle"
        try:
            pkg = open(f"/sys/devices/system/cpu/{c}/topology/physical_package_id").read().strip()
            if pkg in seen:
                continue
            seen.add(pkg)
            cnt += int(open(f"{d}/package_throttle_count").read())
            ms += int(open(f"{d}/package_throttle_total_time_ms").read())
        except (OSError, ValueError):
            continue
    return (cnt, ms) if seen else None


BUSY_UTIL = 0.70
MIN_BUSY = 2
_CPU = "/sys/devices/system/cpu"
_RAPL = "/sys/class/powercap/intel-rapl:0"


def parse_base_mhz(cpuinfo_text):
    m = re.search(r"model name\s*:.*@\s*([0-9.]+)\s*GHz", cpuinfo_text or "")
    return int(round(float(m.group(1)) * 1000)) if m else None


def base_mhz():
    if "base" not in _prev:
        try:
            _prev["base"] = parse_base_mhz(open("/proc/cpuinfo").read())
        except OSError:
            _prev["base"] = None
    return _prev["base"]


def _stat_times():
    out = {}
    try:
        for line in open("/proc/stat"):
            m = re.match(r"cpu(\d+) (.*)", line)
            if m:
                v = [int(x) for x in m.group(2).split()]
                out[int(m.group(1))] = (sum(v[:8]), v[3] + v[4])
    except OSError:
        pass
    return out


def clock_sample():
    now = _stat_times()
    prev = _prev.get("stat")
    _prev["stat"] = now
    if not prev:
        return None
    freqs = []
    for cpu, (tot, idle) in now.items():
        if cpu not in prev:
            continue
        dt_, di = tot - prev[cpu][0], idle - prev[cpu][1]
        if dt_ <= 0 or 1 - di / dt_ < BUSY_UTIL:
            continue
        try:
            freqs.append(int(open(f"{_CPU}/cpu{cpu}/cpufreq/scaling_cur_freq").read()) / 1000.0)
        except (OSError, ValueError):
            continue
    return dict(n=len(freqs), mhz=sum(freqs) / len(freqs)) if len(freqs) >= MIN_BUSY else None


def package_power():
    try:
        uj = int(open(f"{_RAPL}/energy_uj").read())
        wrap = int(open(f"{_RAPL}/max_energy_range_uj").read())
    except (OSError, ValueError):
        return None
    now, prev = time.time(), _prev.get("e")
    _prev["e"] = (now, uj)
    if not prev or now - prev[0] < 1:
        return None
    d = uj - prev[1]
    if d < 0:
        d += wrap
    w = d / 1e6 / (now - prev[0])
    return w if 0 <= w < 1000 else None


def rapl_limits():
    out = {}
    for key, i in (("pl1_w", 0), ("pl2_w", 1)):
        try:
            out[key] = int(open(f"{_RAPL}/constraint_{i}_power_limit_uw").read()) // 1_000_000
        except (OSError, ValueError):
            out[key] = None
    return out


def merge_extra(row, ck, pw, secs, base):
    bn, fa, fm, bb, pn, pa, pm = [(x if x is not None else 0) for x in (row or (None,) * 7)]
    fm_in = row[2] if row and row[2] is not None else None
    if ck:
        fa = (fa * bn + ck["mhz"]) / (bn + 1)
        fm = ck["mhz"] if fm_in is None else min(fm_in, ck["mhz"])
        bn += 1
        if base and ck["mhz"] < base * 0.99:
            bb += secs
    elif fm_in is None:
        fm = None
    if pw is not None:
        pa = (pa * pn + pw) / (pn + 1)
        pm = max(pm, pw)
        pn += 1
    return (bn, fa if bn else None, fm, bb, pn, pa if pn else None, pm if pn else None)


def sample():
    now = time.time()
    day = dt.date.fromtimestamp(now).isoformat()
    t = cpu_temp()
    thr = throttle_counters()
    d_ms = d_cnt = 0
    if thr:
        if "thr" in _prev:
            d_cnt, d_ms = thr[0] - _prev["thr"][0], thr[1] - _prev["thr"][1]
            if d_cnt < 0 or d_ms < 0:
                d_cnt, d_ms = thr
        _prev["thr"] = thr
    with _heat_lock:
        if t is not None:
            _heat.append((now, t, d_ms))
        while _heat and now - _heat[0][0] > 1800:
            _heat.popleft()
    secs = int(min(now - _prev.get("t", now), 60)) if "t" in _prev else 0
    _prev["t"] = now
    load1 = os.getloadavg()[0]
    hot = secs if (t is not None and t >= _thr()["temp_crit"]) else 0
    with store._lock:
        c = store.conn()
        row = c.execute("SELECT temp_max,temp_avg,n,hot_seconds,throttle_ms,throttle_count,load_max FROM hw_daily WHERE day=?", (day,)).fetchone()
        if row is None:
            c.execute("INSERT INTO hw_daily(day,temp_max,temp_avg,n,hot_seconds,throttle_ms,throttle_count,load_max,src) VALUES(?,?,?,?,?,?,?,?,?)",
                      (day, t, t, 1 if t is not None else 0, hot, d_ms, d_cnt, load1, "manager"))
        else:
            tm, ta, n, hs, tms, tc, lm = row
            if t is not None:
                tm = max(tm or 0, t)
                ta = ((ta or 0) * (n or 0) + t) / ((n or 0) + 1)
                n = (n or 0) + 1
            c.execute("UPDATE hw_daily SET temp_max=?,temp_avg=?,n=?,hot_seconds=?,throttle_ms=?,throttle_count=?,load_max=?,src='manager' WHERE day=?",
                      (tm, ta, n, (hs or 0) + hot, (tms or 0) + d_ms, (tc or 0) + d_cnt, max(lm or 0, load1), day))
        try:
            ck, pw = clock_sample(), package_power()
            _prev["ck"], _prev["pw"] = ck, pw
            ex = c.execute("SELECT busy_n,freq_busy_avg,freq_busy_min,below_base_s,pwr_n,pwr_avg,pwr_max FROM hw_daily WHERE day=?", (day,)).fetchone()
            base = base_mhz()
            low = bool(ck and base and ck["mhz"] < base * 0.99)
            _prev["low"] = _prev.get("low", 0) + 1 if low else 0
            new = merge_extra(ex, ck, pw, secs if _prev["low"] >= 2 else 0, base)
            c.execute("UPDATE hw_daily SET busy_n=?,freq_busy_avg=?,freq_busy_min=?,below_base_s=?,pwr_n=?,pwr_avg=?,pwr_max=? WHERE day=?", new + (day,))
        except Exception:
            pass
        c.commit()


_CLEAN = re.compile(r"Journal stopped|Shutting down|Reached target (?:reboot|poweroff|halt|kexec)|systemd-shutdown|Stopped target|System is (?:rebooting|powering off)", re.I)


def _boot_is_clean(boot_id):
    r = run(["journalctl", "-b", boot_id, "-n", "25", "--no-pager", "-o", "cat"], timeout=30)
    return any(_CLEAN.search(l) for l in r.out.splitlines()), r


def scan_boots(force=False):
    if not force and time.time() - _scan_state["last"] < 600:
        return
    _scan_state["last"] = time.time()
    r = run(["journalctl", "--list-boots", "-o", "json", "--no-pager"], timeout=60)
    try:
        boots = json.loads(r.out)
    except ValueError:
        return
    known = {b["boot_id"]: b for b in store.query("SELECT * FROM boots")}
    cur = boots[-1]["boot_id"] if boots else None
    for b in boots:
        bid, first, last = b["boot_id"], int(b["first_entry"] / 1e6), int(b["last_entry"] / 1e6)
        if bid == cur:
            store.execute("INSERT INTO boots(boot_id,first,last,clean,kernel) VALUES(?,?,?,NULL,NULL) "
                          "ON CONFLICT(boot_id) DO UPDATE SET last=excluded.last", (bid, first, last))
            continue
        if bid in known and known[bid]["clean"] is not None:
            continue
        clean, _ = _boot_is_clean(bid)
        kernel = None
        store.execute("INSERT INTO boots(boot_id,first,last,clean,kernel) VALUES(?,?,?,?,?) "
                      "ON CONFLICT(boot_id) DO UPDATE SET last=excluded.last, clean=excluded.clean",
                      (bid, first, last, 1 if clean else 0, kernel))


def boot_list(limit=30):
    rows = store.query("SELECT boot_id,first,last,clean FROM boots ORDER BY first DESC LIMIT ?", (limit,))
    out = []
    for i, b in enumerate(rows):
        nxt = rows[i - 1] if i > 0 else None
        b["gap"] = (nxt["first"] - b["last"]) if nxt else None
        b["running"] = b["clean"] is None
        out.append(b)
    return out


def unclean_since(days):
    cutoff = int(time.time()) - days * 86400
    return store.query("SELECT boot_id,first,last FROM boots WHERE clean=0 AND last>=? ORDER BY last DESC", (cutoff,))


_HW = re.compile(r"mce:|machine check|hardware error|thermal|throttl|edac|aer:|pcie bus error|i/o error|ata\d+.*(?:error|reset|exception)|"
                 r"nvme.*(?:timeout|reset|error)|watchdog|soft lockup|hung task|blocked for more|oom-kill|out of memory|"
                 r"segfault|BUG:|Oops|call trace|unrecovered|\becc\b|corrected error", re.I)


@cached(60)
def kernel_messages():
    r = run(["journalctl", "-k", "-p", "warning", "-b", "0", "--no-pager", "-o", "short-iso", "-n", "400"], timeout=30)
    lines = [l for l in r.out.splitlines() if l.strip() and not l.startswith("-- ")]
    hw = [l for l in lines if _HW.search(l)]
    return dict(total_warn=len(lines), hardware=hw[-30:], recent=lines[-15:])


def _netdata(path):
    u = CFG.get("netdata_url", "http://127.0.0.1:19999").rstrip("/") + path
    return json.load(urllib.request.urlopen(u, timeout=30))


def backfill_netdata(days=90):
    chart = "sensors.temperature_coretemp-isa-0000_temp1_Package_id_0_input"
    today = dt.date.today()
    start = dt.datetime.combine(today - dt.timedelta(days=days), dt.time.min)
    after, before = int(start.timestamp()), int(time.time())
    n = days + 1
    mx = _netdata(f"/api/v1/data?chart={chart}&after={after}&before={before}&points={n}&group=max&format=json&options=jsonwrap")["result"]["data"]
    av = {r[0]: r[1] for r in _netdata(f"/api/v1/data?chart={chart}&after={after}&before={before}&points={n}&group=average&format=json&options=jsonwrap")["result"]["data"]}
    added = 0
    for ts, vmax in mx:
        if vmax is None:
            continue
        day = dt.date.fromtimestamp(ts).isoformat()
        if store.query("SELECT 1 FROM hw_daily WHERE day=? AND src='manager'", (day,)):
            continue
        store.execute("INSERT INTO hw_daily(day,temp_max,temp_avg,n,hot_seconds,throttle_ms,throttle_count,load_max,src) VALUES(?,?,?,?,NULL,NULL,NULL,NULL,'netdata') "
                      "ON CONFLICT(day) DO UPDATE SET temp_max=excluded.temp_max,temp_avg=excluded.temp_avg,n=excluded.n WHERE hw_daily.src='netdata'",
                      (day, vmax, av.get(ts), 1))
        added += 1
    return added


@bp.get("/overview")
def api_overview():
    scan_boots()
    if not store.kv_get("hw_backfilled"):
        store.kv_set("hw_backfilled", int(time.time()))
        try:
            backfill_netdata(90)
        except Exception:
            pass
    days = int(request.args.get("days", 60))
    daily = store.query("SELECT * FROM hw_daily WHERE day>=? ORDER BY day", ((dt.date.today() - dt.timedelta(days=days)).isoformat(),))
    thr = throttle_counters()
    t = cpu_temp()
    today = next((d for d in reversed(daily) if d["day"] == dt.date.today().isoformat()), None)
    boots = boot_list()
    cur = boots[0] if boots and boots[0]["running"] else None
    th = _thr()
    return jsonify(
        temp=t, temp_warn=th["temp_warn"], temp_crit=th["temp_crit"], temp_max_today=today["temp_max"] if today else None,
        throttle=dict(count=thr[0], ms=thr[1]) if thr else None,
        cpu=dict(base_mhz=base_mhz(), busy_mhz=(_prev.get('ck') or {}).get('mhz'), busy_n=(_prev.get('ck') or {}).get('n'),
                 power_w=_prev.get('pw'), **rapl_limits()),
        boot=dict(since=cur["first"] if cur else None), boots=boots, daily=daily,
        unclean_30d=len(unclean_since(30)), unclean_90d=len(unclean_since(90)), unclean_total=store.query("SELECT COUNT(*) c FROM boots WHERE clean=0")[0]["c"],
        kernel=kernel_messages(), ecc=os.path.isdir("/sys/devices/system/edac/mc") and any(re.fullmatch(r"mc\d+", x) for x in os.listdir("/sys/devices/system/edac/mc")),
        daily_rows=store.query("SELECT COUNT(*) c FROM hw_daily")[0]["c"])


@bp.post("/backfill")
@admin_only
def api_backfill():
    try:
        n = backfill_netdata(int((request.get_json(silent=True) or {}).get("days", 90)))
    except Exception as e:
        return jsonify(error=f"Netdata not reachable or no temperature data: {e}"), 502
    auth.audit("hw.backfill", f"{n} days from Netdata", True)
    return jsonify(ok=True, days=n)


@bp.post("/rescan")
@admin_only
def api_rescan():
    scan_boots(force=True)
    return jsonify(ok=True, boots=boot_list())


def heat_status(now=None):
    t = CFG["thresholds"]
    mins = max(1, int(t.get("heat_minutes", 5)))
    now = now or time.time()
    with _heat_lock:
        rows = [r for r in _heat if now - r[0] <= mins * 60]
    step = max(1, int(CFG["monitor"].get("metrics_interval_seconds", 10)))
    if len(rows) < mins * 60 / step * 0.5:
        return "ok", f"collecting samples (average over {mins} min)"
    span = max(rows[-1][0] - rows[0][0], 1) + step
    avg = sum(r[1] for r in rows) / len(rows)
    peak = max(r[1] for r in rows)
    thr_pct = min(100.0, sum(r[2] for r in rows) / 1000 / span * 100)
    st = "ok"
    if avg >= t.get("heat_warn", 90) or thr_pct >= 1:
        st = "warn"
    if avg >= t.get("heat_crit", 95) or thr_pct >= t.get("heat_throttle_crit_pct", 10):
        st = "crit"
    msg = f"avg {avg:.0f} °C (max {peak:.0f} °C) in the last {mins} min, throttled {thr_pct:.0f} % of the time because of heat"
    if st == "crit":
        msg += ", running too hot for a long time: reduce load (for example pause video conversion)"
    return st, msg


def checks():
    res = []
    w = int(CFG["thresholds"].get("unclean_boot_warn_days", 2))
    try:
        scan_boots()
        bad = unclean_since(w)
        older = unclean_since(30) if not bad else []
    except Exception:
        bad, older = [], []
    if bad:
        b = bad[0]
        when = dt.datetime.fromtimestamp(b["last"]).strftime("%d.%m. %H:%M")
        res.append(dict(id="hw.boots", group="Hardware", name="Unclean reboots", status="warn",
                        message=f"{len(bad)} in {w} days (last: outage from {when}, no shutdown in the journal), see Stability for details"))
    else:
        hint = ""
        if older:
            hint = f" ({len(older)} in 30 days, last outage from {dt.datetime.fromtimestamp(older[0]['last']).strftime('%m-%d %H:%M')}, see Stability for details)"
        res.append(dict(id="hw.boots", group="Hardware", name="Unclean reboots", status="ok", message=f"none in the last {w} days" + hint))
    thr = throttle_counters()
    if thr is not None:
        ms = thr[1]
        up = max(time.time() - (store.query("SELECT first FROM boots WHERE clean IS NULL")[:1] or [{"first": time.time()}])[0]["first"], 1)
        pct = ms / 1000 / up * 100
        res.append(dict(id="hw.throttle", group="Hardware", name="CPU overheating (throttling)",
                        status="warn" if pct >= 1 else "ok",
                        message=f"CPU throttled for {ms / 1000:.0f} s since boot because of heat ({pct:.2f} % of uptime)"))
    hs, hm = heat_status()
    res.append(dict(id="hw.heat", group="Hardware", name="CPU heat (duration)", status=hs, message=hm))
    k = kernel_messages()
    if k["hardware"]:
        res.append(dict(id="hw.kernel", group="Hardware", name="Kernel hardware messages", status="warn",
                        message=f"{len(k['hardware'])} message(s) since boot, latest:  {k['hardware'][-1][:140]}"))
    return res
