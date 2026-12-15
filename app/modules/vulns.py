import gzip
import json
import os
import re
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request

from flask import Blueprint, jsonify

from .. import auth, store  # noqa: F401
from ..auth import admin_only
from ..config import BASE_DIR, CFG, DATA_DIR
from ..util import run

bp = Blueprint("vulns", __name__, url_prefix="/api/vulns")

CVE_DIR = os.path.join(DATA_DIR, "cve")
STATE = os.path.join(CVE_DIR, "state.json")
TRACKER_URL = "https://security-tracker.debian.org/tracker/data/json"
KEV_URLS = ["https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json",
            "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"]
EPSS_URL = "https://api.first.org/data/v1/epss?cve="
PHP_URL = "https://www.php.net/releases/active.php"
UA = "ServerManager-CVECheck/1.0"
KERNEL_SOURCES = {"linux", "linux-signed-amd64", "linux-signed-arm64", "linux-signed-i386"}

_lock = threading.Lock()
_busy = {"scan": False}


def V():
    d = dict(check_hours=4, crit_days=14, epss_high=0.5, epss_medium=0.1, enabled=True, ignore_sources=[], ignore_cves=[])
    d.update(CFG.get("vulns") or {})
    return d


def _order(c):
    if c == "~":
        return -1
    if c == "" or c.isdigit():
        return 0
    return ord(c) if c.isalpha() else ord(c) + 256


def _verrev(a, b):
    i = j = 0
    while i < len(a) or j < len(b):
        diff = 0
        while (i < len(a) and not a[i].isdigit()) or (j < len(b) and not b[j].isdigit()):
            ac = _order(a[i] if i < len(a) else "")
            bc = _order(b[j] if j < len(b) else "")
            if ac != bc:
                return ac - bc
            i += 1
            j += 1
        while i < len(a) and a[i] == "0":
            i += 1
        while j < len(b) and b[j] == "0":
            j += 1
        while i < len(a) and j < len(b) and a[i].isdigit() and b[j].isdigit():
            if not diff:
                diff = ord(a[i]) - ord(b[j])
            i += 1
            j += 1
        if i < len(a) and a[i].isdigit():
            return 1
        if j < len(b) and b[j].isdigit():
            return -1
        if diff:
            return diff
    return 0


def _split(v):
    epoch = 0
    if ":" in v:
        e, v = v.split(":", 1)
        epoch = int(e) if e.isdigit() else 0
    rev = ""
    if "-" in v:
        v, rev = v.rsplit("-", 1)
    return epoch, v, rev


def vercmp(a, b):
    ea, ua, ra = _split(a)
    eb, ub, rb = _split(b)
    if ea != eb:
        return -1 if ea < eb else 1
    for x, y in ((ua, ub), (ra, rb)):
        c = _verrev(x, y)
        if c:
            return -1 if c < 0 else 1
    return 0


def release_codename():
    try:
        for l in open("/etc/os-release"):
            if l.startswith("VERSION_CODENAME="):
                return l.split("=", 1)[1].strip().strip('"')
    except OSError:
        pass
    return "bookworm"


def parse_inventory(text):
    out = []
    for l in text.splitlines():
        p = l.split("\t")
        if len(p) < 5 or not p[0].strip().startswith("ii"):
            continue
        out.append(dict(binary=p[1], version=p[2], source=p[3] or p[1], source_version=p[4] or p[2]))
    return out


def inventory():
    r = run(["dpkg-query", "-W", "-f", "${db:Status-Abbrev}\t${Package}\t${Version}\t${source:Package}\t${source:Version}\n"], timeout=60, sudo=False)
    return parse_inventory(r.out) if r.ok else []


def running_kernel_version():
    m = re.search(r"Debian (\S+)", os.uname().version)
    return m.group(1) if m else None


def package_versions(inv, running_kernel=None):
    res, kern_installed = {}, []
    for p in inv:
        src, ver = p["source"], p["source_version"]
        if p["binary"].startswith("linux-image-") and re.search(r"-\d+-", p["binary"]) and not p["binary"].endswith("-dbg"):
            kern_installed.append(p["version"])
            continue
        if src in KERNEL_SOURCES:
            continue
        e = res.setdefault(src, dict(version=ver, binaries=[]))
        if vercmp(ver, e["version"]) < 0:
            e["version"] = ver
        e["binaries"].append(p["binary"])
    if kern_installed:
        newest = max(kern_installed, key=_Cmp)
        res["linux"] = dict(version=running_kernel or min(kern_installed, key=_Cmp), binaries=["linux-image (running kernel)"],
                            installed_newest=newest)
    return res


class _Cmp:
    def __init__(self, v):
        self.v = v

    def __lt__(self, o):
        return vercmp(self.v, o.v) < 0


def analyze(pkgs, tracker, release):
    out = []
    for src, info in pkgs.items():
        for cve, entry in (tracker.get(src) or {}).items():
            if not cve.startswith("CVE-"):
                continue
            rel = (entry.get("releases") or {}).get(release)
            if not rel:
                continue
            st, fixed, urg = rel.get("status"), rel.get("fixed_version"), rel.get("urgency", "")
            inst = info["version"]
            f = dict(source=src, cve=cve, installed=inst, fixed=None, repo=None, urgency=urg, minor=bool(rel.get("nodsa") or rel.get("nodsa_reason")),
                     desc=(entry.get("description") or "")[:200], binaries=info["binaries"][:4])
            if st == "resolved":
                if not fixed or fixed == "0" or vercmp(inst, fixed) >= 0:
                    continue
                repos = [v for v in (rel.get("repositories") or {}).values() if v]
                best = max(repos, key=_Cmp) if repos else None
                f.update(fixed=fixed, repo=best)
                if info.get("installed_newest") and vercmp(info["installed_newest"], fixed) >= 0:
                    f["kind"] = "reboot"
                elif best and vercmp(best, fixed) >= 0:
                    f["kind"] = "fixable"
                else:
                    f["kind"] = "nofix_yet"
            elif st == "open":
                if urg in ("unimportant", "end-of-life"):
                    continue
                f["kind"] = "open"
            else:
                continue
            out.append(f)
    return out


def risk(f, kev, epss, th):
    if f["cve"] in kev:
        return 3
    e = epss.get(f["cve"])
    if (e is not None and e >= th["epss_high"]) or f.get("urgency") == "high":
        return 2
    if (e is not None and e >= th["epss_medium"]) or f.get("urgency") == "medium":
        return 1
    return 0


def enrich(findings, kev, epss, first_seen, th, now=None):
    now = now or time.time()
    for f in findings:
        f["kev"] = f["cve"] in kev
        f["epss"] = epss.get(f["cve"])
        f["risk"] = risk(f, kev, epss, th)
        f["first_seen"] = first_seen.get(f"{f['source']}|{f['cve']}", now)
    return findings


def php_status(pkgs, active, apt_candidates=None):
    branches = {}
    for src, info in pkgs.items():
        m = re.fullmatch(r"php(\d+\.\d+)", src)
        if m and "sury" in info["version"]:
            um = re.match(r"(?:\d+:)?(\d+\.\d+\.\d+)", info["version"])
            if um:
                branches[m.group(1)] = um.group(1)
    latest = {}
    for maj, br in (active or {}).items():
        for name, rel in br.items():
            latest[name] = rel
    res = []
    for br, inst in sorted(branches.items()):
        rel = latest.get(br)
        row = dict(branch=br, installed=inst, latest=None, security=False, status="ok", note="")
        if not active:
            row.update(status="unknown", note="php.net not reachable")
        elif not rel:
            row.update(status="eol", note="Branch is no longer supported by php.net (no security updates)")
        else:
            row.update(latest=rel.get("version"), security="security" in (rel.get("tags") or []))
            if vercmp(inst, rel["version"]) < 0:
                cand = (apt_candidates or {}).get(br)
                if cand and vercmp(cand, rel["version"]) >= 0:
                    row.update(status="update", note="Update available via apt")
                else:
                    row.update(status="update_pending", note="new on php.net, not yet ready in the package repository")
        res.append(row)
    return res


def summarize(state, th=None):
    th = th or V()
    now = time.time()
    services = state.get("services") or {}
    rel = lambda f: (services.get(f["source"]) or {}).get("active") is not False
    s = dict(fixable=[], reboot=[], open=[], nofix_yet=[], inactive=[])
    for f in state.get("findings", []):
        if not rel(f) and f["kind"] in ("fixable", "open", "nofix_yet"):
            s["inactive"].append(f)
            continue
        s[f["kind"]].append(f)
    s["exploited"] = [f for f in state.get("findings", []) if f.get("kev") and rel(f)]
    s["oldest_fix_days"] = max(((now - f["first_seen"]) / 86400 for f in s["fixable"]), default=0)
    s["oldest_reboot_days"] = max(((now - f["first_seen"]) / 86400 for f in s["reboot"]), default=0)
    return s


def _get(url, timeout=60, etag=None, modified=None, accept_gzip=False):
    req = urllib.request.Request(url, headers={"User-Agent": UA})
    if accept_gzip:
        req.add_header("Accept-Encoding", "gzip")
    if etag:
        req.add_header("If-None-Match", etag)
    if modified:
        req.add_header("If-Modified-Since", modified)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status, r.read(), dict(r.headers)
    except urllib.error.HTTPError as e:
        if e.code == 304:
            return 304, b"", dict(e.headers)
        raise


def _loads(raw):
    if raw[:2] == b"\x1f\x8b":
        raw = gzip.decompress(raw)
    return json.loads(raw)


def fetch_tracker(meta):
    path = os.path.join(CVE_DIR, "tracker.json.gz")
    st, raw, h = _get(TRACKER_URL, timeout=180, etag=meta.get("etag") if os.path.exists(path) else None,
                      modified=meta.get("modified") if os.path.exists(path) else None, accept_gzip=True)
    if st == 200:
        tmp = path + ".tmp"
        with open(tmp, "wb") as f:
            f.write(raw if raw[:2] == b"\x1f\x8b" else gzip.compress(raw))
        os.replace(tmp, path)
        meta.update(etag=h.get("ETag"), modified=h.get("Last-Modified"), size=len(raw))
    meta["fetched"] = time.time()
    return path


def fetch_kev():
    last = None
    for u in KEV_URLS:
        try:
            _, raw, _ = _get(u, timeout=60)
            d = _loads(raw)
            return {v["cveID"] for v in d.get("vulnerabilities", [])}, d.get("dateReleased", "")
        except Exception as e:
            last = e
    raise RuntimeError(f"KEV not available: {last}")


def fetch_epss(cves):
    out = {}
    cves = sorted(set(cves))
    for i in range(0, len(cves), 60):
        _, raw, _ = _get(EPSS_URL + ",".join(cves[i:i + 60]), timeout=30)
        for row in _loads(raw).get("data", []):
            try:
                out[row["cve"]] = float(row["epss"])
            except (KeyError, ValueError):
                pass
    return out


def service_state(pkgs, sources):
    bin2src = {b: s for s, i in pkgs.items() for b in i["binaries"]}
    cand = {}
    for pat in ("/lib/systemd/system/*.service", "/usr/lib/systemd/system/*.service"):
        r = run(["dpkg", "-S", pat], timeout=30, sudo=False)
        for l in r.out.splitlines():
            if ": " not in l:
                continue
            names, path = l.split(": ", 1)
            unit = os.path.basename(path.strip())
            if "@" in unit:
                continue
            for b in names.split(", "):
                b = b.strip().split(":")[0]
                src = bin2src.get(b)
                if src in sources and unit[:-8] in (b, src):
                    cand.setdefault(src, set()).add(unit)
    res = {}
    for src, us in cand.items():
        act, daemons = False, []
        for u in sorted(us):
            r = run(["systemctl", "show", u, "-p", "ActiveState", "-p", "Type"], timeout=10, sudo=False)
            kv = dict(l.split("=", 1) for l in r.out.splitlines() if "=" in l)
            state, typ = kv.get("ActiveState", ""), kv.get("Type", "")
            if typ == "oneshot":
                continue
            daemons.append(u)
            if state in ("active", "activating", "reloading"):
                act = True
        if daemons:
            res[src] = dict(units=daemons, active=act)
    return res


def apt_candidates(branches):
    out = {}
    for br in branches:
        r = run(["apt-cache", "policy", f"php{br}-common"], timeout=15, sudo=False)
        m = re.search(r"Candidate: (\S+)", r.out)
        if m and m.group(1) != "(none)":
            um = re.match(r"(?:\d+:)?(\d+\.\d+\.\d+)", m.group(1))
            if um:
                out[br] = um.group(1)
    return out


def scan():
    os.makedirs(CVE_DIR, exist_ok=True)
    th = V()
    old = {}
    try:
        old = json.load(open(STATE))
    except (OSError, ValueError):
        pass
    errors = []
    meta = dict(old.get("tracker_meta") or {})
    findings, tracker_ok = [], False
    inv = inventory()
    kern = running_kernel_version()
    pkgs = package_versions(inv, kern)
    release = release_codename()
    try:
        path = fetch_tracker(meta)
        tracker = _loads(open(path, "rb").read())
        tracker = {s: tracker[s] for s in pkgs if s in tracker}
        findings, tracker_ok = analyze(pkgs, tracker, release), True
    except Exception as e:
        errors.append(f"Debian Tracker: {type(e).__name__}: {e}")
    kev, kev_date = set(old.get("kev_set") or []), old.get("kev_date", "")
    try:
        kev, kev_date = fetch_kev()
    except Exception as e:
        errors.append(str(e))
    epss, epss_ts = dict(old.get("epss") or {}), old.get("epss_fetched", 0)
    try:
        full = time.time() - epss_ts > 86400
        want = [f["cve"] for f in findings if full or f["cve"] not in epss]
        if want:
            epss.update(fetch_epss(want))
            epss_ts = time.time() if full else epss_ts
    except Exception as e:
        errors.append(f"EPSS: {type(e).__name__}: {e}")
    first = {f"{f['source']}|{f['cve']}": f["first_seen"] for f in old.get("findings", []) if "first_seen" in f}
    enrich(findings, kev, epss, first, th)
    n_all = len(findings)
    findings = [f for f in findings if f["source"] not in th["ignore_sources"] and f["cve"] not in th["ignore_cves"]]
    ignored = n_all - len(findings)
    all_cves = {f["cve"] for f in findings}
    totals, low, keep, per_src = {}, {}, [], {}
    for f in sorted(findings, key=lambda f: (-f["risk"], f["cve"])):
        totals[f["kind"]] = totals.get(f["kind"], 0) + 1
        per_src[f["source"]] = per_src.get(f["source"], 0) + 1
        if f["kind"] in ("fixable", "nofix_yet") or f["risk"] >= 1 or (f["source"] != "linux" and per_src[f["source"]] <= 40):
            keep.append(f)
        else:
            d = low.setdefault(f["kind"], {})
            d[f["source"]] = d.get(f["source"], 0) + 1
    findings = keep
    php = []
    try:
        _, raw, _ = _get(PHP_URL, timeout=30)
        active = _loads(raw)
    except Exception as e:
        active = None
        errors.append(f"php.net: {type(e).__name__}: {e}")
    branches = {m.group(1) for s, i in pkgs.items() for m in [re.fullmatch(r"php(\d+\.\d+)", s)] if m and "sury" in i["version"]}
    php = php_status(pkgs, active, apt_candidates(branches))
    held = run(["apt-mark", "showhold"], timeout=10, sudo=False).out.split()
    state = dict(checked=time.time(), release=release, kernel=dict(running=kern, newest=(pkgs.get("linux") or {}).get("installed_newest")),
                 tracker=dict(ok=tracker_ok, modified=meta.get("modified"), fetched=meta.get("fetched")), tracker_meta=meta,
                 kev_date=kev_date, kev_set=sorted(c for c in kev if c in all_cves), epss={c: epss[c] for c in epss if c in all_cves}, epss_fetched=epss_ts, totals=totals, low=low, ignored=ignored,
                 findings=sorted(findings, key=lambda f: (-f["risk"], f["source"], f["cve"])),
                 services=service_state(pkgs, {f["source"] for f in findings}) if findings else {}, php=php, held=held,
                 packages=len(pkgs), errors=errors)
    if not tracker_ok and old.get("findings"):
        for k in ("findings", "services"):
            state[k] = old.get(k, state[k])
        state["tracker"] = old.get("tracker", state["tracker"])
        state["stale"] = True
    tmp = STATE + ".tmp"
    with open(tmp, "w") as f:
        json.dump(state, f)
    os.replace(tmp, STATE)


_cache = {"mtime": 0, "state": None}


def load_state():
    try:
        m = os.stat(STATE).st_mtime
    except OSError:
        return None
    if _cache["mtime"] != m:
        try:
            _cache.update(mtime=m, state=json.load(open(STATE)))
        except (OSError, ValueError):
            return None
    return _cache["state"]


def _bg_scan():
    with _lock:
        if _busy["scan"]:
            return False
        _busy["scan"] = True

    def w():
        try:
            subprocess.run([sys.executable, "-c", "from app.modules import vulns; vulns.scan()"], cwd=BASE_DIR, timeout=600,
                           env=dict(os.environ, SM_NO_BG="1"), capture_output=True)
        except Exception:
            pass
        finally:
            _busy["scan"] = False
    threading.Thread(target=w, daemon=True, name="vulns-scan").start()
    return True


def state(trigger=True):
    st = load_state()
    if trigger and V()["enabled"] and (not st or time.time() - st.get("checked", 0) > V()["check_hours"] * 3600):
        _bg_scan()
    return st


@bp.get("/")
def api_state():
    st = state()
    if not st:
        return jsonify(busy=_busy["scan"], state=None)
    return jsonify(busy=_busy["scan"], state=st, summary={k: len(v) if isinstance(v, list) else v for k, v in summarize(st).items()})


@bp.post("/refresh")
@admin_only
def api_refresh():
    return jsonify(started=_bg_scan())


def _top(fs, n=3):
    pk = {}
    for f in fs:
        pk.setdefault(f["source"], []).append(f["cve"])
    return ", ".join(f"{s} ({len(c)})" for s, c in list(pk.items())[:n]) + (" …" if len(pk) > n else "")


def checks():
    if not V()["enabled"]:
        return []
    th = V()
    st = state()
    if not st:
        return [dict(id="sec.cve", group="Security", name="CVE check", status="info", message="first check running...")]
    res = []
    s = summarize(st, th)
    tot = st.get("totals") or {}
    age_h = (time.time() - (st.get("tracker", {}).get("fetched") or st.get("checked", 0))) / 3600
    if st.get("errors") or st.get("stale") or age_h > 48:
        msg = "; ".join(st.get("errors") or []) or f"Data not refreshed for {age_h:.0f} h"
        res.append(dict(id="sec.data", group="Security", name="CVE-Datenquellen", status="warn", message=msg[:200]))
    else:
        res.append(dict(id="sec.data", group="Security", name="CVE-Datenquellen", status="ok",
                        message=f"Queried Debian Tracker, CISA KEV, EPSS, php.net (last {time.strftime('%m-%d %H:%M', time.localtime(st['checked']))}, {st.get('packages', 0)} packages checked)"))
    fx = s["fixable"]
    if fx:
        crit = any(f["risk"] >= 2 for f in fx) or s["oldest_fix_days"] >= th["crit_days"]
        res.append(dict(id="sec.fix", group="Security", name="Sicherheitsupdates (CVE)", status="crit" if crit else "warn",
                        message=f"{len({f['source'] for f in fx})} package(s) with {len(fx)} CVE(s) fixed but not installed: {_top(fx)} "
                                f"- open for {s['oldest_fix_days']:.0f} days (apt update && apt upgrade)"))
    else:
        inac = [f for f in s["inactive"] if f["kind"] == "fixable"]
        res.append(dict(id="sec.fix", group="Security", name="Sicherheitsupdates (CVE)", status="info" if inac else "ok",
                        message="all known fixes installed" + (f" (pending only in services that are not running: {_top(inac)})" if inac else "")))
    rb = s["reboot"]
    if tot.get("reboot"):
        hi = [f for f in rb if f["risk"] >= 2]
        crit = any(f["risk"] >= 3 for f in rb) or s["oldest_reboot_days"] >= th["crit_days"]
        res.append(dict(id="sec.reboot", group="Security", name="Reboot for security fixes", status="crit" if crit else "warn",
                        message=f"Kernel {st['kernel']['newest']} is installed, {st['kernel']['running']} is running: a reboot fixes {tot['reboot']} CVE(s)"
                                + (f", {len(hi)} of them with elevated risk" if hi else "") + f" (open for {s['oldest_reboot_days']:.0f} days)"))
    ex = s["exploited"]
    act = [f for f in ex if f["kind"] in ("fixable", "reboot")]
    if act:
        res.append(dict(id="sec.kev", group="Security", name="Actively exploited vulnerabilities", status="crit",
                        message=f"{len(act)} CVE(s) actively exploited according to CISA and fixable with an update or reboot: " + ", ".join(f['cve'] for f in act[:4])))
    elif ex:
        res.append(dict(id="sec.kev", group="Security", name="Actively exploited vulnerabilities", status="warn",
                        message=f"{len(ex)} CVE(s) actively exploited according to CISA but without a fix for this Debian version yet: "
                                + ", ".join(f"{f['cve']} ({f['source']})" for f in ex[:4])))
    else:
        res.append(dict(id="sec.kev", group="Security", name="Actively exploited vulnerabilities", status="ok", message="no installed software affected by the CISA list of exploited vulnerabilities"))
    op = s["open"] + s["nofix_yet"]
    n_open = tot.get("open", 0) + tot.get("nofix_yet", 0) - len(s["inactive"])
    if op or n_open > 0:
        hi = [f for f in op if f["risk"] >= 2]
        res.append(dict(id="sec.open", group="Security", name="Open vulnerabilities without a fix", status="info",
                        message=f"{max(n_open, len(op))} CVE(s) in {len({f['source'] for f in op})} package(s) without an available fix (mostly low risk, not fixable by an update)"
                                + (f"; elevated risk: {_top(hi)}" if hi else "")
                                + (f" · {len(s['inactive'])} in services that are not running ({_top(s['inactive'], 2)})" if s["inactive"] else "")))
    for p in st.get("php", []):
        if p["status"] == "ok":
            msg, stt = f"PHP {p['installed']} is the latest version of its branch", "ok"
        elif p["status"] == "update":
            msg, stt = f"PHP {p['installed']} → {p['latest']} available ({p['note']})" + (", security release" if p["security"] else ""), "crit" if p["security"] else "warn"
        elif p["status"] == "update_pending":
            msg, stt = f"PHP {p['installed']}, new: {p['latest']} ({p['note']})" + (", security release" if p["security"] else ""), "warn" if p["security"] else "info"
        elif p["status"] == "eol":
            msg, stt = f"PHP {p['installed']}: {p['note']}", "warn"
        else:
            msg, stt = f"PHP {p['installed']}: {p['note']}", "info"
        res.append(dict(id=f"sec.php.{p['branch']}", group="Security", name=f"PHP {p['branch']}", status=stt, message=msg))
    return res
