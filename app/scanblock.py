"""Scanner and bot detection from the Apache access logs, with a permanent ban list.

Run as root from the project folder:
    .venv/bin/python -m app.scanblock report    # analyse only
    .venv/bin/python -m app.scanblock apply     # ban permanently (Apache ban list, HTTP 403)
    .venv/bin/python -m app.scanblock list      # show current permanent bans
    .venv/bin/python -m app.scanblock remove <IP|network>

Flagged are visitors that request paths no normal visitor knows (/.env, /.git/config, web shells),
announce themselves as scanners in the user agent, claim to be Google/Bing/Apple/Baidu/Yandex but fail
the reverse DNS check, or mostly trigger error pages. Own and internal addresses, Cloudflare, admin IPs,
verified search engines and known services are never banned. Several hits in one /24 (IPv6: /64) are only
merged into a network if every address seen in the log from that network was flagged.
"""
import bisect
import collections
import datetime
import glob
import gzip
import ipaddress
import json
import os
import re
import socket
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor

def _log_glob():
    try:
        from .config import CFG
        return os.path.join(CFG["paths"]["apache_log_dir"], "access_*.log*")
    except Exception:
        return "/var/log/apache2/access_*.log*"


LOG_GLOB = None
PERM_FILE = "/var/lib/f2b-apache/permanent.json"
BANLIST_TOOL = "/usr/local/sbin/f2b-apache-banlist"
ADMIN_FILE = "/etc/fail2ban/admin-ips.list"

HOT_ALWAYS = re.compile(
    r"(?i)(/\.(env|git|svn|hg|aws|ssh|docker|vscode|idea|npmrc|htpasswd|ds_store|dev\.vars|bash_history|circleci)\b|/\.env[._-]"
    r"|sftp(-config)?\.json|/vendor/phpunit|/phpunit/|eval-stdin|/boaform|/GponForm|/HNAP1|/actuator/|/manager/html"
    r"|/wp-admin/(setup-config|install)\.php|/shell\.php|/c99|/r57|/wso\.php|/id_rsa|/sendgrid\.env|/_profiler)")
HOT_FAIL = re.compile(
    r"(?i)(xmlrpc\.php|/wp-content/(plugins|themes|uploads)/[^?]*\.php|/wp-includes/[^?]*\.php|/cgi-bin/|/solr/|/jenkins|/telescope"
    r"|/server-(status|info)|/phpinfo|/info\.php|/test\.php|/config\.ya?ml|\.(sql|bak|old|orig|swp)(\.gz|\.zip)?$"
    r"|/backup[^/]*\.(zip|tar|gz|sql)|/dump\.|/docker-compose|/terraform|/s3cfg)")
SCAN_UA = re.compile(
    r"(?i)TLM-Audit|zgrab|masscan|nmap|nikto|sqlmap|nuclei|wpscan|WP-Safe-Scanner|CMSFingerprint|CMS-Checker|dirbuster|gobuster|ffuf|hydra|"
    r"censys|shodan|internet-?measurement|expanse|paloalto|binaryedge|netcraft|leakix|l9explore|l9tcpid|zmap|projectdiscovery|acunetix|"
    r"nessus|openvas|qualys|webinspect|burp|arachni|libredtail|researchscan|stretchoid|netsystemsresearch|modatscanner|Mozlila|Bulid/")
CLAIMS = {
    r"googlebot|google-inspectiontool|googleother|adsbot-google|mediapartners-google|apis-google|storebot-google":
        (".googlebot.com", ".google.com", ".googleusercontent.com"),
    r"bingbot|bingpreview|msnbot": (".search.msn.com",),
    r"applebot": (".applebot.apple.com",),
    r"baiduspider": (".baidu.com", ".baidu.jp"),
    r"yandex(bot|images)": (".yandex.ru", ".yandex.net", ".yandex.com"),
}
KNOWN_UA = re.compile(
    r"(?i)duckduckbot|facebookexternalhit|meta-externalagent|twitterbot|linkedinbot|discordbot|telegrambot|whatsapp|pinterest|petalbot|"
    r"semrush|ahrefs|mj12|dotbot|gptbot|amazonbot|oai-searchbot|chatgpt-user|perplexity|ccbot|bytespider|"
    r"uptimerobot|statuscake|pingdom|twitchquizbot|moonfin|jellyfin|gstreamer|cloudflare|server-manager-probe")
CF = "103.21.244.0/22 103.22.200.0/22 103.31.4.0/22 104.16.0.0/13 104.24.0.0/14 108.162.192.0/18 131.0.72.0/22 141.101.64.0/18 " \
     "162.158.0.0/15 172.64.0.0/13 173.245.48.0/20 188.114.96.0/20 190.93.240.0/20 197.234.240.0/22 198.41.128.0/17 2400:cb00::/32 " \
     "2405:8100::/32 2405:b500::/32 2606:4700::/32 2803:f800::/32 2a06:98c0::/29 2c0f:f248::/32"
PRIVATE = "127.0.0.0/8 10.0.0.0/8 172.16.0.0/12 192.168.0.0/16 169.254.0.0/16 ::1/128 fe80::/10 fc00::/7"
SHARED = "104.28.0.0/16 172.224.0.0/12 2a09:bac0::/29 2606:54c0::/32"


def _nets(s):
    return [ipaddress.ip_network(x) for x in s.split()]


CF_NETS, PRIVATE_NETS, SHARED_NETS = _nets(CF), _nets(PRIVATE), _nets(SHARED)


def own_nets():
    out = list(PRIVATE_NETS)
    try:
        import psutil
        for addrs in psutil.net_if_addrs().values():
            for a in addrs:
                if a.family in (socket.AF_INET, socket.AF_INET6) and a.address:
                    ip = a.address.split("%")[0]
                    out.append(ipaddress.ip_network(ip + ("/128" if ":" in ip else "/32"), strict=False))
                    if ":" in ip and not ip.startswith("fe80"):
                        out.append(ipaddress.ip_network(ip + "/64", strict=False))
    except Exception:
        pass
    try:
        from .config import CFG
        out += _nets(" ".join(CFG.get("own_networks") or []))
    except Exception:
        pass
    return out


def _in(ip, nets):
    a = ipaddress.ip_address(ip)
    return any(a.version == n.version and a in n for n in nets)


def admin_ips():
    out = []
    try:
        for line in open(ADMIN_FILE):
            line = line.split("#")[0].strip()
            if line:
                out.append(line)
    except OSError:
        pass
    return out


def _admin_nets():
    out = []
    for line in admin_ips():
        try:
            out.append(ipaddress.ip_network(line, strict=False))
        except ValueError:
            pass
    return out


def _range_of(ip):
    a = ipaddress.ip_address(ip)
    return ipaddress.ip_network((ip, 24 if a.version == 4 else 64), strict=False)


def collect(files=None):
    from app.modules import weblogs as w
    stats = {}
    for p in files or glob.glob(LOG_GLOB or _log_glob()):
        m = w.FILE_RE.match(os.path.basename(p))
        if not m:
            continue
        host = m.group(2)
        op = gzip.open if p.endswith(".gz") else open
        try:
            fh = op(p, "rt", errors="replace")
        except OSError:
            continue
        with fh:
            for line in fh:
                m = w.ACCESS_RE.match(line)
                if not m:
                    continue
                ip, tstr, req, status, _size, ua, _dur = m.groups()
                if ip in ("127.0.0.1", "::1") or ua == "server-manager-probe":
                    continue
                s = stats.get(ip)
                if s is None:
                    s = stats[ip] = {"n": 0, "bad": 0, "hot": set(), "hotn": 0, "ua": collections.Counter(),
                                     "hosts": set(), "ok": 0, "paths": collections.Counter(), "last": 0}
                try:
                    s["last"] = max(s["last"], w._access_ts(tstr))
                except Exception:                              # noqa: BLE001
                    pass
                code = int(status)
                s["n"] += 1
                s["hosts"].add(host)
                if code in (400, 401, 403, 404, 405, 408, 444) or code >= 500:
                    s["bad"] += 1
                else:
                    s["ok"] += 1
                rm = w.REQ_RE.match(req)
                path = rm.group(2).split("?")[0][:150] if rm else "(invalid)"
                if HOT_ALWAYS.search(path) or (code >= 400 and HOT_FAIL.search(path)):
                    s["hotn"] += 1
                    if len(s["hot"]) < 12:
                        s["hot"].add(path)
                if len(s["ua"]) < 6:
                    s["ua"][ua[:120]] += 1
                if len(s["paths"]) < 30:
                    s["paths"][path] += 1
    return stats


def rdns_verified(ip, suffixes):
    try:
        socket.setdefaulttimeout(3)
        host = socket.gethostbyaddr(ip)[0].lower()
        if not host.endswith(suffixes):
            return False, host
        return ip in {x[4][0] for x in socket.getaddrinfo(host, None)}, host
    except socket.herror:
        return False, "no PTR"
    except Exception:
        return None, "DNS error"


def _to_nets(items):
    out = []
    for x in items or ():
        try:
            out.append(ipaddress.ip_network(x["net"] if isinstance(x, dict) else x, strict=False))
        except (ValueError, KeyError):
            pass
    return out


def classify(stats, verify=True, allow=(), blocked_nets=()):
    admin = _admin_nets()
    own = own_nets()
    allow_nets, done_nets = _to_nets(allow), _to_nets(blocked_nets)
    skipped = collections.Counter()
    blocked = {}
    claim_check = {}
    for ip, s in stats.items():
        if _in(ip, own) or _in(ip, CF_NETS) or (admin and _in(ip, admin)):
            skipped["eigene/Cloudflare/Admin"] += 1
            continue
        if allow_nets and _in(ip, allow_nets):
            skipped["Ausnahmeliste"] += 1
            continue
        if done_nets and _in(ip, done_nets):
            skipped["already banned"] += 1
            continue
        if _in(ip, SHARED_NETS):
            skipped["shared egress IP (WARP/Private Relay)"] += 1
            continue
        uas = " | ".join(s["ua"])
        reasons = []
        m = SCAN_UA.search(uas)
        if m:
            reasons.append(f"Scanner user agent ({m.group(0)})")
        verified = False
        for pat, suffixes in CLAIMS.items():
            if re.search("(?i)" + pat, uas):
                claim_check[ip] = suffixes
                break
        n, bad = s["n"], s["bad"]
        ratio = bad / n
        if len(s["hot"]) >= 2 or (len(s["hot"]) == 1 and s["hotn"] >= 3):
            reasons.append(f"{s['hotn']}× scan paths ({', '.join(sorted(s['hot'])[:2])})")
        if n >= 30 and ratio >= 0.9 and len(s["hosts"]) >= 2:
            reasons.append(f"{ratio:.0%} error pages on {len(s['hosts'])} vhosts")
        elif n >= 60 and ratio >= 0.95:
            reasons.append(f"{ratio:.0%} error pages ({n} requests)")
        if reasons:
            blocked[ip] = reasons
        elif KNOWN_UA.search(uas) or ip in claim_check:
            skipped["known service or bot"] += 1
    if verify and claim_check:
        with ThreadPoolExecutor(16) as ex:
            res = dict(zip(claim_check, ex.map(lambda i: rdns_verified(i, claim_check[i]), claim_check)))
        for ip, (ok, host) in res.items():
            if ok is False:
                blocked.setdefault(ip, []).append(f"claims to be a search engine, reverse DNS: {host}")
            elif ok:
                skipped["verified search engine"] += 1
    return blocked, skipped


def plan(stats, blocked):
    by = collections.defaultdict(list)
    for ip in stats:
        by[_range_of(ip)].append(ip)
    entries = []
    for rg, ips in by.items():
        hits = [i for i in ips if i in blocked]
        if not hits:
            continue
        if len(hits) >= 2 and len(hits) == len(ips) and not _in(str(rg.network_address), SHARED_NETS):
            net = str(rg)
        else:
            net = None
        groups = [(net, hits)] if net else [(i, [i]) for i in hits]
        for name, members in groups:
            first = max(members, key=lambda i: stats[i]["n"])
            why = blocked[first][0]
            hosts = collections.Counter()
            for i in members:
                hosts.update(stats[i]["hosts"])
            entries.append({
                "net": name, "ips": len(members), "n": sum(stats[i]["n"] for i in members), "kind": _kind(why),
                "why": f"{len(members)} flagged addresses in the network: {why}" if net else why,
                "hosts": sorted(hosts)[:5], "last": max(stats[i].get("last", 0) for i in members),
                "ua": next(iter(stats[first]["ua"]), "")[:80], "paths": sorted(stats[first]["hot"] or stats[first]["paths"])[:3]})
    return sorted(entries, key=lambda e: -e["n"])


def _kind(why):
    if why.startswith("Scanner user agent"):
        return "ua"
    if "scan paths" in why:
        return "path"
    if "search engine" in why:
        return "fake"
    return "errors"


def load_perm():
    try:
        return json.load(open(PERM_FILE))
    except Exception:
        return []


def save_perm(entries):
    os.makedirs(os.path.dirname(PERM_FILE), exist_ok=True)
    tmp = PERM_FILE + ".tmp"
    json.dump(entries, open(tmp, "w"), ensure_ascii=False, indent=0)
    os.replace(tmp, PERM_FILE)


def merge(existing, new):
    today = datetime.date.today().isoformat()
    cur = {e["net"]: e for e in existing}
    for e in new:
        cur.setdefault(e["net"], {"net": e["net"], "why": e["why"], "added": today})
    nets = [(ipaddress.ip_network(k, strict=False), k) for k in cur]
    big = [n for n, _ in nets if n.num_addresses > 1]
    out = []
    for n, k in nets:
        if n.num_addresses == 1 and any(n.version == b.version and n.network_address in b for b in big):
            continue
        out.append(cur[k])
    return sorted(out, key=lambda e: e["added"] + e["net"])


def rebuild():
    if not os.path.exists(BANLIST_TOOL):
        return subprocess.CompletedProcess([BANLIST_TOOL], 127, "", f"{BANLIST_TOOL} is missing, set up the ban list with: setup.sh --with-banlist")
    return subprocess.run([BANLIST_TOOL, "rebuild"], capture_output=True, text=True)


def _ip_int(ip):
    a = ipaddress.ip_address(ip)
    return a.version, int(a)


def activity(stats, perm):
    ranges = {4: [], 6: []}
    for i, e in enumerate(perm):
        try:
            n = ipaddress.ip_network(e["net"], strict=False)
        except ValueError:
            continue
        ranges[n.version].append((int(n.network_address), int(n.broadcast_address), i))
    starts = {v: sorted(r) for v, r in ranges.items()}
    keys = {v: [x[0] for x in r] for v, r in starts.items()}
    out = {}
    for ip, s in stats.items():
        try:
            v, n = _ip_int(ip)
        except ValueError:
            continue
        k = bisect.bisect_right(keys[v], n) - 1
        if k >= 0 and starts[v][k][0] <= n <= starts[v][k][1]:
            a = out.setdefault(starts[v][k][2], [0, 0])
            a[0] += s["n"]
            a[1] = max(a[1], s.get("last", 0))
    return {perm[i]["net"]: {"n": a[0], "last": a[1]} for i, a in out.items()}


def scan(verify=True, allow=None, perm=None):
    t0 = time.time()
    perm = load_perm() if perm is None else perm
    stats = collect()
    blocked, skipped = classify(stats, verify, allow if allow is not None else load_allow(), perm)
    entries = plan(stats, blocked)
    total = sum(s["n"] for s in stats.values())
    return {"time": int(t0), "duration": round(time.time() - t0, 1), "ips": len(stats), "requests": total,
            "since": min((s["last"] for s in stats.values() if s["last"]), default=0),
            "suspicious_ips": len(blocked), "suspicious_requests": sum(stats[i]["n"] for i in blocked),
            "skipped": dict(skipped), "candidates": entries, "activity": activity(stats, perm)}


def _cfg_path():
    from .config import DATA_DIR
    return os.path.join(DATA_DIR, "scanblock.json")


def load_cfg():
    try:
        c = json.load(open(_cfg_path()))
    except Exception:
        c = {}
    c.setdefault("allow", [])
    c.setdefault("auto_scan", False)
    c.setdefault("auto_apply", False)
    c.setdefault("auto_hour", 4)
    c.setdefault("cf_sync", False)
    c.setdefault("last_auto", "")
    c.setdefault("auto_days", 7)
    c.setdefault("notify", True)
    c.setdefault("notified", [])
    c.setdefault("geo_auto", False)
    c.setdefault("last_geo", "")
    return c


def save_cfg(c):
    p = _cfg_path()
    os.makedirs(os.path.dirname(p), exist_ok=True)
    tmp = p + ".tmp"
    json.dump(c, open(tmp, "w"), ensure_ascii=False, indent=1)
    os.chmod(tmp, 0o600)
    os.replace(tmp, p)


def load_allow():
    return load_cfg()["allow"]


def check_net(text):
    net = ipaddress.ip_network(str(text).strip(), strict=False)
    if net.num_addresses > 2 ** (8 if net.version == 4 else 64):
        raise ValueError("Network too large (at most /24 or /64)")
    for bad in own_nets() + CF_NETS + _admin_nets():
        if bad.version == net.version and net.overlaps(bad):
            raise ValueError(f"{net} overlaps a protected address ({bad})")
    return str(net.network_address) if net.num_addresses == 1 else str(net)


def _report(stats, blocked, skipped, entries):
    tot = sum(s["n"] for s in stats.values())
    hit = sum(stats[i]["n"] for i in blocked)
    print(f"Visitor IPs in the log: {len(stats)}  ·  requests: {tot}")
    print(f"Skipped: {dict(skipped)}")
    print(f"Flagged IPs: {len(blocked)} ({hit} requests = {hit * 100 / max(tot, 1):.1f} %)  ->  ban entries: {len(entries)}")
    c = collections.Counter(re.sub(r"[\d.]+× |\(.*|\d+ flagged.*", "", r[0]).strip()[:48] for r in blocked.values())
    for k, n in c.most_common(8):
        print(f"   {n:5}  {k}")


def main(argv):
    cmd = argv[1] if len(argv) > 1 else "report"
    if cmd == "list":
        for e in load_perm():
            print(f"{e['added']}  {e['net']:40} {e['why'][:80]}")
        return 0
    if cmd == "remove":
        keep = [e for e in load_perm() if e["net"] != argv[2]]
        save_perm(keep)
        print(rebuild().stderr or "entfernt")
        return 0
    perm = load_perm()
    stats = collect()
    blocked, skipped = classify(stats, True, load_allow(), perm)
    entries = plan(stats, blocked)
    _report(stats, blocked, skipped, entries)
    if cmd == "apply":
        merged = merge(perm, entries)
        save_perm(merged)
        r = rebuild()
        print(f"Permanent bans now: {len(merged)}", r.stderr.strip())
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
