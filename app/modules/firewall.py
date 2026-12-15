import collections
import ipaddress
import re
import shlex
import threading
import time
import uuid
from datetime import datetime

from flask import Blueprint, jsonify, request

from .. import auth, fwback, store
from ..auth import admin_only, client_ip
from ..config import CFG
from ..util import cached, read_text, run, tail_lines, write_text
from . import configfiles

bp = Blueprint("firewall", __name__, url_prefix="/api/firewall")
WORLD4, WORLD6 = "203.0.113.77", "2001:db8::77"
COMMON = {22: "SSH", 25: "SMTP", 53: "DNS", 80: "HTTP", 110: "POP3", 143: "IMAP", 443: "HTTPS", 465: "SMTPS", 587: "Submission",
          993: "IMAPS", 995: "POP3S", 3306: "MariaDB/MySQL", 5432: "PostgreSQL", 6379: "Redis", 8096: "Jellyfin", 8920: "Jellyfin TLS",
          9090: "Cockpit", 25565: "Minecraft", 19999: "Netdata", 38281: "Archipelago", 7359: "Jellyfin Discovery",
          1900: "UPnP/DLNA", 4190: "ManageSieve", 5900: "VNC", 5901: "VNC"}


def _parse_rule(rest):
    r = dict(raw=rest, iface_in=None, iface_out=None, proto=None, src=None, dst=None, dports=None, sports=None,
             ctstate=None, target=None, comment=None, neg=set(), unknown=False)
    try:
        t = shlex.split(rest)
    except ValueError:
        t = rest.split()
    i, neg = 0, False
    while i < len(t):
        a = t[i]
        nxt = t[i + 1] if i + 1 < len(t) else None
        if a == "!":
            neg = True
            i += 1
            continue
        key = {"-i": "iface_in", "-o": "iface_out", "-p": "proto", "-s": "src", "-d": "dst", "-j": "target", "-g": "target",
               "--dport": "dports", "--dports": "dports", "--destination-port": "dports", "--sport": "sports",
               "--sports": "sports", "--ctstate": "ctstate", "--state": "ctstate", "--comment": "comment"}.get(a)
        if key and nxt is not None:
            r[key] = nxt
            if neg:
                r["neg"].add(key)
            neg = False
            i += 2
            continue
        if a in ("--match-set", "--set", "--hashlimit-name", "--limit", "--recent", "--rcheck", "--update"):
            r["unknown"] = True
        neg = False
        i += 1
    return r


def parse_save(text):
    tables, cur = {}, None
    for line in text.splitlines():
        line = line.strip()
        if line.startswith("*"):
            cur = tables.setdefault(line[1:], {})
        elif line.startswith(":") and cur is not None:
            m = re.match(r":(\S+) (\S+) \[(\d+):(\d+)\]", line)
            if m:
                cur[m.group(1)] = dict(name=m.group(1), policy=None if m.group(2) == "-" else m.group(2), rules=[],
                                       pkts=int(m.group(3)), bytes=int(m.group(4)))
        elif cur is not None:
            m = re.match(r"^(?:\[(\d+):(\d+)\] )?-A (\S+) (.*)$", line)
            if m and m.group(3) in cur:
                rule = _parse_rule(m.group(4))
                rule["pkts"], rule["bytes"] = (int(m.group(1)), int(m.group(2))) if m.group(1) else (None, None)
                rule["n"] = len(cur[m.group(3)]["rules"]) + 1
                cur[m.group(3)]["rules"].append(rule)
    return tables


@cached(5)
def ruleset(family=4):
    if fwback.backend() == "nftables":
        return fwback.nft_ruleset(family)
    cmd = "iptables-save" if family == 4 else "ip6tables-save"
    r = run([cmd, "-c"], timeout=20)
    return parse_save(r.out) if r.ok else {}


def _port_match(spec, port):
    if not spec:
        return True
    for p in spec.split(","):
        if ":" in p:
            lo, _, hi = p.partition(":")
            if int(lo or 0) <= port <= int(hi or 65535):
                return True
        elif p.isdigit() and int(p) == port:
            return True
    return False


def _match(rule, proto, port, iface, src):
    if rule["unknown"]:
        return False
    st = rule["ctstate"]
    if st and "NEW" not in st.split(","):
        return False
    neg = rule["neg"]
    if rule["iface_in"]:
        eq = rule["iface_in"].rstrip("+") == iface or (rule["iface_in"].endswith("+") and iface.startswith(rule["iface_in"][:-1]))
        if eq == ("iface_in" in neg):
            return False
    if rule["proto"] and rule["proto"] not in ("all", "0"):
        p = rule["proto"]
        want = {"ipv6-icmp": "icmp6"}.get(p, p)
        if (want == proto) == ("proto" in neg):
            return False
    if rule["src"]:
        try:
            inside = ipaddress.ip_address(src) in ipaddress.ip_network(rule["src"], strict=False)
        except ValueError:
            return False
        if inside == ("src" in neg):
            return False
    if rule["dports"] and proto in ("tcp", "udp"):
        if _port_match(rule["dports"], port) == ("dports" in neg):
            return False
    elif rule["dports"]:
        return False
    return True


def simulate(chains, chain, proto, port, iface, src, depth=0):
    c = chains.get(chain)
    if not c or depth > 8:
        return None, None
    for rule in c["rules"]:
        if not _match(rule, proto, port, iface, src):
            continue
        tg = rule["target"]
        if tg in ("ACCEPT", "DROP", "REJECT"):
            return tg, rule
        if tg == "RETURN":
            return None, None
        if tg in chains:
            res, rr = simulate(chains, tg, proto, port, iface, src, depth + 1)
            if res:
                return res, rr
    return None, None


def _restricted_sources(chains, chain, proto, port, iface):
    srcs = []
    for rule in chains.get(chain, {}).get("rules", []):
        if rule["target"] == "ACCEPT" and rule["src"] and not rule["unknown"] and "src" not in rule["neg"]:
            if (not rule["iface_in"] or rule["iface_in"] == iface) and (not rule["proto"] or rule["proto"] == proto) \
                    and _port_match(rule["dports"], port) and rule["dports"]:
                srcs.append(rule["src"])
    return srcs


def classify(chains, base_chain, proto, port, iface, family):
    world = WORLD4 if family == 4 else WORLD6
    res, rule = simulate(chains, base_chain, proto, port, iface, world)
    pol = chains.get(base_chain, {}).get("policy")
    if res == "ACCEPT":
        return "open", "allowed (rule %d)" % rule["n"]
    if res in ("DROP", "REJECT"):
        srcs = _restricted_sources(chains, base_chain, proto, port, iface)
        if srcs:
            return "restricted", "only from " + ", ".join(sorted(set(srcs)))
        return "blocked", "blocked from outside (rule %d)" % rule["n"]
    if pol in ("DROP", "REJECT"):
        srcs = _restricted_sources(chains, base_chain, proto, port, iface)
        if srcs:
            return "restricted", "only from " + ", ".join(sorted(set(srcs)))
        return "blocked", f"Policy {pol}"
    return "open", "no rule, policy ACCEPT"


def _input_chains(chains):
    return ["INPUT"] + sorted(k for k in chains if k.startswith("INPUT#"))


def classify_input(chains, proto, port, iface, family):
    order = {"open": 0, "restricted": 1, "blocked": 2}
    res = [classify(chains, n, proto, port, iface, family) for n in _input_chains(chains)]
    return max(res, key=lambda x: order[x[0]])


def docker_exposure():
    from . import docker
    chains = ruleset(4).get("filter", {})
    iface = CFG["public_iface"]
    out = {}
    for p in docker.published_ports():
        if p["host_ip"] in ("127.0.0.1", "::1"):
            out[(p["proto"], p["host_port"])] = dict(verdict="local", detail="bound locally only")
            continue
        v, d = classify(chains, "DOCKER-USER", p["proto"], p["container_port"], iface, 4)
        if v == "open" and "Policy" in d:
            d = "no DOCKER-USER rule, container port directly reachable"
        out[(p["proto"], p["host_port"])] = dict(verdict=v, detail=d)
    return out


def _bind_info(local):
    addr, _, port = local.rpartition(":")
    addr = addr.strip("[]").split("%")[0]
    if addr.lower().startswith("::ffff:") and "." in addr:
        addr = addr[7:]
    return addr, int(port)


@cached(20)
def listeners():
    r = run(["ss", "-tulnpH"], timeout=15)
    from . import docker
    dport = {(p["proto"], p["host_port"]): p["container"] for p in docker.published_ports()}
    dexp = docker_exposure()
    v4, v6 = ruleset(4).get("filter", {}), ruleset(6).get("filter", {})
    iface = CFG["public_iface"]
    groups = collections.OrderedDict()
    for line in r.out.splitlines():
        f = line.split(None, 6)
        if len(f) < 5:
            continue
        proto = f[0]
        addr, port = _bind_info(f[4])
        m = re.search(r'\(\("([^"]+)"', f[6]) if len(f) > 6 else None
        g = groups.setdefault((proto, port), dict(proto=proto, port=port, addrs=[], process=m.group(1) if m else ""))
        g["addrs"].append(addr or "*")
    rows = []
    order = {"open": 0, "restricted": 1, "blocked": 2}
    for (proto, port), g in groups.items():
        addrs = g["addrs"]
        row = dict(proto=proto, port=port, address=" + ".join(dict.fromkeys(addrs)), process=g["process"],
                   service=COMMON.get(port, ""))
        loopback = all(a.startswith("127.") or a == "::1" for a in addrs)
        internal = all(a.startswith(("192.168.", "10.", "172.16.", "fe80")) or a.startswith("127.") or a == "::1" for a in addrs)
        if (proto, port) in dport:
            row["process"] = "Docker: " + dport[(proto, port)]
            if loopback:
                row.update(scope="local", verdict="local", detail="bound locally only")
            else:
                e = dexp.get((proto, port), {})
                row.update(scope="public", verdict=e.get("verdict", "open"), detail=e.get("detail", ""))
        elif loopback:
            row.update(scope="local", verdict="local", detail="bound locally only")
        elif internal:
            row.update(scope="internal", verdict="internal", detail="internal network")
        else:
            fams = set()
            for a in addrs:
                if a in ("*", ""):
                    fams |= {4, 6}
                elif a == "::":
                    fams |= {4, 6}
                elif ":" in a:
                    fams.add(6)
                else:
                    fams.add(4)
            res = {fam: classify_input(v4 if fam == 4 else v6, proto, port, iface, fam) for fam in sorted(fams)}
            best = min(res.values(), key=lambda x: order[x[0]])
            detail = best[1]
            if len(res) > 1 and len({v[0] for v in res.values()}) > 1:
                detail = " · ".join(f"IPv{fam}: {v[1]}" for fam, v in res.items())
            row.update(scope="public", verdict=best[0], detail=detail)
        rows.append(row)
    return sorted(rows, key=lambda r: ({"open": 0, "restricted": 1, "blocked": 2, "internal": 3, "local": 4}[r["verdict"]], r["port"]))


def baseline_state():
    base = store.kv_get("fw_baseline")
    cur = sorted({f"{r['proto']}/{r['port']}" for r in listeners() if r["verdict"] in ("open", "restricted")})
    if base is None:
        store.kv_set("fw_baseline", dict(ports=cur, set_at=int(time.time()), auto=True))
        base = store.kv_get("fw_baseline")
    new = [p for p in cur if p not in base["ports"]]
    gone = [p for p in base["ports"] if p not in cur]
    return dict(baseline=base, current=cur, new=new, gone=gone)


def persistence_diff():
    b = fwback.backend()
    if b == "ufw":
        return dict(only_live=[], only_saved=[], note="ufw stores its rules itself")
    if b == "nftables":
        return dict(only_live=[], only_saved=[], note="nftables: persistence lives in /etc/nftables.conf (not managed by the manager)")

    def norm(lines):
        out = collections.Counter()
        for l in lines:
            l = re.sub(r"^\[\d+:\d+\] ", "", l.strip())
            if l.startswith("-A INPUT") or l.startswith("-A DOCKER-USER"):
                out[l] += 1
        return out
    live = run(["iptables-save", "-t", "filter"], timeout=15).out.splitlines()
    try:
        saved = read_text(CFG["paths"]["rules_v4"]).splitlines()
    except Exception:
        return dict(error="rules.v4 not readable")
    a, b = norm(live), norm(saved)
    return dict(only_live=sorted((a - b).elements()), only_saved=sorted((b - a).elements()))


PENDING = {}
SAFE_SECONDS = 90
_pl = threading.Lock()


def _build_spec(action, proto, port, source, iface):
    spec = ["-i", iface, "-p", proto, "--dport", str(port)] if port else ["-i", iface]
    if source:
        spec = ["-s", source] + spec
    return spec


def _rule_args(spec, cid, desc, action):
    return spec + ["-m", "comment", "--comment", f"sm:{cid}:{desc}"[:240], "-j", action]


def _insert_position():
    rules = ruleset(4).get("filter", {}).get("INPUT", {}).get("rules", [])
    pos = None
    for r in rules:
        if r["target"] == "DROP" and r["iface_in"] == CFG["public_iface"] and not r["dports"] and not r["proto"]:
            pos = r["n"]
    return pos or len(rules) + 1


def _undo(undo):
    kind = undo.get("kind", "ipt")
    if kind == "ufw":
        return fwback.ufw_remove(undo)
    if kind == "nft":
        return fwback.nft_remove(undo)
    r = run(["iptables", "-D", "INPUT"] + undo["args"], timeout=15)
    return r.ok, r.text


def _revert(cid):
    with _pl:
        p = PENDING.pop(cid, None)
    if not p:
        return
    _undo(p.get("undo") or dict(kind="ipt", args=p["args"]))
    ruleset.clear()
    listeners.clear()
    store.audit("firewall", "auto", "rollback", f"Rule {cid} removed automatically (not confirmed)", False)


@bp.post("/rules")
@admin_only
def api_add_rule():
    d = request.get_json(silent=True) or {}
    action = d.get("action")
    proto, port, source = d.get("proto"), d.get("port"), (d.get("source") or "").strip()
    if action not in ("ACCEPT", "DROP"):
        return jsonify(error="Action must be ACCEPT or DROP"), 400
    if proto not in ("tcp", "udp"):
        return jsonify(error="Protocol must be tcp or udp"), 400
    try:
        port = int(port) if port not in (None, "") else None
        if port is not None and not 1 <= port <= 65535:
            raise ValueError
        if port is None and not source:
            return jsonify(error="Port or source address required"), 400
        if source:
            net = ipaddress.ip_network(source, strict=False)
            source = str(net)
    except ValueError:
        return jsonify(error="Invalid port or source address"), 400
    if action == "DROP":
        me = client_ip()
        try:
            if source and ipaddress.ip_address(me) in ipaddress.ip_network(source):
                return jsonify(error="This rule would block your own IP address"), 400
        except ValueError:
            pass
        if not source and port in (22, 80, 443):
            return jsonify(error="A blanket DROP for port 22/80/443 is not allowed here"), 400
    cid = uuid.uuid4().hex[:8]
    desc = re.sub(r"[^\w .,\-]", "", str(d.get("comment", "")))[:60] or "manual"
    iface = CFG["public_iface"]
    kind = fwback.backend()
    if kind == "ufw":
        ok, undo, text = fwback.ufw_add(action, proto, port, source, iface, cid, desc)
        args, pos = [], 1
    elif kind == "nftables":
        ok, undo, text = fwback.nft_add(action, proto, port, source, iface, cid, desc)
        args, pos = [], 1
    else:
        spec = _build_spec(action, proto, port, source, iface)
        args = _rule_args(spec, cid, desc, action)
        pos = 1 if action == "DROP" else _insert_position()
        r = run(["iptables", "-I", "INPUT", str(pos)] + args, timeout=15)
        ok, undo, text = r.ok, dict(kind="ipt", args=args), r.text
    if not ok:
        return jsonify(error=text), 500
    persist = bool(d.get("persist"))
    timer = threading.Timer(SAFE_SECONDS, _revert, args=(cid,))
    timer.daemon = True
    with _pl:
        PENDING[cid] = dict(id=cid, args=args, undo=undo, created=time.time(), expires=time.time() + SAFE_SECONDS, persist=persist,
                            pos=pos, desc=desc, action=action, timer=timer)
    timer.start()
    store.kv_set(f"fw_rule:{cid}", dict(args=args, undo=undo, action=action, desc=desc))
    ruleset.clear()
    listeners.clear()
    auth.audit("firewall.rule.add", f"{action} {proto}/{port} src={source or '*'} ({desc}) pos={pos}")
    return jsonify(ok=True, id=cid, seconds=SAFE_SECONDS,
                   message=f"Rule active. Without confirmation it is removed automatically in {SAFE_SECONDS} s.")


def _persist_line(args, action):
    return "-A INPUT " + " ".join(shlex.quote(a) for a in args)


def _rules_v4_edit(fn):
    path = CFG["paths"]["rules_v4"]
    old = read_text(path)
    new = fn(old)
    if new == old:
        return
    configfiles._backup("fw.rules4", old)
    r = run(["iptables-restore", "--test"], input=new, timeout=20)
    if not r.ok:
        raise RuntimeError("rules.v4 check failed: " + r.text)
    write_text(path, new)


@bp.post("/pending/<cid>/<action>")
@admin_only
def api_pending(cid, action):
    with _pl:
        p = PENDING.get(cid)
    if not p:
        return jsonify(error="No pending change (maybe already rolled back)"), 404
    if action == "revert":
        p["timer"].cancel()
        _revert(cid)
        auth.audit("firewall.rule.revert", cid)
        return jsonify(ok=True, message="Rule removed")
    if action != "confirm":
        return jsonify(error="Unknown action"), 400
    p["timer"].cancel()
    with _pl:
        PENDING.pop(cid, None)
    msg = "Rule confirmed (valid until the next reboot)."
    if p.get("undo", {}).get("kind") == "ufw":
        msg = "Rule confirmed (ufw saves it permanently)."
    elif p.get("undo", {}).get("kind") == "nft":
        msg = "Rule confirmed (valid until reboot, add it to /etc/nftables.conf to keep it)."
    elif p["persist"]:
        line = _persist_line(p["args"], p["action"])
        try:
            def edit(txt):
                lines = txt.splitlines()
                in_filter, idx = False, None
                for i, l in enumerate(lines):
                    if l.startswith("*"):
                        in_filter = l == "*filter"
                    if in_filter and p["action"] == "ACCEPT" and l.startswith("-A INPUT") and "-j DROP" in l and "-i " in l \
                            and "--dport" not in l and "-p " not in l:
                        idx = i
                    if in_filter and p["action"] == "DROP" and idx is None and l.startswith("-A INPUT"):
                        idx = i
                if idx is None:
                    raise RuntimeError("Insert position in rules.v4 not found")
                lines.insert(idx, line)
                return "\n".join(lines) + "\n"
            _rules_v4_edit(edit)
            msg = "Rule confirmed and saved permanently in rules.v4."
        except Exception as e:
            msg = f"Rule confirmed (runtime only), saving to rules.v4 failed: {e}"
    auth.audit("firewall.rule.confirm", f"{cid}: {msg}")
    return jsonify(ok=True, message=msg)


@bp.delete("/rules/<cid>")
@admin_only
def api_delete_rule(cid):
    meta = store.kv_get(f"fw_rule:{cid}")
    if not meta or not re.match(r"^[0-9a-f]{8}$", cid):
        return jsonify(error="Only rules created by the manager can be deleted"), 404
    undo = meta.get("undo") or dict(kind="ipt", args=meta["args"])
    ok_, txt = _undo(undo)
    r = type("R", (), dict(ok=ok_, text=txt))
    if undo.get("kind", "ipt") == "ipt":
        line = _persist_line(meta["args"], meta["action"])
        try:
            _rules_v4_edit(lambda t: "\n".join(l for l in t.splitlines() if l.strip() != line.strip()) + "\n")
        except Exception as e:
            return jsonify(ok=r.ok, error=f"Runtime rule removed, rules.v4 not updated: {e}"), 500
    ruleset.clear()
    listeners.clear()
    auth.audit("firewall.rule.delete", cid, r.ok)
    return jsonify(ok=r.ok, output=r.text)


@cached(1800)
def _f2b_conf(jail):
    return {k: run(["fail2ban-client", "get", jail, k], timeout=10).out.strip() for k in ("bantime", "maxretry", "findtime")}


@cached(45)
def fail2ban():
    r = run(["fail2ban-client", "status"], timeout=15)
    if not r.ok:
        return dict(running=False, error=r.text[:200], jails=[])
    m = re.search(r"Jail list:\s*(.*)", r.out)
    names = [j.strip() for j in m.group(1).split(",")] if m else []
    jails = []
    for n in names:
        s = run(["fail2ban-client", "status", n], timeout=15).out
        g = lambda k: int((re.search(rf"{k}:\s*(\d+)", s) or [0, 0])[1])
        banned = (re.search(r"Banned IP list:\s*(.*)", s) or [None, ""])[1].split()
        conf = _f2b_conf(n)
        jails.append(dict(name=n, failed=g("Currently failed"), total_failed=g("Total failed"), banned=g("Currently banned"),
                          total_banned=g("Total banned"), ips=banned, bantime=conf["bantime"], maxretry=conf["maxretry"],
                          findtime=conf["findtime"]))
    return dict(running=True, jails=jails)


@cached(60)
def ban_events():
    try:
        lines = tail_lines(CFG["paths"]["fail2ban_log"], 400, grep=" Ban ", window=30000)
    except Exception:
        return []
    return [l for l in lines][-60:]


@bp.get("/fail2ban")
def api_fail2ban():
    return jsonify(**fail2ban(), events=ban_events())


@bp.post("/fail2ban/<action>")
@admin_only
def api_f2b_action(action):
    d = request.get_json(silent=True) or {}
    try:
        ip = str(ipaddress.ip_address(str(d.get("ip", "")).strip()))
    except ValueError:
        return jsonify(error="Invalid IP address"), 400
    jail = d.get("jail")
    names = [j["name"] for j in fail2ban()["jails"]]
    if action == "ban":
        if jail not in names:
            return jsonify(error="Unknown jail"), 400
        if ip == client_ip():
            return jsonify(error="You would lock yourself out"), 400
        r = run(["fail2ban-client", "set", jail, "banip", ip], timeout=15)
    elif action == "unban":
        r = run(["fail2ban-client", "set", jail, "unbanip", ip], timeout=15) if jail in names else run(["fail2ban-client", "unban", ip], timeout=15)
    else:
        return jsonify(error="Unknown action"), 400
    fail2ban.clear()
    _f2b_conf.clear()
    auth.audit(f"fail2ban.{action}", f"{ip} ({jail or 'all'})", r.ok)
    return jsonify(ok=r.ok, output=r.text)


def _chain_view(chains, name, limit=400):
    c = chains.get(name)
    if not c:
        return None
    return dict(name=name, policy=c["policy"], pkts=c["pkts"], bytes=c["bytes"],
                rules=[{k: v for k, v in r.items() if k in ("n", "raw", "target", "pkts", "bytes", "comment")} for r in c["rules"][:limit]],
                count=len(c["rules"]))


@bp.get("/overview")
def api_overview():
    v4, v6 = ruleset(4), ruleset(6)
    f4, f6 = v4.get("filter", {}), v6.get("filter", {})
    ls = listeners()
    with _pl:
        pend = [dict(id=p["id"], desc=p["desc"], action=p["action"], persist=p["persist"], expires_in=int(p["expires"] - time.time()))
                for p in PENDING.values()]
    managed = []
    for k in store.query("SELECT k,v FROM kv WHERE k LIKE 'fw_rule:%'"):
        import json
        m = json.loads(k["v"])
        managed.append(dict(id=k["k"].split(":")[1], action=m["action"], desc=m["desc"], args=" ".join(m["args"])))
    live_ids = " ".join(r["raw"] + " " + (r.get("comment") or "") for c in f4.values() for r in c["rules"])
    managed = [m for m in managed if f"sm:{m['id']}:" in live_ids]
    chains_all = [n for n in f4 if not n.startswith(("DOCKER", "LIBVIRT", "f2b-"))]
    return jsonify(
        public_iface=CFG["public_iface"], safe_seconds=SAFE_SECONDS, backend=fwback.backend(),
        backend_text=fwback.ufw_status() if fwback.backend() == "ufw" else "",
        v4=dict(input=_chain_view(f4, "INPUT"), input_more=[_chain_view(f4, n) for n in _input_chains(f4)[1:]], docker_user=_chain_view(f4, "DOCKER-USER"), forward=_chain_view(f4, "FORWARD"),
                other=[_chain_view(f4, n) for n in chains_all if n not in ("INPUT", "FORWARD", "OUTPUT")]),
        v6=dict(input=_chain_view(f6, "INPUT"), docker_user=_chain_view(f6, "DOCKER-USER")),
        nat=[dict(raw=r["raw"], pkts=r["pkts"]) for r in v4.get("nat", {}).get("PREROUTING", {}).get("rules", [])][:50] +
            [dict(raw=r["raw"], pkts=r["pkts"]) for r in v4.get("nat", {}).get("DOCKER", {}).get("rules", []) if r["target"] == "DNAT"][:80],
        f2b_chains=[dict(name=n, count=len(c["rules"]) - 1) for n, c in f4.items() if n.startswith("f2b-")],
        listeners=ls, baseline=baseline_state(), pending=pend, managed=managed, persistence=persistence_diff())


@bp.post("/baseline")
@admin_only
def api_baseline():
    cur = sorted({f"{r['proto']}/{r['port']}" for r in listeners() if r["verdict"] in ("open", "restricted")})
    store.kv_set("fw_baseline", dict(ports=cur, set_at=int(time.time()), auto=False))
    auth.audit("firewall.baseline", ",".join(cur))
    return jsonify(ok=True, ports=cur)


def checks():
    res = []
    f4 = ruleset(4).get("filter", {})
    f6 = ruleset(6).get("filter", {})
    iface = CFG["public_iface"]

    def default_deny(chains):
        for name in _input_chains(chains):
            rules = chains.get(name, {}).get("rules", [])
            if chains.get(name, {}).get("policy") in ("DROP", "REJECT") or any(
                    r["target"] in ("DROP", "REJECT") and r["iface_in"] == iface and not r["dports"] and not r["proto"] and not r["src"] for r in rules):
                return True
        return False
    res.append(dict(id="fw.v4", group="Firewall", name="IPv4 Default-Deny", status="ok" if default_deny(f4) else "crit",
                    message=f"Incoming traffic on {iface} is dropped by default" if default_deny(f4) else "NO default-deny rule, all ports open!"))
    if f6:
        res.append(dict(id="fw.v6", group="Firewall", name="IPv6 Default-Deny", status="ok" if default_deny(f6) else "crit",
                        message="active" if default_deny(f6) else "IPv6 firewall without default deny!"))
    bs = baseline_state()
    res.append(dict(id="fw.exposure", group="Firewall", name="Public ports", status="warn" if bs["new"] else "ok",
                    message=("Newly reachable since baseline: " + ", ".join(bs["new"])) if bs["new"] else f"{len(bs['current'])} public, unchanged"))
    f = fail2ban()
    if f["running"]:
        res.append(dict(id="fw.f2b", group="Firewall", name="Fail2ban", status="ok",
                        message=f"{len(f['jails'])} jails, {sum(j['banned'] for j in f['jails'])} IPs banned"))
    else:
        res.append(dict(id="fw.f2b", group="Firewall", name="Fail2ban", status="crit", message=f.get("error", "not running")))
    pd = persistence_diff()
    if "error" not in pd:
        diff = len(pd["only_live"]) + len(pd["only_saved"])
        res.append(dict(id="fw.persist", group="Firewall", name="Rules saved", status="warn" if pd["only_live"] else "ok",
                        message=(f"{len(pd['only_live'])} runtime rules are missing in rules.v4 (lost on reboot)") if pd["only_live"]
                        else "Runtime and rules.v4 match" + (f" ({len(pd['only_saved'])} saved only)" if pd["only_saved"] else "")))
    with _pl:
        n = len(PENDING)
    if n:
        res.append(dict(id="fw.pending", group="Firewall", name="Unconfirmed rule", status="warn", message=f"{n} rule(s) waiting for confirmation"))
    return res
