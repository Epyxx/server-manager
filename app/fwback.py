import ipaddress
import json
import shutil

from .config import CFG
from .util import cached, run

BACKENDS = ("iptables", "nftables", "ufw")


def _nft_json():
    r = run(["nft", "-j", "list", "ruleset"], timeout=20)
    if not r.ok:
        return None
    try:
        return json.loads(r.out)
    except ValueError:
        return None


def _has_rules(save):
    return any(l.startswith("-A ") for l in save.splitlines()) or any(l.startswith(":") and " DROP " in l + " " for l in save.splitlines())


@cached(60)
def backend():
    pref = (CFG.get("firewall") or {}).get("backend", "auto")
    if pref in BACKENDS:
        return pref
    ipt = run(["iptables-save"], timeout=15) if shutil.which("iptables-save") or shutil.which("iptables-save", path="/usr/sbin:/sbin") else None
    ipt_rules = bool(ipt and ipt.ok and _has_rules(ipt.out))
    if shutil.which("ufw", path="/usr/sbin:/sbin:/usr/bin") and run(["ufw", "status"], timeout=10).out.lstrip().startswith("Status: active"):
        return "ufw"
    if ipt_rules:
        return "iptables"
    if shutil.which("nft", path="/usr/sbin:/sbin:/usr/bin"):
        data = _nft_json()
        if data and any("chain" in x and x["chain"].get("hook") for x in data.get("nftables", [])):
            return "nftables"
    return "iptables"


def _prefix(p):
    return f"{p['addr']}/{p['len']}"


def _val(x):
    if isinstance(x, (str, int)):
        return None if isinstance(x, str) and x.startswith("@") else str(x)
    if isinstance(x, dict):
        if "prefix" in x:
            return _prefix(x["prefix"])
        if "range" in x and len(x["range"]) == 2:
            return f"{x['range'][0]}:{x['range'][1]}"
        if "set" in x:
            parts = [_val(i) for i in x["set"]]
            return None if None in parts else ",".join(parts)
    if isinstance(x, list):
        parts = [_val(i) for i in x]
        return None if None in parts else ",".join(parts)
    return None


def _convert_rule(r, n, tmap, key):
    out = dict(raw="", iface_in=None, iface_out=None, proto=None, src=None, dst=None, dports=None, sports=None, ctstate=None,
               target=None, comment=r.get("comment"), neg=set(), unknown=False, n=n, pkts=None, bytes=None)
    parts = []
    for e in r.get("expr", []):
        if "match" in e:
            m = e["match"]
            left, right, op = m.get("left", {}), m.get("right"), m.get("op", "==")
            neg = op == "!="
            val = _val(right)
            name, field = None, None
            if "meta" in left:
                name = left["meta"].get("key")
            elif "payload" in left:
                name, field = left["payload"].get("protocol"), left["payload"].get("field")
            elif "ct" in left:
                name = "ct " + str(left["ct"].get("key"))
            parts.append(f"{name or '?'} {field or ''} {op} {val if val is not None else '…'}".replace("  ", " "))
            if val is None or op not in ("==", "!=", "in"):
                out["unknown"] = True
                continue
            if name == "iifname":
                out["iface_in"] = val
                if neg:
                    out["neg"].add("iface_in")
            elif name == "oifname":
                out["iface_out"] = val
            elif name == "l4proto" or (name in ("ip", "ip6") and field in ("protocol", "nexthdr")):
                out["proto"] = val
                if neg:
                    out["neg"].add("proto")
            elif name in ("tcp", "udp") and field in ("dport", "sport"):
                out["proto"] = name
                out["dports" if field == "dport" else "sports"] = val
                if neg:
                    out["neg"].add("dports" if field == "dport" else "sports")
            elif name in ("ip", "ip6") and field == "saddr":
                out["src"] = val
                if neg or "," in val:
                    out["unknown"] = True
            elif name == "ct state":
                out["ctstate"] = val.upper()
            else:
                out["unknown"] = True
        elif "counter" in e:
            out["pkts"], out["bytes"] = e["counter"].get("packets"), e["counter"].get("bytes")
        elif "accept" in e:
            out["target"] = "ACCEPT"
        elif "drop" in e:
            out["target"] = "DROP"
        elif "reject" in e:
            out["target"] = "REJECT"
        elif "return" in e:
            out["target"] = "RETURN"
        elif "jump" in e or "goto" in e:
            t = (e.get("jump") or e.get("goto"))["target"]
            out["target"] = tmap.get((key[0], key[1], t), t)
        elif any(k in e for k in ("limit", "queue", "dnat", "snat", "masquerade", "redirect", "tproxy", "synproxy")):
            out["unknown"] = True
    out["raw"] = " ".join(p for p in parts if p) + (" " + (out["target"] or "").lower() if out["target"] else "")
    return out


def parse_nft(data, family):
    fams = {"ip", "inet"} if family == 4 else {"ip6", "inet"}
    items = data.get("nftables", [])
    chains_raw = [x["chain"] for x in items if "chain" in x and x["chain"]["family"] in fams]
    names = {}
    for c in chains_raw:
        names.setdefault(c["name"], []).append(c)
    tmap, hook_n = {}, {}
    for c in sorted(chains_raw, key=lambda c: (c.get("prio", 0), c["table"], c["name"])):
        hook = c.get("hook")
        if hook in ("input", "forward", "output"):
            base = hook.upper()
            n = hook_n[base] = hook_n.get(base, 0) + 1
            tmap[(c["family"], c["table"], c["name"])] = base if n == 1 else f"{base}#{n}"
        else:
            tmap[(c["family"], c["table"], c["name"])] = c["name"] if len(names[c["name"]]) == 1 else f"{c['table']}/{c['name']}"
    out, meta = {}, []
    for c in chains_raw:
        k = (c["family"], c["table"], c["name"])
        out[tmap[k]] = dict(name=tmap[k], policy=(c.get("policy") or "").upper() or None, rules=[], pkts=0, bytes=0)
        if c.get("hook") == "input":
            meta.append(dict(name=tmap[k], family=c["family"], table=c["table"], chain=c["name"], prio=c.get("prio", 0)))
    for x in items:
        if "rule" not in x or x["rule"]["family"] not in fams:
            continue
        r = x["rule"]
        k = (r["family"], r["table"], r["chain"])
        if k in tmap:
            ch = out[tmap[k]]
            ch["rules"].append(_convert_rule(r, len(ch["rules"]) + 1, tmap, k))
    return {"filter": out, "_meta": meta}


@cached(5)
def nft_ruleset(family=4):
    data = _nft_json()
    return parse_nft(data, family) if data else {}


def nft_input_target(source=None):
    want = None
    if source:
        want = ipaddress.ip_network(source, strict=False).version
    for fam_n in (4, 6):
        if want and fam_n != want:
            continue
        meta = nft_ruleset(fam_n).get("_meta") or []
        if meta:
            m = sorted(meta, key=lambda m: (m["family"] != "inet", m["prio"]))[0]
            return m["family"], m["table"], m["chain"]
    return None


def nft_add(action, proto, port, source, iface, cid, desc):
    tgt = nft_input_target(source)
    if not tgt:
        return False, None, "No input chain (hook input) found in nftables"
    fam, table, chain = tgt
    toks = ["insert", "rule", fam, table, chain]
    if iface:
        toks += ["iifname", f'"{iface}"']
    if source:
        v = ipaddress.ip_network(source, strict=False).version
        toks += ["ip" if v == 4 else "ip6", "saddr", source]
    if port:
        toks += [proto, "dport", str(port)]
    elif proto:
        toks += ["meta", "l4proto", proto]
    comment = f"sm:{cid}:{desc}"
    toks += ["accept" if action == "ACCEPT" else "drop", "comment", f'"{comment}"']
    r = run(["nft"] + toks, timeout=15)
    nft_ruleset.clear()
    return r.ok, dict(kind="nft", family=fam, table=table, chain=chain, cid=cid), r.text


def nft_remove(undo):
    r = run(["nft", "-a", "-j", "list", "chain", undo["family"], undo["table"], undo["chain"]], timeout=15)
    if not r.ok:
        return False, r.text
    try:
        rules = [x["rule"] for x in json.loads(r.out)["nftables"] if "rule" in x]
    except (ValueError, KeyError):
        return False, "Could not read nft output"
    handles = [x["handle"] for x in rules if str(x.get("comment", "")).startswith(f"sm:{undo['cid']}:")]
    ok = True
    for h in handles:
        d = run(["nft", "delete", "rule", undo["family"], undo["table"], undo["chain"], "handle", str(h)], timeout=15)
        ok = ok and d.ok
    nft_ruleset.clear()
    return ok and bool(handles), "" if handles else "Rule no longer exists"


def ufw_spec(action, proto, port, source, iface):
    spec = [("allow" if action == "ACCEPT" else "deny"), "in"]
    if iface:
        spec += ["on", iface]
    if port:
        spec += ["proto", proto]
    spec += ["from", source or "any"]
    if port:
        spec += ["to", "any", "port", str(port)]
    return spec


def ufw_add(action, proto, port, source, iface, cid, desc):
    spec = ufw_spec(action, proto, port, source, iface)
    com = ["comment", f"sm:{cid}:{desc}"]
    r = run(["ufw", "insert", "1"] + spec + com, timeout=30)
    if not r.ok and "position" in r.text.lower():
        r = run(["ufw"] + spec + com, timeout=30)
    return r.ok, dict(kind="ufw", spec=spec), r.text


def ufw_remove(undo):
    r = run(["ufw", "--force", "delete"] + undo["spec"], timeout=30)
    return r.ok, r.text


def ufw_status():
    r = run(["ufw", "status", "verbose"], timeout=15)
    return r.out if r.ok else r.text
