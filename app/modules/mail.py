import collections
import json
import os
import re
import socket
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime

import psutil
from flask import Blueprint, jsonify, request

from .. import auth
from ..auth import admin_only
from ..config import CFG
from ..util import cached, human_bytes, read_text, run, tail_lines, write_text, level, exists
from . import certs, configfiles

bp = Blueprint("mail", __name__, url_prefix="/api/mail")
PF = lambda f: os.path.join(CFG["paths"]["postfix_dir"], f)
EMAIL_RE = re.compile(r"^[A-Za-z0-9._%+\-]{1,64}@[A-Za-z0-9.\-]{1,253}\.[A-Za-z]{2,63}$")
LOCAL_RE = re.compile(r"^[a-z0-9._+\-]{1,64}$")
QID_RE = re.compile(r"^[0-9A-Za-z]{6,20}$")


@cached(30)
def domains():
    r = run(["postconf", "-h", "virtual_mailbox_domains"], timeout=10)
    return [d.strip() for d in re.split(r"[,\s]+", r.out) if d.strip()]


def parse_map(path):
    rows = []
    try:
        txt = read_text(path)
    except Exception:
        return rows
    for line in txt.splitlines():
        s = line.strip()
        if s and not s.startswith("#"):
            parts = s.split(None, 1)
            rows.append((parts[0], parts[1] if len(parts) > 1 else ""))
    return rows


def mailboxes():
    vm = dict(parse_map(PF("vmailbox")))
    users = {}
    try:
        for line in read_text(CFG["paths"]["dovecot_users"]).splitlines():
            if line.strip() and not line.startswith("#"):
                users[line.split(":", 1)[0]] = True
    except Exception:
        pass
    out = []
    for addr, path in sorted(vm.items(), key=lambda x: (x[0].split("@")[-1], x[0])):
        out.append(dict(address=addr, domain=addr.split("@")[-1], path=path, has_login=addr in users))
    for u in users:
        if u not in vm:
            out.append(dict(address=u, domain=u.split("@")[-1], path=None, has_login=True, orphan=True))
    return out


def aliases():
    rows = []
    for src, tgt in parse_map(PF("virtual")):
        targets = [t.strip() for t in re.split(r"[,\s]+", tgt) if t.strip()]
        rows.append(dict(source=src, targets=targets, domain=src.split("@")[-1], catch_all=src.startswith("@")))
    return rows


@cached(120)
def mailbox_usage():
    base = CFG["paths"]["mail_vhosts"]
    r = run(["du", "-b", "--max-depth=2", base], timeout=60)
    out = {}
    for line in r.out.splitlines():
        sz, _, p = line.partition("\t")
        rel = os.path.relpath(p, base)
        if rel.count("/") == 1:
            out[rel] = int(sz)
    return out


@cached(15)
def queue():
    r = run(["postqueue", "-j"], timeout=20)
    msgs = []
    for line in r.out.splitlines():
        try:
            m = json.loads(line)
        except ValueError:
            continue
        msgs.append(dict(id=m["queue_id"], queue=m["queue_name"], arrival=m["arrival_time"], size=m["message_size"],
                         sender=m["sender"], recipients=[x["address"] for x in m["recipients"]],
                         reason=(m["recipients"][0].get("delay_reason") if m["recipients"] else "") or ""))
    return msgs


def _dig(rtype, name):
    r = run(["dig", "+short", "+time=3", "+tries=1", rtype, name], sudo=False, timeout=10)
    return [l.strip().strip('"') for l in r.out.splitlines() if l.strip()]


def _public_ips():
    ips = []
    for a in psutil.net_if_addrs().get(CFG["public_iface"], []):
        if a.family == socket.AF_INET:
            ips.append(a.address)
    return ips


@cached(900)
def _dkim_conf():
    try:
        t = read_text("/etc/rspamd/local.d/dkim_signing.conf")
    except Exception:
        return "mail", {}
    default = (re.search(r'^selector\s*=\s*"([^"]+)"', t, re.M) or [None, "mail"])[1]
    per = {m.group(1): m.group(2) for m in re.finditer(r"(\S+)\s*\{\s*selector\s*=\s*\"([^\"]+)\"", t)}
    return default, per


@cached(900)
def dns_status(domain):
    default, per = _dkim_conf()
    sel = per.get(domain, default)
    mx = _dig("MX", domain)
    txt = _dig("TXT", domain)
    spf = next((t for t in txt if t.startswith("v=spf1")), None)
    dkim = _dig("TXT", f"{sel}._domainkey.{domain}")
    dmarc = next((t for t in _dig("TXT", f"_dmarc.{domain}") if t.startswith("v=DMARC1")), None)
    ips = _public_ips()
    mx_ok = any(h.split()[-1].rstrip(".") in (socket.getfqdn(), run(["postconf", "-h", "myhostname"], timeout=5).out.strip()) or
                any(ip in _dig("A", h.split()[-1]) for ip in ips) for h in mx) if mx else False
    spf_ok = bool(spf) and (any(f"ip4:{ip}" in spf for ip in ips) or " mx" in spf or " a " in spf + " " or "include:" in spf)
    return dict(domain=domain, mx=mx, mx_ok=mx_ok, spf=spf, spf_ok=spf_ok, dkim_selector=sel,
                dkim=bool(dkim) and "p=" in "".join(dkim), dmarc=dmarc, dmarc_ok=bool(dmarc))


def dns_all():
    with ThreadPoolExecutor(max_workers=5) as ex:
        return list(ex.map(dns_status, domains()))


_MONTHS = {m: i for i, m in enumerate("Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split(), 1)}


def _log_ts(line):
    m = re.match(r"^([A-Z][a-z]{2})\s+(\d+)\s+(\d\d):(\d\d):(\d\d)", line)
    if not m:
        return None
    now = datetime.now()
    try:
        dt = datetime(now.year, _MONTHS[m.group(1)], int(m.group(2)), int(m.group(3)), int(m.group(4)), int(m.group(5)))
    except (KeyError, ValueError):
        return None
    if dt > now:
        dt = dt.replace(year=now.year - 1)
    return dt.timestamp()


@cached(60)
def log_stats():
    try:
        lines = tail_lines(CFG["paths"]["mail_log"], 5000, window=40000)
    except Exception as e:
        return dict(error=str(e))
    now = time.time()
    c = collections.Counter()
    hours = {k: [0] * 24 for k in ("sent", "bounced", "deferred", "reject")}
    rejects, sasl_ips, bounces = collections.Counter(), collections.Counter(), []
    for l in lines:
        ts = _log_ts(l)
        if ts is None or now - ts > 86400:
            continue
        h = 23 - int((now - ts) // 3600)
        kind = None
        if "status=sent" in l and "postfix/" in l and "relay=" in l:
            kind = "sent"
        elif "status=bounced" in l:
            kind = "bounced"
            if len(bounces) < 15:
                bounces.append(l[:300])
        elif "status=deferred" in l:
            kind = "deferred"
        elif "NOQUEUE: reject" in l:
            kind = "reject"
            m = re.search(r"from \S+\[([\d.:a-f]+)\]", l)
            if m:
                rejects[m.group(1)] += 1
        if kind:
            c[kind] += 1
            if 0 <= h < 24:
                hours[kind][h] += 1
        if "SASL" in l and "authentication failed" in l:
            c["sasl_fail"] += 1
            m = re.search(r"warning: \S+\[([\d.:a-fA-F]+)\]", l)
            if m:
                sasl_ips[m.group(1)] += 1
    return dict(sent=c["sent"], bounced=c["bounced"], deferred=c["deferred"], reject=c["reject"], sasl_fail=c["sasl_fail"],
                per_hour=hours, top_rejects=rejects.most_common(8), top_sasl_fail=sasl_ips.most_common(8), recent_bounces=bounces)


@cached(300)
def rspamd_stats():
    r = run(["rspamc", "stat"], timeout=20)
    if not r.ok:
        return dict(error=r.text[:200])
    out = {}
    for key, pat in (("scanned", r"Messages scanned: (\d+)"), ("spam", r"Messages treated as spam: (\d+)"),
                     ("ham", r"Messages treated as ham: (\d+)"), ("reject", r"Messages with action reject: (\d+)"),
                     ("greylist", r"Messages with action greylist: (\d+)")):
        m = re.search(pat, r.out)
        out[key] = int(m.group(1)) if m else None
    return out


def port_open(port, host="127.0.0.1"):
    try:
        socket.create_connection((host, port), timeout=3).close()
        return True
    except OSError:
        return False


@cached(300)
def tls_status():
    return dict(smtp=certs.served_cert("127.0.0.1", 587, "smtp"), imaps=certs.served_cert("127.0.0.1", 993))


@bp.get("/overview")
def api_overview():
    usage = mailbox_usage()
    boxes = mailboxes()
    for b in boxes:
        b["size"] = usage.get(b["address"].split("@")[1] + "/" + b["address"].split("@")[0])
    q = queue()
    return jsonify(
        hostname=run(["postconf", "-h", "myhostname"], timeout=5).out.strip(), domains=domains(),
        mailboxes=boxes, aliases=aliases(), ports={p: port_open(p) for p in (25, 587, 993, 143, 465)},
        queue_summary=dict(total=len(q), **collections.Counter(m["queue"] for m in q)),
        tls=tls_status(), rspamd=rspamd_stats(),
        message_size_limit=run(["postconf", "-h", "message_size_limit"], timeout=5).out.strip())


@bp.get("/dns")
def api_dns():
    return jsonify(dns=dns_all(), server_ips=_public_ips())


@bp.post("/dns/refresh")
@admin_only
def api_dns_refresh():
    dns_status.clear()
    return api_dns()


@bp.get("/stats")
def api_stats():
    return jsonify(log_stats())


@bp.get("/queue")
@admin_only
def api_queue():
    return jsonify(messages=queue())


@bp.get("/queue/<qid>")
@admin_only
def api_queue_msg(qid):
    if not QID_RE.match(qid):
        return jsonify(error="Invalid queue ID"), 400
    r = run(["postcat", "-q", qid], timeout=15)
    return jsonify(text="\n".join(r.out.splitlines()[:120]))


@bp.post("/queue/<action>")
@admin_only
def api_queue_action(action):
    d = request.get_json(silent=True) or {}
    qid = d.get("id")
    if action == "flush":
        r = run(["postqueue", "-f"], timeout=30)
    elif action in ("delete", "hold", "release", "requeue"):
        flag = dict(delete="-d", hold="-h", release="-H", requeue="-r")[action]
        if qid == "ALL_DEFERRED" and action == "delete":
            r = run(["postsuper", "-d", "ALL", "deferred"], timeout=60)
        elif qid and QID_RE.match(qid):
            r = run(["postsuper", flag, qid], timeout=30)
        else:
            return jsonify(error="Queue ID missing or invalid"), 400
    else:
        return jsonify(error="Unknown action"), 400
    queue.clear()
    auth.audit(f"mail.queue.{action}", qid or "", r.ok)
    return jsonify(ok=r.ok, output=r.text)


def _edit_map(cfg_id, path, new_text, postmap=True):
    old = read_text(path)
    configfiles._backup(cfg_id, old)
    write_text(path, new_text)
    if postmap:
        r = run(["postmap", path], timeout=30)
        if not r.ok:
            write_text(path, old)
            run(["postmap", path], timeout=30)
            raise RuntimeError("postmap failed: " + r.text)


def _hash_pw(pw):
    r = run(["openssl", "passwd", "-6", "-stdin"], sudo=False, input=pw + "\n", timeout=10)
    if not r.ok or not r.out.startswith("$6$"):
        raise RuntimeError("Could not create password hash")
    return r.out.strip()


def _users_lines():
    return read_text(CFG["paths"]["dovecot_users"]).splitlines()


def _write_users(lines, old_text):
    configfiles._backup("dovecot.users", old_text)
    write_text(CFG["paths"]["dovecot_users"], "\n".join(lines).rstrip("\n") + "\n")


@bp.post("/mailboxes")
@admin_only
def api_mailbox_create():
    d = request.get_json(silent=True) or {}
    local, domain, pw = str(d.get("local", "")).lower(), str(d.get("domain", "")).lower(), str(d.get("password", ""))
    if not LOCAL_RE.match(local) or domain not in domains():
        return jsonify(error="Invalid name, or the domain does not belong to this server"), 400
    if len(pw) < 10:
        return jsonify(error="Password must be at least 10 characters"), 400
    addr = f"{local}@{domain}"
    if any(b["address"] == addr for b in mailboxes()):
        return jsonify(error="Mailbox already exists"), 409
    if any(a["source"] == addr for a in aliases()):
        return jsonify(error="An alias with this address already exists"), 409
    try:
        h = _hash_pw(pw)
        vm = read_text(PF("vmailbox"))
        _edit_map("postfix.vmailbox", PF("vmailbox"), vm.rstrip("\n") + f"\n{addr} {domain}/{local}/\n")
        old_users = read_text(CFG["paths"]["dovecot_users"])
        home = f"{CFG['paths']['mail_vhosts']}/{domain}/{local}"
        _write_users(old_users.splitlines() + [f"{addr}:{{SHA512-CRYPT}}{h}:5000:5000::{home}::userdb_mail=maildir:{home}"], old_users)
        run(["install", "-d", "-o", "5000", "-g", "5000", "-m", "700", f"{CFG['paths']['mail_vhosts']}/{domain}", home])
    except Exception as e:
        auth.audit("mail.mailbox.create", addr, False)
        return jsonify(error=str(e)), 500
    auth.audit("mail.mailbox.create", addr)
    return jsonify(ok=True)


@bp.post("/mailboxes/<addr>/password")
@admin_only
def api_mailbox_password(addr):
    pw = str((request.get_json(silent=True) or {}).get("password", ""))
    if len(pw) < 10:
        return jsonify(error="Password must be at least 10 characters"), 400
    old = read_text(CFG["paths"]["dovecot_users"])
    lines, found = [], False
    for l in old.splitlines():
        if l.split(":", 1)[0] == addr:
            f = l.split(":")
            f[1] = "{SHA512-CRYPT}" + _hash_pw(pw)
            l, found = ":".join(f), True
        lines.append(l)
    if not found:
        return jsonify(error="User not found"), 404
    _write_users(lines, old)
    auth.audit("mail.mailbox.password", addr)
    return jsonify(ok=True)


@bp.delete("/mailboxes/<addr>")
@admin_only
def api_mailbox_delete(addr):
    if not EMAIL_RE.match(addr):
        return jsonify(error="Invalid address"), 400
    vm = read_text(PF("vmailbox"))
    new = [l for l in vm.splitlines() if not l.strip().startswith(addr + " ")]
    _edit_map("postfix.vmailbox", PF("vmailbox"), "\n".join(new) + "\n")
    old = read_text(CFG["paths"]["dovecot_users"])
    _write_users([l for l in old.splitlines() if l.split(":", 1)[0] != addr], old)
    dangling = [a["source"] for a in aliases() if addr in a["targets"]]
    auth.audit("mail.mailbox.delete", addr)
    return jsonify(ok=True, dangling_aliases=dangling,
                   note="The mail data stays in /var/mail/vhosts and has to be deleted manually if needed.")


@bp.post("/aliases")
@admin_only
def api_alias_add():
    d = request.get_json(silent=True) or {}
    src = str(d.get("source", "")).strip().lower()
    targets = [t.strip().lower() for t in d.get("targets", []) if t.strip()]
    dom = src.split("@")[-1]
    if not (EMAIL_RE.match(src) or re.match(r"^@[a-z0-9.\-]+$", src)) or dom not in domains() or not targets:
        return jsonify(error="Invalid source address, or the domain is not managed"), 400
    if not all(EMAIL_RE.match(t) for t in targets):
        return jsonify(error="Invalid target"), 400
    if any(a["source"] == src for a in aliases()):
        return jsonify(error="Alias already exists"), 409
    if any(b["address"] == src for b in mailboxes()):
        return jsonify(error="Address is already a mailbox"), 409
    txt = read_text(PF("virtual"))
    _edit_map("postfix.virtual", PF("virtual"), txt.rstrip("\n") + f"\n{src} {', '.join(targets)}\n")
    auth.audit("mail.alias.add", f"{src} -> {','.join(targets)}")
    return jsonify(ok=True)


@bp.delete("/aliases/<path:src>")
@admin_only
def api_alias_delete(src):
    txt = read_text(PF("virtual"))
    lines = txt.splitlines()
    new = [l for l in lines if not (l.strip() and not l.strip().startswith("#") and l.split()[0] == src)]
    if len(new) == len(lines):
        return jsonify(error="Alias not found"), 404
    _edit_map("postfix.virtual", PF("virtual"), "\n".join(new) + "\n")
    auth.audit("mail.alias.delete", src)
    return jsonify(ok=True)


@bp.post("/test")
@admin_only
def api_test_mail():
    to = str((request.get_json(silent=True) or {}).get("to", ""))
    if not EMAIL_RE.match(to):
        return jsonify(error="Invalid address"), 400
    frm = CFG["alerts"]["email_from"]
    msg = f"To: {to}\nFrom: {frm}\nSubject: Test mail from Server Manager\n\nThis test mail was sent on {datetime.now():%Y-%m-%d %H:%M}.\n"
    r = run(["/usr/sbin/sendmail", "-t", "-i"], input=msg, sudo=False, timeout=30)
    auth.audit("mail.test", to, r.ok)
    return jsonify(ok=r.ok, output=r.text or "Test mail queued")


def checks():
    t = CFG["thresholds"]
    res = []
    for p, name in ((25, "SMTP (25)"), (587, "Submission (587)"), (993, "IMAPS (993)")):
        ok = port_open(p)
        res.append(dict(id=f"mail.port.{p}", group="Mail", name=name, status="ok" if ok else "crit",
                        message="reachable" if ok else "not reachable"))
    q = queue()
    deferred = sum(1 for m in q if m["queue"] == "deferred")
    res.append(dict(id="mail.queue", group="Mail", name="Mail-Queue", status=level(len(q), t["mail_queue_warn"], t["mail_queue_crit"]),
                    message=f"{len(q)} messages ({deferred} deferred)"))
    tls = tls_status()
    for key, name in (("smtp", "TLS certificate SMTP"), ("imaps", "TLS certificate IMAPS")):
        c = tls[key]
        if "error" in c:
            res.append(dict(id=f"mail.tls.{key}", group="Mail", name=name, status="crit", message=c["error"]))
            continue
        selfsigned = c["issuer"] in c["domains"] or c["days_left"] > 400
        st = "crit" if c["days_left"] <= t["cert_crit_days"] else "warn" if c["days_left"] <= t["cert_warn_days"] or selfsigned else "ok"
        msg = f"expires in {c['days_left']} days" + (", self-signed, not a Let's Encrypt certificate" if selfsigned else "")
        res.append(dict(id=f"mail.tls.{key}", group="Mail", name=name, status=st, message=msg))
    for d in dns_all():
        missing = [n for n, ok in (("MX", d["mx_ok"]), ("SPF", d["spf_ok"]), ("DKIM", d["dkim"]), ("DMARC", d["dmarc_ok"])) if not ok]
        res.append(dict(id=f"mail.dns.{d['domain']}", group="Mail-DNS", name=d["domain"], status="warn" if missing else "ok",
                        message=("Check: " + ", ".join(missing)) if missing else "MX/SPF/DKIM/DMARC ok"))
    return res
