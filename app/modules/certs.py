import hashlib
import os
import re
import socket
import ssl
import time
from datetime import datetime, timezone

from flask import Blueprint, jsonify, request

from .. import auth
from ..auth import admin_only
from ..config import CFG
from ..util import cached, listdir, read_text, run, valid_domain
from . import jobs

bp = Blueprint("certs", __name__, url_prefix="/api/certs")


def _parse_dt(s):
    return datetime.strptime(s.strip(), "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc).timestamp()


_cert_cache = {}


def cert_details(path=None, der=None):
    if der is not None:
        key = ("der", hashlib.sha1(der).hexdigest())
    else:
        try:
            st = os.stat(path)
            key = ("pem", path, st.st_mtime_ns, st.st_size)
        except OSError:
            key = None
    hit = _cert_cache.get(key) if key else None
    if hit is None:
        hit = _cert_details(path, der)
        if hit and key:
            if len(_cert_cache) > 500:
                _cert_cache.clear()
            _cert_cache[key] = hit
    if not hit:
        return None
    out = dict(hit)
    out["days_left"] = int((out["expires"] - time.time()) // 86400)
    return out


def _cert_details(path=None, der=None):
    args = ["openssl", "x509", "-noout", "-enddate", "-startdate", "-issuer", "-subject", "-ext", "subjectAltName"]
    if der is not None:
        r = run(args + ["-inform", "DER"], sudo=False, input=der, timeout=10)
    else:
        r = run(args + ["-in", path], timeout=10)
    if not r.ok:
        return None
    t = r.out
    na = re.search(r"notAfter=(.*)", t)
    nb = re.search(r"notBefore=(.*)", t)
    sans = re.findall(r"DNS:([^\s,]+)", t)
    iss = re.search(r"issuer=(.*)", t)
    cn = re.search(r"CN\s*=\s*([^,\n]+)", iss.group(1)) if iss else None
    if not na:
        return None
    exp = _parse_dt(na.group(1))
    return dict(expires=exp, days_left=int((exp - time.time()) // 86400), not_before=_parse_dt(nb.group(1)) if nb else None,
                domains=sans, issuer=cn.group(1).strip() if cn else (iss.group(1) if iss else ""))


def covers(sans, host):
    for s in sans:
        if s == host:
            return True
        if s.startswith("*.") and host.count(".") == s.count(".") and host.endswith(s[1:]):
            return True
    return False


def served_cert(host, port, starttls=None, timeout=6):
    try:
        raw = socket.create_connection((host, port), timeout=timeout)
        raw.settimeout(timeout)
        if starttls == "smtp":
            raw.recv(512)
            raw.sendall(b"EHLO manager.local\r\n")
            time.sleep(0.3)
            raw.recv(2048)
            raw.sendall(b"STARTTLS\r\n")
            raw.recv(512)
        elif starttls == "imap":
            raw.recv(512)
            raw.sendall(b"a STARTTLS\r\n")
            raw.recv(512)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
        s = ctx.wrap_socket(raw, server_hostname=host)
        der = s.getpeercert(binary_form=True)
        s.close()
        return cert_details(der=der)
    except Exception as e:
        return dict(error=f"{type(e).__name__}: {e}")


def renewal_conf(name):
    path = os.path.join(CFG["paths"]["letsencrypt"], "renewal", f"{name}.conf")
    try:
        txt = read_text(path)
    except Exception:
        return {}
    out = {}
    for k in ("authenticator", "installer", "key_type", "server", "account"):
        m = re.search(rf"^{k}\s*=\s*(.*)$", txt, re.M)
        if m:
            out[k] = m.group(1).strip()
    return out


@cached(300)
def all_certs():
    base = os.path.join(CFG["paths"]["letsencrypt"], "live")
    res = []
    for name in listdir(base):
        if name == "README":
            continue
        d = cert_details(os.path.join(base, name, "cert.pem"))
        if not d:
            res.append(dict(name=name, error="Could not read certificate"))
            continue
        d.update(name=name, renewal=renewal_conf(name))
        res.append(d)
    return sorted(res, key=lambda c: c.get("expires", 0))


def timer_info():
    r = run(["systemctl", "show", "certbot.timer", "-p", "ActiveState,NextElapseUSecRealtime,LastTriggerUSec"], sudo=False)
    t = dict(l.split("=", 1) for l in r.out.splitlines() if "=" in l)
    s = run(["systemctl", "show", "certbot.service", "-p", "Result,ExecMainStatus,ExecMainExitTimestamp"], sudo=False)
    sv = dict(l.split("=", 1) for l in s.out.splitlines() if "=" in l)
    return dict(timer_active=t.get("ActiveState") == "active", next=t.get("NextElapseUSecRealtime"),
                last=t.get("LastTriggerUSec"), last_result=sv.get("Result"), last_exit=sv.get("ExecMainStatus"),
                last_finished=sv.get("ExecMainExitTimestamp"))


def mapping():
    from . import apache
    certs = [c for c in all_certs() if c.get("domains")]
    probes = apache.probe_all()
    rows = []
    for s in apache.sites():
        if s["name"] == "_default_" or not s["enabled"]:
            continue
        names = [s["name"]] + s["aliases"]
        found = None
        for c in certs:
            if covers(c["domains"], s["name"]):
                found = c
                break
        served = (probes.get(s["name"]) or {}).get("cert_expires")
        stale = bool(found and served and served < found["expires"] - 86400)
        rows.append(dict(site=s["name"], aliases=s["aliases"], cert=found["name"] if found else None, https=bool(s["https"]),
                         served_expires=served, stale=stale, tls_error=(probes.get(s["name"]) or {}).get("tls_error"),
                         missing=[n for n in names if not any(covers(c["domains"], n) for c in certs)]))
    return rows


@bp.get("")
def api_list():
    return jsonify(certs=all_certs(), timer=timer_info(), mapping=mapping(), thresholds=dict(
        warn=CFG["thresholds"]["cert_warn_days"], crit=CFG["thresholds"]["cert_crit_days"]))


@bp.post("/rescan")
@admin_only
def api_rescan():
    all_certs.clear()
    return api_list()


@bp.post("/renew")
@admin_only
def api_renew():
    d = request.get_json(silent=True) or {}
    args = ["certbot", "renew", "--non-interactive"]
    title = "Renew certificates"
    if d.get("dry_run"):
        args.append("--dry-run")
        title = "Zertifikats-Erneuerung (Testlauf)"
    name = d.get("name")
    if name:
        if not re.match(r"^[\w.\-]+$", name) or name not in [c["name"] for c in all_certs()]:
            return jsonify(error="Unknown certificate"), 400
        args += ["--cert-name", name]
        title += f": {name}"
        if d.get("force") and not d.get("dry_run"):
            args.append("--force-renewal")
    auth.audit("certs.renew", " ".join(args[2:]))
    jid = jobs.start(title, args, timeout=1200, on_done=lambda j: all_certs.clear())
    return jsonify(job=jid)


@bp.post("/issue")
@admin_only
def api_issue():
    d = request.get_json(silent=True) or {}
    domains = [x.strip().lower() for x in d.get("domains", []) if x.strip()]
    if not domains or not all(valid_domain(x) for x in domains):
        return jsonify(error="Invalid domain list"), 400
    args = ["certbot", "--apache", "--non-interactive", "--agree-tos", "--redirect"]
    for x in domains:
        args += ["-d", x]
    if d.get("dry_run"):
        args.append("--dry-run")
    auth.audit("certs.issue", ",".join(domains))
    jid = jobs.start(f"Issue certificate:  {', '.join(domains)}", args, timeout=900,
                     on_done=lambda j: (all_certs.clear(), __import__("app.modules.apache", fromlist=["x"]).sites.clear()))
    return jsonify(job=jid)


def checks():
    t = CFG["thresholds"]
    res = []
    for c in all_certs():
        if "error" in c:
            res.append(dict(id=f"cert.{c['name']}", group="Certificates", name=c["name"], status="unknown", message=c["error"]))
            continue
        dl = c["days_left"]
        st = "crit" if dl <= t["cert_crit_days"] else "warn" if dl <= t["cert_warn_days"] else "ok"
        res.append(dict(id=f"cert.{c['name']}", group="Certificates", name=c["name"], status=st,
                        message=f"expires in {dl} days ({datetime.fromtimestamp(c['expires']).strftime('%Y-%m-%d')})"))
    ti = timer_info()
    st = "ok" if ti["timer_active"] and ti["last_result"] in ("success", None, "") else "crit"
    res.append(dict(id="cert.timer", group="Certificates", name="Automatic renewal", status=st,
                    message="Timer active, last run succeeded" if st == "ok" else
                    f"Timer {'active' if ti['timer_active'] else 'INACTIVE'}, last run: {ti['last_result']}"))
    stale = [m["site"] for m in mapping() if m["stale"]]
    res.append(dict(id="cert.served", group="Certificates", name="Apache serves current certificates",
                    status="warn" if stale else "ok",
                    message=("Apache reload needed for: " + ", ".join(stale)) if stale else "all up to date"))
    return res
