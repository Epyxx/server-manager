import collections
import os
import re
import socket
import ssl
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime

import psutil
from flask import Blueprint, jsonify, request

from .. import auth
from ..auth import admin_only
from ..config import CFG
from ..util import cached, listdir, read_text, run, tail_lines, valid_domain, human_bytes, write_text, exists

bp = Blueprint("apache", __name__, url_prefix="/api/apache")

_VH_OPEN = re.compile(r"^<VirtualHost\s+([^>]+)>", re.I)
_DIRECTIVE = re.compile(r"^(\w+)\s+(.*)$")


def _tokens(s):
    return [t.strip('"\'') for t in re.findall(r'"[^"]*"|\'[^\']*\'|\S+', s)]


def parse_file(path):
    try:
        text = read_text(path, 500_000)
    except Exception:
        return []
    blocks, cur = [], None
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        m = _VH_OPEN.match(line)
        if m:
            addr = m.group(1).strip()
            port = addr.rsplit(":", 1)[-1]
            cur = dict(addr=addr, port=int(port) if port.isdigit() else 0, names=[], aliases=[], docroot=None,
                       proxies=[], redirects=[], error_log=None, access_log=None, cert=None, file=path, php=False)
            continue
        if line.lower().startswith("</virtualhost"):
            if cur:
                blocks.append(cur)
            cur = None
            continue
        if cur is None:
            continue
        d = _DIRECTIVE.match(line)
        if not d:
            continue
        key, val = d.group(1).lower(), d.group(2)
        tk = _tokens(val)
        if key == "servername" and tk:
            cur["names"].append(tk[0].lower())
        elif key == "serveralias":
            cur["aliases"] += [t.lower() for t in tk]
        elif key == "documentroot" and tk:
            cur["docroot"] = tk[0]
        elif key in ("proxypass", "proxypassmatch") and len(tk) >= 2 and tk[1] != "!":
            cur["proxies"].append(dict(path=tk[0], target=tk[1]))
        elif key in ("redirect", "redirectmatch") and tk:
            cur["redirects"].append(tk[-1])
        elif key == "errorlog" and tk:
            cur["error_log"] = tk[0]
        elif key == "customlog" and tk:
            cur["access_log"] = tk[0]
        elif key == "sslcertificatefile" and tk:
            cur["cert"] = tk[0]
        elif key in ("sethandler", "addhandler") and "php" in val.lower():
            cur["php"] = True
    return blocks


def _resolve_log(p):
    return p.replace("${APACHE_LOG_DIR}", CFG["paths"]["apache_log_dir"]) if p else None


@cached(15)
def sites():
    avail, enabled = CFG["paths"]["apache_sites_available"], CFG["paths"]["apache_sites_enabled"]
    enabled_real = {}
    for f in listdir(enabled):
        full = os.path.join(enabled, f)
        enabled_real[f] = dict(link=os.path.islink(full), real=os.path.realpath(full))
    enabled_targets = {v["real"] for v in enabled_real.values()}
    files = {}
    for f in enabled_real:
        files[os.path.join(enabled, f)] = True
    for f in listdir(avail):
        if f.endswith(".conf"):
            full = os.path.realpath(os.path.join(avail, f))
            if full not in enabled_targets:
                files[os.path.join(avail, f)] = False
    out = {}
    for path, is_enabled in files.items():
        for b in parse_file(path):
            name = (b["names"] or ["_default_"])[0]
            s = out.setdefault(name, dict(name=name, aliases=set(), http=None, https=None, docroot=None, proxies=[],
                                          redirects=[], certs=set(), files=set(), enabled=False, unmanaged=False,
                                          error_log=None, access_log=None, php=False))
            s["aliases"].update(b["aliases"])
            s["files"].add(os.path.basename(path))
            if is_enabled:
                s["enabled"] = True
                if not enabled_real.get(os.path.basename(path), {}).get("link"):
                    s["unmanaged"] = True
            s["docroot"] = s["docroot"] or b["docroot"]
            s["proxies"] += [p for p in b["proxies"] if p not in s["proxies"]]
            s["redirects"] += b["redirects"]
            s["php"] = s["php"] or b["php"]
            if b["cert"]:
                s["certs"].add(b["cert"])
            if b["port"] == 443 or b["cert"]:
                s["https"] = os.path.basename(path)
            elif b["port"] == 80:
                s["http"] = os.path.basename(path)
            s["error_log"] = s["error_log"] or _resolve_log(b["error_log"])
            s["access_log"] = s["access_log"] or _resolve_log(b["access_log"])
    res = []
    for s in out.values():
        s["aliases"] = sorted(s["aliases"])
        s["certs"] = sorted(s["certs"])
        s["files"] = sorted(s["files"])
        s["kind"] = "proxy" if s["proxies"] else "php" if s["php"] else "static" if s["docroot"] else "redirect" if s["redirects"] else "other"
        s["conf_id"] = None
        for f in s["files"]:
            if f.endswith(".conf") and not f.endswith("-le-ssl.conf"):
                s["conf_id"] = f"apache.site.{f}"
        res.append(s)
    return sorted(res, key=lambda s: (s["name"] == "_default_", s["name"]))


_ctx_lock = threading.Lock()
_ctx = {}


def _ssl_ctx(verify):
    with _ctx_lock:
        c = _ctx.get(verify)
        if c is None:
            c = ssl.create_default_context()
            if not verify:
                c.check_hostname, c.verify_mode = False, ssl.CERT_NONE
            _ctx[verify] = c
        return c


def probe(name, has_https=True, timeout=None):
    r = _probe_once(name, has_https, timeout)
    if r["error"] and "timed out" in r["error"]:
        time.sleep(0.5)
        r = _probe_once(name, has_https, (timeout or CFG["hostname_probe_timeout"]) * 2)
    elif r["error"] and any(k in r["error"] for k in ("ConnectionRefused", "ConnectionReset", "RemoteDisconnected", "EOF occurred")):
        time.sleep(2)
        r = _probe_once(name, has_https, timeout)
    return r


def _probe_once(name, has_https=True, timeout=None):
    timeout = timeout or CFG["hostname_probe_timeout"]
    r = dict(status=None, ms=None, tls_error=None, cert_expires=None, location=None, error=None, server=None)
    port = 443 if has_https else 80
    t0 = time.time()
    try:
        raw = socket.create_connection(("127.0.0.1", port), timeout=timeout)
        conn = raw
        if has_https:
            ctx = _ssl_ctx(True)
            try:
                conn = ctx.wrap_socket(raw, server_hostname=name)
                cert = conn.getpeercert()
                r["cert_expires"] = datetime.strptime(cert["notAfter"], "%b %d %H:%M:%S %Y %Z").timestamp()
            except ssl.SSLCertVerificationError as e:
                r["tls_error"] = e.verify_message or str(e)
                raw.close()
                ctx2 = _ssl_ctx(False)
                conn = ctx2.wrap_socket(socket.create_connection(("127.0.0.1", port), timeout=timeout), server_hostname=name)
        conn.settimeout(timeout)
        conn.sendall(f"HEAD / HTTP/1.1\r\nHost: {name}\r\nUser-Agent: server-manager-probe\r\nConnection: close\r\n\r\n".encode())
        data = b""
        while b"\r\n\r\n" not in data and len(data) < 16384:
            chunk = conn.recv(4096)
            if not chunk:
                break
            data += chunk
        conn.close()
        head = data.decode("latin-1").split("\r\n")
        m = re.match(r"HTTP/\S+ (\d{3})", head[0])
        r["status"] = int(m.group(1)) if m else None
        for h in head[1:]:
            k, _, v = h.partition(":")
            if k.lower() == "location":
                r["location"] = v.strip()
            elif k.lower() == "server":
                r["server"] = v.strip()
    except Exception as e:
        r["error"] = f"{type(e).__name__}: {e}"
    r["ms"] = int((time.time() - t0) * 1000)
    return r


_streak = {}
STREAK_MIN_GAP = 20
CRIT_AFTER = 45
_probe_lock = threading.Lock()


@cached(45)
def probe_all():
    with _probe_lock:
        targets = [s for s in sites() if s["enabled"] and s["name"] != "_default_" and "." in s["name"]]
        with ThreadPoolExecutor(max_workers=5) as ex:
            results = list(ex.map(lambda s: (s["name"], probe(s["name"], bool(s["https"]))), targets))
        _count_timeouts(results)
        return dict(results)


def _count_timeouts(results, now=None):
    now = time.time() if now is None else now
    for name, r in results:
        st = _streak.setdefault(name, dict(n=0, since=None, last=0))
        if r["error"] and "timed out" in r["error"]:
            if now - st["last"] >= STREAK_MIN_GAP:
                st["n"] += 1
                st["last"] = now
            if st["since"] is None:
                st["since"] = now
        else:
            st.update(n=0, since=None, last=0)
        r["timeout_streak"] = st["n"]
        r["timeout_for"] = int(now - st["since"]) if st["since"] is not None else 0


def site_state(s, p):
    if not s["enabled"]:
        return "info", "deaktiviert"
    if not p:
        return "unknown", "not checked"
    if p["error"]:
        if "timed out" in p["error"] and (p.get("timeout_streak", 2) < 2 or p.get("timeout_for", CRIT_AFTER) < CRIT_AFTER):
            return "warn", "Timeout, will be checked again"
        return "crit", p["error"]
    if p["status"] is None:
        return "crit", "no HTTP response"
    if p["status"] >= 500:
        return "crit", f"HTTP {p['status']}"
    if p["tls_error"]:
        return "crit", f"TLS: {p['tls_error']}"
    if not s["https"]:
        return "warn", f"HTTP only (HTTP {p['status']}), no HTTPS vhost"
    return "ok", f"HTTP {p['status']} in {p['ms']} ms"


@cached(60)
def configtest():
    r = run(["apache2ctl", "configtest"], timeout=30)
    return dict(ok="Syntax OK" in r.text, output=r.text)


def apache_info():
    ver = run(["apache2", "-v"], timeout=10).out
    mods = run(["apache2ctl", "-M"], timeout=15).out
    procs = [p for p in psutil.process_iter(["name", "memory_info", "create_time"]) if p.info["name"] == "apache2"]
    mpm = re.search(r"(mpm_\w+)_module", mods)
    return dict(version=(re.search(r"Apache/([\d.]+)", ver) or [None, ""])[1],
                mpm=mpm.group(1) if mpm else None,
                modules=sorted(re.findall(r"^\s*(\w+)_module", mods, re.M)),
                processes=len(procs), memory=sum(p.info["memory_info"].rss for p in procs if p.info["memory_info"]),
                uptime=int(time.time() - min((p.info["create_time"] for p in procs), default=time.time())) if procs else 0)


@bp.get("/overview")
def api_overview():
    ss, pr = sites(), probe_all()
    rows = []
    for s in ss:
        st, msg = site_state(s, pr.get(s["name"]))
        rows.append({**s, "state": st, "message": msg, "probe": pr.get(s["name"])})
    return jsonify(sites=rows, configtest=configtest(), info=apache_info())


@bp.post("/probe")
@admin_only
def api_probe_refresh():
    probe_all.clear()
    sites.clear()
    return api_overview()


@bp.post("/configtest")
@admin_only
def api_configtest():
    configtest.clear()
    return jsonify(configtest())


@bp.post("/<action>")
@admin_only
def api_action(action):
    if action not in ("reload", "restart"):
        return jsonify(error="Unknown action"), 400
    ct = run(["apache2ctl", "configtest"], timeout=30)
    if "Syntax OK" not in ct.text:
        auth.audit(f"apache.{action}", "Configuration test failed", False)
        return jsonify(ok=False, output="Configuration test failed, Apache was NOT reloaded:\n" + ct.text), 400
    r = run(["systemctl", "reload" if action == "reload" else "restart", "apache2"], timeout=90)
    auth.audit(f"apache.{action}", "", r.ok)
    configtest.clear()
    return jsonify(ok=r.ok, output=r.text or "Success")


def _site_by_name(name):
    return next((s for s in sites() if s["name"] == name), None)


@bp.post("/sites/<name>/<action>")
@admin_only
def api_site_action(name, action):
    s = _site_by_name(name)
    if not s or action not in ("enable", "disable"):
        return jsonify(error="Unknown site or action"), 404
    if s["unmanaged"] and action == "disable":
        return jsonify(error="This vhost file is a regular file (not a symlink) in sites-enabled and cannot be disabled automatically."), 400
    stems = [f[:-5] for f in s["files"] if f.endswith(".conf")]
    if not stems:
        return jsonify(error="No configuration file"), 400
    tool = "a2ensite" if action == "enable" else "a2dissite"
    inverse = "a2dissite" if action == "enable" else "a2ensite"
    outs = []
    for st in stems:
        outs.append(run([tool, st], timeout=30).text)
    ct = run(["apache2ctl", "configtest"], timeout=30)
    if "Syntax OK" not in ct.text:
        for st in stems:
            run([inverse, st], timeout=30)
        auth.audit(f"apache.site.{action}", name, False)
        return jsonify(ok=False, output="Configuration test failed, rolled back:\n" + ct.text), 400
    r = run(["systemctl", "reload", "apache2"], timeout=60)
    sites.clear()
    probe_all.clear()
    auth.audit(f"apache.site.{action}", name, r.ok)
    return jsonify(ok=r.ok, output="\n".join(outs) + "\n" + r.text)


_LOG_RE = re.compile(r'^(\S+) \S+ \S+ \[([^\]]+)\] "(\S+) (\S+)[^"]*" (\d{3}) (\d+|-)')


def _parse_access(lines):
    rows = []
    for l in lines:
        m = _LOG_RE.match(l)
        if not m:
            continue
        try:
            ts = datetime.strptime(m.group(2), "%d/%b/%Y:%H:%M:%S %z").timestamp()
        except ValueError:
            continue
        rows.append((ts, m.group(1), m.group(3), m.group(4), int(m.group(5)), int(m.group(6)) if m.group(6) != "-" else 0))
    return rows


@bp.get("/sites/<name>/stats")
def api_site_stats(name):
    s = _site_by_name(name)
    if not s or not s["access_log"]:
        return jsonify(error="No access log known"), 404
    try:
        rows = _parse_access(tail_lines(s["access_log"], 5000, window=5000))
    except Exception as e:
        return jsonify(error=str(e)), 500
    now = time.time()
    last24 = [r for r in rows if now - r[0] < 86400]
    hours = collections.Counter(int((now - r[0]) // 3600) for r in last24)
    status = collections.Counter(f"{r[4] // 100}xx" for r in last24)
    paths = collections.Counter(r[3].split("?")[0] for r in last24 if r[4] < 400)
    ips = collections.Counter(r[1] for r in last24)
    return jsonify(requests_24h=len(last24), bytes_24h=sum(r[5] for r in last24), sample=len(rows),
                   per_hour=[hours.get(i, 0) for i in range(23, -1, -1)], status=dict(status),
                   top_paths=paths.most_common(10), top_ips=ips.most_common(10))


@bp.get("/traffic")
def api_traffic():
    return jsonify(traffic=traffic_summary())


@cached(120)
def traffic_summary():
    now = time.time()
    out = []
    for s in sites():
        if not s["access_log"] or not s["enabled"]:
            continue
        try:
            rows = _parse_access(tail_lines(s["access_log"], 3000, window=3000))
        except Exception:
            continue
        last = [r for r in rows if now - r[0] < 86400]
        out.append(dict(name=s["name"], requests=len(last), errors=sum(1 for r in last if r[4] >= 500),
                        client_errors=sum(1 for r in last if 400 <= r[4] < 500), bytes=sum(r[5] for r in last),
                        sample_full=len(rows) >= 3000))
    return sorted(out, key=lambda x: -x["requests"])


def _server_ips():
    ips = set()
    for addrs in psutil.net_if_addrs().values():
        for a in addrs:
            if a.family in (socket.AF_INET, socket.AF_INET6):
                ips.add(a.address.split("%")[0])
    return ips


def dns_check(domain):
    try:
        res = {i[4][0] for i in socket.getaddrinfo(domain, None)}
    except socket.gaierror:
        return dict(resolves=False, ips=[], matches=False)
    return dict(resolves=True, ips=sorted(res), matches=bool(res & _server_ips()))


@bp.get("/dns/<domain>")
def api_dns(domain):
    if not valid_domain(domain):
        return jsonify(error="Invalid domain"), 400
    return jsonify(dns_check(domain))


_TARGET_RE = re.compile(r"^https?://[A-Za-z0-9.\-]+(:\d{1,5})?(/[A-Za-z0-9._~/%\-]*)?$")


@bp.post("/sites")
@admin_only
def api_create_site():
    d = request.get_json(silent=True) or {}
    domain = str(d.get("domain", "")).strip().lower()
    kind = d.get("kind")
    aliases = [a.strip().lower() for a in d.get("aliases", []) if a.strip()]
    if not valid_domain(domain) or not all(valid_domain(a) for a in aliases):
        return jsonify(error="Invalid domain or alias"), 400
    if _site_by_name(domain):
        return jsonify(error="A vhost already exists for this domain"), 409
    p = CFG["paths"]
    conf_path = os.path.join(p["apache_sites_available"], f"{domain}.conf")
    if exists(conf_path):
        return jsonify(error="Configuration file already exists"), 409
    lines = [f"<VirtualHost *:80>", f"    ServerName {domain}"]
    if aliases:
        lines.append(f"    ServerAlias {' '.join(aliases)}")
    if kind == "static":
        root = str(d.get("docroot", ""))
        if not root.startswith("/") or ".." in root or not re.match(r"^[\w./\-]+$", root) or not os.path.isdir(root):
            return jsonify(error="DocumentRoot must be an existing absolute path"), 400
        lines += [f"    DocumentRoot {root}", f"    <Directory {root}>", "        Options -Indexes +FollowSymLinks",
                  "        AllowOverride All", "        Require all granted", "    </Directory>"]
    elif kind == "proxy":
        target = str(d.get("target", ""))
        if not _TARGET_RE.match(target):
            return jsonify(error="Invalid proxy target (for example http://127.0.0.1:3000/)"), 400
        lines += ["    ProxyPreserveHost On", f"    ProxyPass / {target}", f"    ProxyPassReverse / {target}",
                  "    RequestHeader set X-Forwarded-Proto expr=%{REQUEST_SCHEME}"]
        if d.get("websocket"):
            lines.insert(-1, f"    RewriteEngine On\n    RewriteCond %{{HTTP:Upgrade}} =websocket [NC]\n    RewriteRule /(.*) {target.replace('http', 'ws', 1).rstrip('/')}/$1 [P,L]")
    else:
        return jsonify(error="Type must be 'static' or 'proxy'"), 400
    lines += [f"    ErrorLog ${{APACHE_LOG_DIR}}/error_{domain}.log", f"    CustomLog ${{APACHE_LOG_DIR}}/access_{domain}.log combined", "</VirtualHost>", ""]
    write_text_new(conf_path, "\n".join(lines))
    run(["a2ensite", domain], timeout=30)
    ct = run(["apache2ctl", "configtest"], timeout=30)
    if "Syntax OK" not in ct.text:
        run(["a2dissite", domain], timeout=30)
        run(["rm", "-f", conf_path])
        auth.audit("apache.site.create", domain, False)
        return jsonify(ok=False, output="Configuration test failed, vhost removed again:\n" + ct.text), 400
    r = run(["systemctl", "reload", "apache2"], timeout=60)
    sites.clear()
    probe_all.clear()
    auth.audit("apache.site.create", f"{domain} ({kind})", r.ok)
    return jsonify(ok=r.ok, output=f"Vhost {domain} created and enabled. You can request a certificate next.",
                   dns=dns_check(domain))


def write_text_new(path, content):
    from ..util import IS_ROOT
    if IS_ROOT:
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(content)
        os.chmod(path, 0o644)
    else:
        run(["tee", path], input=content)
        run(["chmod", "644", path])


def checks():
    res = []
    ct = configtest()
    res.append(dict(id="apache.config", group="Apache", name="Konfigurationstest", status="ok" if ct["ok"] else "crit",
                    message="Syntax OK" if ct["ok"] else ct["output"][:200]))
    pr = probe_all()
    bad = 0
    for s in sites():
        if s["name"] == "_default_" or not s["enabled"] or "." not in s["name"]:
            continue
        st, msg = site_state(s, pr.get(s["name"]))
        if st in ("crit", "warn"):
            bad += 1
        res.append(dict(id=f"web.{s['name']}", group="Websites", name=s["name"], status=st, message=msg))
    return res
