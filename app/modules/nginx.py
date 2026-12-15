import os
import re
import shutil

from flask import Blueprint, jsonify

from .. import auth
from ..auth import admin_only
from ..config import CFG
from ..util import cached, listdir, read_text, run
from . import apache

bp = Blueprint("nginx", __name__, url_prefix="/api/nginx")
_TOKEN = re.compile(r'"[^"]*"|\'[^\']*\'|[{};]|[^\s{};]+')


def parse(text):
    text = re.sub(r"(?m)(^|\s)#.*$", "", text)
    toks = _TOKEN.findall(text)
    pos = 0

    def block():
        nonlocal pos
        out = []
        while pos < len(toks):
            t = toks[pos]
            if t == "}":
                pos += 1
                return out
            if t in ("{", ";"):
                pos += 1
                continue
            name, args = t, []
            pos += 1
            while pos < len(toks) and toks[pos] not in ("{", ";", "}"):
                args.append(toks[pos].strip("\"'"))
                pos += 1
            if pos < len(toks) and toks[pos] == "{":
                pos += 1
                out.append((name, args, block()))
            else:
                if pos < len(toks) and toks[pos] == ";":
                    pos += 1
                out.append((name, args, None))
        return out
    return block()


def _walk(nodes, name):
    for n, a, kids in nodes:
        if n == name:
            yield a
        if kids:
            yield from _walk(kids, name)


def parse_file(path):
    try:
        tree = parse(read_text(path, 500_000))
    except Exception:
        return []

    def servers(nodes):
        for n, a, kids in nodes:
            if n == "server" and kids is not None:
                yield kids
            elif kids:
                yield from servers(kids)
    out = []
    for kids in servers(tree):
        b = dict(names=[], listen=[], docroot=None, proxies=[], redirects=[], error_log=None, access_log=None, cert=None, file=path, php=False,
                 port=0)
        for a in _walk(kids, "server_name"):
            b["names"] += [x.lower() for x in a if x != "_"] or ["_default_"]
        for a in _walk(kids, "listen"):
            b["listen"].append(" ".join(a))
            m = re.search(r"(?:^|:)(\d+)(?:\s|$)", " ".join(a))
            port = int(m.group(1)) if m else (443 if "ssl" in a else 80)
            ssl_ = "ssl" in a
            if ssl_ or port == 443:
                b["port"] = 443
            elif not b["port"]:
                b["port"] = port
        for a in _walk(kids, "root"):
            b["docroot"] = b["docroot"] or (a[0] if a else None)
        for a in _walk(kids, "proxy_pass"):
            if a:
                b["proxies"].append(dict(path="/", target=a[0]))
        for a in _walk(kids, "fastcgi_pass"):
            b["php"] = True
        for a in _walk(kids, "return"):
            if len(a) >= 2 and a[0] in ("301", "302", "307", "308"):
                b["redirects"].append(a[1])
        for a in _walk(kids, "ssl_certificate"):
            b["cert"] = b["cert"] or (a[0] if a else None)
        for a in _walk(kids, "access_log"):
            if a and a[0] != "off":
                b["access_log"] = b["access_log"] or a[0]
        for a in _walk(kids, "error_log"):
            b["error_log"] = b["error_log"] or (a[0] if a else None)
        out.append(b)
    return out


@cached(15)
def sites():
    avail, enabled, confd = CFG["paths"]["nginx_sites_available"], CFG["paths"]["nginx_sites_enabled"], CFG["paths"]["nginx_conf_d"]
    enabled_real = {f: dict(link=os.path.islink(os.path.join(enabled, f)), real=os.path.realpath(os.path.join(enabled, f))) for f in listdir(enabled)}
    targets = {v["real"] for v in enabled_real.values()}
    files = {os.path.join(enabled, f): (True, v["link"]) for f, v in enabled_real.items()}
    for f in listdir(avail):
        if os.path.realpath(os.path.join(avail, f)) not in targets:
            files[os.path.join(avail, f)] = (False, True)
    for f in listdir(confd):
        if f.endswith(".conf"):
            files[os.path.join(confd, f)] = (True, False)
    out = {}
    for path, (is_enabled, is_link) in files.items():
        if os.path.isdir(path):
            continue
        for b in parse_file(path):
            name = (b["names"] or ["_default_"])[0]
            s = out.setdefault(name, dict(name=name, aliases=set(), http=None, https=None, docroot=None, proxies=[], redirects=[], certs=set(),
                                          files=set(), enabled=False, unmanaged=False, error_log=None, access_log=None, php=False))
            s["aliases"].update(b["names"][1:])
            s["files"].add(os.path.basename(path))
            if is_enabled:
                s["enabled"] = True
                if not is_link:
                    s["unmanaged"] = True
            s["docroot"] = s["docroot"] or b["docroot"]
            s["proxies"] += [p for p in b["proxies"] if p not in s["proxies"]]
            s["redirects"] += b["redirects"]
            s["php"] = s["php"] or b["php"]
            if b["cert"]:
                s["certs"].add(b["cert"])
            if b["port"] == 443:
                s["https"] = os.path.basename(path)
            elif b["port"] == 80:
                s["http"] = os.path.basename(path)
            s["error_log"] = s["error_log"] or b["error_log"]
            s["access_log"] = s["access_log"] or b["access_log"]
    res = []
    for s in out.values():
        s["aliases"] = sorted(s["aliases"])
        s["certs"] = sorted(s["certs"])
        s["files"] = sorted(s["files"])
        s["kind"] = "proxy" if s["proxies"] else "php" if s["php"] else "static" if s["docroot"] else "redirect" if s["redirects"] else "other"
        s["conf_id"] = f"nginx.site.{s['files'][0]}" if s["files"] and os.path.exists(os.path.join(avail, s["files"][0])) else None
        res.append(s)
    return sorted(res, key=lambda s: (s["name"] == "_default_", s["name"]))


@cached(60)
def configtest():
    r = run(["nginx", "-t"], timeout=30)
    return dict(ok="test is successful" in r.text, output=r.text)


def info():
    v = run(["nginx", "-v"], timeout=10).text
    return dict(version=(re.search(r"nginx/([\d.]+)", v) or [None, ""])[1])


@bp.get("/overview")
def api_overview():
    ss = sites()
    pr = {s["name"]: apache.probe(s["name"], bool(s["https"])) for s in ss if s["enabled"] and "." in s["name"]}
    rows = []
    for s in ss:
        st, msg = apache.site_state(s, pr.get(s["name"]))
        rows.append({**s, "state": st, "message": msg, "probe": pr.get(s["name"])})
    return jsonify(sites=rows, configtest=configtest(), info=info())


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
    ct = run(["nginx", "-t"], timeout=30)
    if "test is successful" not in ct.text:
        auth.audit(f"nginx.{action}", "Configuration test failed", False)
        return jsonify(ok=False, output="Configuration test failed, Nginx was NOT reloaded:\n" + ct.text), 400
    r = run(["systemctl", "reload" if action == "reload" else "restart", "nginx"], timeout=90)
    auth.audit(f"nginx.{action}", "", r.ok)
    configtest.clear()
    return jsonify(ok=r.ok, output=r.text or "Success")


@bp.post("/sites/<name>/<action>")
@admin_only
def api_site_action(name, action):
    s = next((x for x in sites() if x["name"] == name), None)
    if not s or action not in ("enable", "disable"):
        return jsonify(error="Unknown site or action"), 404
    if s["unmanaged"] and action == "disable":
        return jsonify(error="This configuration is a regular file (not a symlink) in sites-enabled or conf.d and cannot be disabled automatically."), 400
    avail, enabled = CFG["paths"]["nginx_sites_available"], CFG["paths"]["nginx_sites_enabled"]
    names = [f for f in s["files"] if os.path.exists(os.path.join(avail, f))]
    if not names:
        return jsonify(error="No file in sites-available"), 400
    done = []
    for f in names:
        link, target = os.path.join(enabled, f), os.path.join(avail, f)
        if action == "enable":
            r = run(["ln", "-s", target, link], timeout=15)
        else:
            r = run(["rm", "-f", link], timeout=15) if os.path.islink(link) else None
        if r is not None and not r.ok:
            return jsonify(ok=False, output=r.text), 500
        done.append((f, link, target))
    ct = run(["nginx", "-t"], timeout=30)
    if "test is successful" not in ct.text:
        for f, link, target in done:
            run(["rm", "-f", link] if action == "enable" else ["ln", "-s", target, link], timeout=15)
        auth.audit(f"nginx.site.{action}", name, False)
        return jsonify(ok=False, output="Configuration test failed, rolled back:\n" + ct.text), 400
    r = run(["systemctl", "reload", "nginx"], timeout=60)
    sites.clear()
    auth.audit(f"nginx.site.{action}", name, r.ok)
    return jsonify(ok=r.ok, output=r.text or "Success")


def checks():
    if not shutil.which("nginx", path=os.environ.get("PATH", "") + ":/usr/sbin:/sbin"):
        return []
    ct = configtest()
    res = [dict(id="nginx.config", group="Nginx", name="Konfigurationstest", status="ok" if ct["ok"] else "crit",
                message="Syntax OK" if ct["ok"] else ct["output"][:200])]
    for s in sites():
        if s["name"] == "_default_" or not s["enabled"] or "." not in s["name"]:
            continue
        st, msg = apache.site_state(s, apache.probe(s["name"], bool(s["https"])))
        res.append(dict(id=f"web.{s['name']}", group="Websites", name=s["name"], status=st, message=msg))
    return res
