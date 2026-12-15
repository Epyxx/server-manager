import ipaddress
import json
import re
import time
import urllib.error
import urllib.parse
import urllib.request

ACTION_DIR = "/etc/fail2ban/action.d/"
FILES = ("cloudflare-account.local", "cloudflare-account.conf")
NOTE_PREFIX = "Scanner block"
OLD_PREFIXES = ("Scanner-Sperre",)
PAGE = 1000


class CloudflareError(Exception):
    pass


class Duplicate(CloudflareError):
    pass


_SECRET_OF = {"cftoken": "cloudflare_token", "cfaccount": "cloudflare_account_id"}


def _setting(name):
    from . import secrets_store
    v = secrets_store.get(_SECRET_OF.get(name, ""))
    if v:
        return v
    for f in FILES:
        try:
            m = re.search(rf"^\s*{name}\s*=\s*(\S+)", open(ACTION_DIR + f).read(), re.M)
        except OSError:
            continue
        if m:
            return m.group(1)
    return None


def legacy_available():
    out = {}
    for name, secret in _SECRET_OF.items():
        out[secret] = False
        for f in FILES:
            try:
                if re.search(rf"^\s*{name}\s*=\s*\S+", open(ACTION_DIR + f).read(), re.M):
                    out[secret] = True
                    break
            except OSError:
                continue
    return out


def adopt_legacy():
    from . import secrets_store
    taken = []
    for name, secret in _SECRET_OF.items():
        if secrets_store.get(secret):
            continue
        for f in FILES:
            try:
                m = re.search(rf"^\s*{name}\s*=\s*(\S+)", open(ACTION_DIR + f).read(), re.M)
            except OSError:
                continue
            if m:
                secrets_store.set_value(secret, m.group(1))
                taken.append(secret)
                break
    return taken


def configured():
    return bool(_setting("cftoken") and _setting("cfaccount"))


def _base():
    acct = _setting("cfaccount")
    if not acct:
        raise CloudflareError("Cloudflare account ID not found (Settings → Credentials)")
    return f"https://api.cloudflare.com/client/v4/accounts/{acct}/firewall/access_rules/rules"


def call(url, data=None, method="GET", retries=3):
    token = _setting("cftoken")
    if not token:
        raise CloudflareError("Cloudflare token not found (Settings → Credentials)")
    for attempt in range(retries):
        req = urllib.request.Request(url, method=method, data=json.dumps(data).encode() if data is not None else None,
                                     headers={"Authorization": "Bearer " + token, "Content-Type": "application/json"})
        try:
            return json.load(urllib.request.urlopen(req, timeout=25))
        except urllib.error.HTTPError as e:
            if e.code == 429 and attempt < retries - 1:
                time.sleep(20 * (attempt + 1))
                continue
            try:
                return json.loads(e.read())
            except Exception:                                   # noqa: BLE001
                return {"success": False, "errors": [{"message": f"HTTP {e.code}"}]}
        except Exception as e:                                  # noqa: BLE001
            if attempt < retries - 1:
                time.sleep(2)
                continue
            return {"success": False, "errors": [{"message": f"{type(e).__name__}: {e}"}]}


def _err(r):
    return "; ".join(str(e.get("message", e)) for e in (r.get("errors") or [])) or "unknown error"


def norm(value):
    n = ipaddress.ip_network(value, strict=False)
    return str(n.network_address) if n.num_addresses == 1 else str(n)


def rule_for(net):
    n = ipaddress.ip_network(net, strict=False)
    if n.num_addresses == 1:
        return {"target": "ip6" if n.version == 6 else "ip", "value": str(n.network_address)}
    ok = (4, (16, 24)) if n.version == 4 else (6, (32, 48, 64))
    if n.version != ok[0] or n.prefixlen not in ok[1]:
        raise CloudflareError(f"{n}: Cloudflare only accepts IPv4 /16 and /24 and IPv6 /32, /48 and /64")
    return {"target": "ip_range", "value": str(n)}


def list_owned():
    out = {}
    for prefix in (NOTE_PREFIX,) + OLD_PREFIXES:
        page = 1
        while True:
            q = urllib.parse.urlencode({"notes": prefix, "per_page": PAGE, "page": page, "match": "all"})
            r = call(f"{_base()}?{q}")
            if not r.get("success"):
                raise CloudflareError("Could not read rules: " + _err(r))
            for x in r.get("result") or []:
                if (x.get("notes") or "").startswith(prefix):
                    try:
                        out[norm(x["configuration"]["value"])] = x["id"]
                    except (ValueError, KeyError):
                        pass
            info = r.get("result_info") or {}
            if page >= int(info.get("total_pages") or 1) or not r.get("result"):
                break
            page += 1
    return out


def create(net, why=""):
    note = f"{NOTE_PREFIX} (Server-Manager){': ' + why if why else ''}"[:180]
    r = call(_base(), {"mode": "block", "configuration": rule_for(net), "notes": note}, "POST")
    if not r.get("success"):
        if "duplicate_of_existing" in _err(r):
            raise Duplicate(f"{net}: already blocked by another rule")
        raise CloudflareError(f"{net}: {_err(r)}")
    return r["result"]["id"]


def delete(rule_id):
    r = call(f"{_base()}/{rule_id}", {"cascade": "none"}, "DELETE")
    if not r.get("success"):
        raise CloudflareError(_err(r))
