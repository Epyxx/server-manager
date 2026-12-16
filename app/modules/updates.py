import hashlib
import io
import json
import os
import re
import shutil
import sys
import threading
import time
import urllib.error
import urllib.request
import zipfile
from datetime import datetime
from urllib.parse import urlparse

import yaml
from flask import Blueprint, jsonify, request

from .. import auth, store
from ..auth import admin_only
from ..config import BASE_DIR, CFG
from ..util import cached, run, safe_join
from . import jobs

bp = Blueprint("updates", __name__, url_prefix="/api/updates")
UA = "ServerManager-UpdateCheck/1.0"
MC = lambda: CFG["minecraft"]
U = lambda: CFG["updates"]
MCP = lambda *a: os.path.join(MC()["dir"], *a)
_lock = threading.Lock()
_busy = {"mc": False, "docker": False}

DL_HOSTS = ("cdn.modrinth.com", "github.com", "objects.githubusercontent.com", "release-assets.githubusercontent.com",
            "github-releases.githubusercontent.com", "ci.ender.zone")
MAX_JAR = 120 * 1024 * 1024


def _open(url, data=None, method=None, headers=None, timeout=20):
    h = {"User-Agent": UA, "Accept": "application/json"}
    h.update(headers or {})
    if data is not None:
        h["Content-Type"] = "application/json"
        data = json.dumps(data).encode()
    return urllib.request.urlopen(urllib.request.Request(url, data=data, method=method, headers=h), timeout=timeout)


def get_json(url, data=None, timeout=20):
    with _open(url, data=data, timeout=timeout) as r:
        return json.loads(r.read().decode("utf-8", "replace"))


def vtuple(s):
    m = re.search(r"\d+(?:\.\d+)*", s or "")
    return tuple(int(x) for x in m.group(0).split(".")) if m else ()


def _cache_get(key, ttl_h=None):
    c = store.kv_get(key)
    return c


def paper_current():
    mc = build = None
    for rel in (os.path.join(".paper", "version_history.json"), "version_history.json"):
        try:
            j = json.loads(open(MCP(rel)).read())
            m = re.search(r"-(\d+)-[0-9a-f]+ \(MC: ([^)]+)\)", j.get("currentVersion", ""))
            if m:
                build, mc = int(m.group(1)), m.group(2)
                break
        except (OSError, ValueError):
            continue
    try:
        cb = int(open(MCP("current.build")).read().strip())
        build = build if build is not None else cb
    except (OSError, ValueError):
        pass
    return mc, build


def _newer_mc(current):
    try:
        j = get_json("https://fill.papermc.io/v3/projects/paper")
    except Exception:
        return None
    allv = [v for grp in j.get("versions", {}).values() for v in grp if not re.search(r"rc|pre|snapshot|alpha|beta", v, re.I)]
    allv.sort(key=vtuple, reverse=True)
    return allv[0] if allv and vtuple(allv[0]) > vtuple(current or "") else None


def paper_check():
    mc, build = paper_current()
    out = dict(mc=mc, build=build, checked=int(time.time()))
    if not mc:
        out["error"] = "Current Paper version could not be determined (version_history.json missing)"
        return out
    try:
        j = get_json(f"https://fill.papermc.io/v3/projects/paper/versions/{mc}/builds/latest")
        dl = j["downloads"]["server:default"]
        out.update(latest=j["id"], channel=j.get("channel"), latest_time=j.get("time"), size=dl.get("size"),
                   name=dl.get("name"), url=dl.get("url"), sha256=(dl.get("checksums") or {}).get("sha256"),
                   changes=[c.get("message", "").strip().splitlines()[0][:140] for c in (j.get("commits") or [])][:6])
        out["update"] = bool(build is not None and j["id"] > build and (j.get("channel") or "STABLE") == "STABLE")
    except Exception as e:
        out["error"] = f"PaperMC-API: {type(e).__name__}: {e}"
        return out
    out["newer_mc"] = _newer_mc(mc)
    return out


_hash_cache = {}


def _plugin_meta(path):
    st = os.stat(path)
    key = (path, st.st_mtime, st.st_size)
    if key in _hash_cache:
        return _hash_cache[key]
    raw = open(path, "rb").read()
    meta = dict(sha512=hashlib.sha512(raw).hexdigest(), sha256=hashlib.sha256(raw).hexdigest(), name=None, version=None, api=None)
    try:
        with zipfile.ZipFile(io.BytesIO(raw)) as z:
            for pn in ("paper-plugin.yml", "plugin.yml"):
                if pn in z.namelist():
                    y = yaml.safe_load(z.read(pn).decode("utf-8", "replace")) or {}
                    meta["name"] = meta["name"] or (str(y["name"]) if y.get("name") else None)
                    meta["version"] = meta["version"] or (str(y["version"]) if y.get("version") is not None else None)
                    meta["api"] = meta.get("api") or (str(y["api-version"]) if y.get("api-version") is not None else None)
    except Exception:
        pass
    _hash_cache.clear() if len(_hash_cache) > 200 else None
    _hash_cache[key] = meta
    return meta


def scan_plugins():
    d = MCP("plugins")
    out = []
    try:
        files = sorted(os.listdir(d))
    except OSError:
        return out
    for f in files:
        if f.endswith(".jar") and os.path.isfile(os.path.join(d, f)):
            try:
                out.append(dict(file=f, **_plugin_meta(os.path.join(d, f))))
            except Exception:
                pass
    return out


def staged_plugins():
    d = MCP("plugins", "update")
    res = {}
    try:
        for f in os.listdir(d):
            if f.endswith(".jar"):
                try:
                    res[f] = _plugin_meta(os.path.join(d, f))
                except Exception:
                    res[f] = {}
    except OSError:
        pass
    return res


def _mr_primary(v):
    fs = v.get("files") or []
    return next((f for f in fs if f.get("primary")), fs[0] if fs else None)


def _pick_asset(assets, name):
    jars = [a for a in assets if a["name"].endswith(".jar") and not re.search(r"sources|javadoc", a["name"], re.I)]
    if not jars:
        return None
    pref = [a for a in jars if name and name.lower().replace("-", "") in a["name"].lower().replace("-", "")]
    return (pref or jars)[0]


_json_cache = {}


def get_json_cached(url, ttl=900):
    now = time.time()
    hit = _json_cache.get(url)
    if hit and now - hit[0] < ttl:
        return hit[1]
    key = "upd:http:" + hashlib.sha1(url.encode()).hexdigest()
    try:
        data = get_json(url)
    except Exception:
        old = hit or store.kv_get(key)
        if old and now - old[0] < 7 * 86400:
            return old[1]
        raise
    _json_cache[url] = (now, data)
    try:
        store.kv_set(key, [now, data])
    except Exception:
        pass
    return data


def vkey(s):
    m = re.search(r"dev\+(\d+)", s or "")
    return vtuple(s) + ((int(m.group(1)),) if m else ())


def range_supports(text, target):
    t = vtuple(target)
    found = False
    for lo, hi in re.findall(r"(\d+(?:\.\d+)+)\s*(?:-|–|bis|to)\s*(\d+(?:\.\d+)+)", text or ""):
        found = True
        if vtuple(lo) <= t <= vtuple(hi):
            return True
    if re.search(r"(?<![\d.])" + re.escape(target) + r"(?![\d])", text or ""):
        return True
    return False if found else None


def pick_artifact(artifacts, pattern):
    rx = re.compile(pattern)
    return next((a for a in artifacts if rx.search(a.get("fileName", "")) and a["fileName"].endswith(".jar")
                 and not re.search(r"sources|javadoc", a["fileName"], re.I)), None)


def jenkins_release(src, name):
    from urllib.parse import quote
    base = src["jenkins"].rstrip("/")
    j = get_json_cached(f"{base}/lastSuccessfulBuild/api/json?tree=number,timestamp,artifacts[fileName,relativePath]", ttl=600)
    a = pick_artifact(j.get("artifacts") or [], src.get("artifact") or (re.escape(name) + r"-\d"))
    if not a:
        raise ValueError("no matching artifact in the last successful build")
    m = re.search(r"-(\d+(?:\.\d+)+(?:-dev\+\d+)?)", a["fileName"])
    return dict(number=j["number"], date=datetime.fromtimestamp(j["timestamp"] / 1000).strftime("%Y-%m-%d"), file_name=a["fileName"],
                version=m.group(1) if m else a["fileName"], url=f"{base}/{j['number']}/artifact/{quote(a['relativePath'], safe='/+')}")


def newest_release(releases, prereleases=False):
    c = [r for r in releases if not r.get("draft") and (prereleases or not r.get("prerelease"))]
    return max(c, key=lambda r: vtuple(r.get("tag_name") or ""), default=None)


def github_release(src):
    repo = src["github"]
    if src.get("prereleases"):
        rel = newest_release(get_json_cached(f"https://api.github.com/repos/{repo}/releases?per_page=20"), True)
        if not rel:
            raise ValueError("no releases found")
        return rel
    return get_json_cached(f"https://api.github.com/repos/{repo}/releases/latest")


def plugin_check(mc):
    plugins = scan_plugins()
    chans = U().get("plugin_channels") or ["release"]
    loaders = ["paper", "spigot", "bukkit", "purpur"]
    cur = upd = upd_any = {}
    err = None
    if plugins:
        try:
            hashes = [p["sha512"] for p in plugins]
            cur = get_json("https://api.modrinth.com/v2/version_files", {"hashes": hashes, "algorithm": "sha512"}, timeout=30)
            body = {"hashes": hashes, "algorithm": "sha512", "loaders": loaders}
            if mc:
                body["game_versions"] = [mc]
            upd = get_json("https://api.modrinth.com/v2/version_files/update", body, timeout=30)
            upd_any = get_json("https://api.modrinth.com/v2/version_files/update", {"hashes": hashes, "algorithm": "sha512", "loaders": loaders}, timeout=30)
        except Exception as e:
            err = f"Modrinth: {type(e).__name__}: {e}"
    rows = []
    for p in plugins:
        row = dict(file=p["file"], name=p["name"] or p["file"], version=p["version"], source=None, update=False, major=False,
                   latest=None, note=None)
        h = p["sha512"]
        src = (U().get("plugin_sources") or {}).get(p["name"] or "")
        latest = upd.get(h)
        if latest and latest.get("version_type") not in chans:
            try:
                lst = get_json(f"https://api.modrinth.com/v2/project/{latest['project_id']}/version?loaders={json.dumps(loaders)}"
                               + (f"&game_versions={json.dumps([mc])}" if mc else ""), timeout=20)
                latest = next((v for v in lst if v.get("version_type") in chans), None)
            except Exception:
                latest = None
        if src and src.get("jenkins"):
            row["source"] = "jenkins"
            try:
                jr = jenkins_release(src, p["name"] or "")
                row.update(latest=jr["version"], latest_type="dev", changelog=f"Dev build from {jr['date']} (CI server, no checksum from the vendor)",
                           file_name=jr["file_name"], url=jr["url"], date=jr["date"], project=src["jenkins"])
                sup = range_supports(src["mc"], mc) if src.get("mc") and mc else None
                row["update"] = vkey(jr["version"]) > vkey(p["version"] or "") and sup is not False
            except Exception as e:
                row["note"] = f"CI server: {type(e).__name__}: {e}"[:160]
        elif h in cur or latest:
            row["source"] = "modrinth"
            c = cur.get(h)
            if c:
                row["project"] = f"https://modrinth.com/plugin/{c['project_id']}"
            if latest:
                pf = _mr_primary(latest)
                same = any(f.get("hashes", {}).get("sha512") == h for f in latest.get("files", []))
                newer = vtuple(latest["version_number"]) > vtuple((c or {}).get("version_number") or p["version"] or "")
                row.update(latest=latest["version_number"], latest_type=latest.get("version_type"), changelog=(latest.get("changelog") or "")[:700],
                           date=latest.get("date_published"), game_versions=latest.get("game_versions"),
                           file_name=pf["filename"] if pf else None, url=pf["url"] if pf else None,
                           hash_sha512=(pf or {}).get("hashes", {}).get("sha512"), size=(pf or {}).get("size"))
                row["update"] = bool(pf and not same and newer)
            elif h in cur:
                row["note"] = f"No compatible version for Minecraft {mc} there" if mc else "No compatible version"
        elif src and src.get("github"):
            row["source"] = "github"
            try:
                j = github_release(src)
                a = _pick_asset(j.get("assets") or [], src.get("asset") or p["name"])
                tag = j.get("tag_name") or ""
                row["project"] = f"https://github.com/{src['github']}"
                if a:
                    dig = (a.get("digest") or "")
                    row.update(latest=tag.lstrip("vV"), latest_type="prerelease" if j.get("prerelease") else "release", changelog=(j.get("body") or "")[:700], date=j.get("published_at"),
                               file_name=a["name"], url=a["browser_download_url"], size=a.get("size"),
                               hash_sha256=dig.split(":", 1)[1] if dig.startswith("sha256:") else None)
                    row["update"] = vtuple(tag) > vtuple(p["version"] or "")
                else:
                    row["note"] = "The GitHub release has no jar file attached"
            except Exception as e:
                row["note"] = f"GitHub: {type(e).__name__}: {e}"
        else:
            row["note"] = "Unknown source (not on Modrinth); a GitHub source can be added under updates.plugin_sources"
        if row["update"]:
            a, b = vtuple(p["version"] or ""), vtuple(row["latest"] or "")
            row["major"] = bool(a and b and a[0] != b[0])
        elif row["source"] == "modrinth":
            anyv = upd_any.get(h)
            base = vtuple((cur.get(h) or {}).get("version_number") or p["version"] or "")
            if anyv and anyv.get("version_type") in chans and vtuple(anyv["version_number"]) > base and not any(
                    f.get("hashes", {}).get("sha512") == h for f in anyv.get("files", [])):
                gv = sorted(anyv.get("game_versions") or [], key=vtuple, reverse=True)
                row["newer_other"] = dict(version=anyv["version_number"], game_versions=gv[:3], mc=mc)
        rows.append(row)
    return rows, err


def plugins_fingerprint():
    d = MCP("plugins")
    items = []
    try:
        for f in sorted(os.listdir(d)):
            if f.endswith(".jar"):
                st = os.stat(os.path.join(d, f))
                items.append((f, int(st.st_mtime), st.st_size))
    except OSError:
        pass
    return hashlib.sha1(json.dumps(items).encode()).hexdigest()


def mc_check():
    paper = paper_check()
    rows, err = plugin_check(paper.get("mc"))
    state = dict(checked=int(time.time()), paper=paper, plugins=rows, error=err, fp=plugins_fingerprint())
    store.kv_set("upd:mc", state)
    return state


def mc_state(force=False):
    st = store.kv_get("upd:mc")
    if st and not force and st.get("fp") != plugins_fingerprint():
        force = True
    if force:
        with _lock:
            if _busy["mc"]:
                return st or {}
            _busy["mc"] = True
        try:
            st = mc_check()
        finally:
            _busy["mc"] = False
    elif not st or time.time() - st.get("checked", 0) > U()["check_hours"] * 3600:
        _bg("mc", mc_check)
    return st or {}


def _bg(key, fn):
    with _lock:
        if _busy[key]:
            return
        _busy[key] = True

    def w():
        try:
            fn()
        except Exception:
            pass
        finally:
            _busy[key] = False
    threading.Thread(target=w, daemon=True, name=f"upd-{key}").start()


def _download(url, expect_sha512=None, expect_sha256=None):
    p = urlparse(url)
    if p.scheme != "https" or p.hostname not in DL_HOSTS:
        raise ValueError(f"Download address not allowed: {p.hostname}")
    with _open(url, headers={"Accept": "*/*"}, timeout=60) as r:
        if urlparse(r.geturl()).hostname not in DL_HOSTS:
            raise ValueError("Redirect to a host that is not allowed")
        raw = r.read(MAX_JAR + 1)
    if len(raw) > MAX_JAR:
        raise ValueError("File larger than 120 MB")
    if expect_sha512 and hashlib.sha512(raw).hexdigest() != expect_sha512.lower():
        raise ValueError("SHA-512 of the downloaded file does not match the source")
    if expect_sha256 and hashlib.sha256(raw).hexdigest() != expect_sha256.lower():
        raise ValueError("SHA-256 of the downloaded file does not match the source")
    return raw


def stage_plugin(file):
    plugins = {p["file"]: p for p in scan_plugins()}
    if file not in plugins:
        raise ValueError("Plugin not found")
    mc, _ = paper_current()
    rows, err = plugin_check(mc)
    row = next((r for r in rows if r["file"] == file), None)
    if not row or not row.get("update") or not row.get("url"):
        raise ValueError("No update available for this plugin")
    raw = _download(row["url"], row.get("hash_sha512"), row.get("hash_sha256"))
    with zipfile.ZipFile(io.BytesIO(raw)) as z:
        pn = next((n for n in ("paper-plugin.yml", "plugin.yml") if n in z.namelist()), None)
        if not pn:
            raise ValueError("The downloaded file contains no plugin.yml")
        y = yaml.safe_load(z.read(pn).decode("utf-8", "replace")) or {}
    if str(y.get("name")) != str(plugins[file]["name"]):
        raise ValueError(f"Plugin name does not match ({y.get('name')} instead of {plugins[file]['name']})")
    bdir = os.path.join(U().get("upgrade_backup_dir") or "/var/backups/minecraft-upgrades", "plugin-jars")
    os.makedirs(bdir, exist_ok=True)
    stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    shutil.copy2(MCP("plugins", file), os.path.join(bdir, f"{file}.{stamp}.old"))
    udir = MCP("plugins", "update")
    os.makedirs(udir, exist_ok=True)
    dest = os.path.join(udir, file)
    with open(dest, "wb") as f:
        f.write(raw)
    try:
        import pwd
        pw = pwd.getpwnam(MC()["user"])
        for p in (udir, dest, bdir, os.path.join(bdir, f"{file}.{stamp}.old")):
            os.chown(p, pw.pw_uid, pw.pw_gid)
    except (KeyError, PermissionError, ImportError):
        pass
    os.chmod(dest, 0o644)
    _hash_cache.clear()
    store.kv_set("upd:mc", {**(store.kv_get("upd:mc") or {}), "plugins": rows, "checked": int(time.time())})
    return dict(file=file, old=plugins[file]["version"], new=row["latest"], backup=f"{bdir}/{file}.{stamp}.old")


def unstage_plugin(file):
    path = safe_join(MCP("plugins", "update"), file)
    if not file.endswith(".jar") or not os.path.isfile(path):
        raise ValueError("Staged update not found")
    os.remove(path)
    _hash_cache.clear()


ACCEPT = ", ".join(["application/vnd.oci.image.index.v1+json", "application/vnd.docker.distribution.manifest.list.v2+json",
                    "application/vnd.oci.image.manifest.v1+json", "application/vnd.docker.distribution.manifest.v2+json"])


def parse_ref(ref):
    name = ref.split("@", 1)[0]
    tag = "latest"
    last = name.rsplit("/", 1)[-1]
    if ":" in last:
        name, tag = name.rsplit(":", 1)
    parts = name.split("/")
    if len(parts) > 1 and ("." in parts[0] or ":" in parts[0] or parts[0] == "localhost"):
        reg, repo = parts[0], "/".join(parts[1:])
    else:
        reg, repo = "docker.io", name if "/" in name else "library/" + name
    return ("registry-1.docker.io" if reg in ("docker.io", "index.docker.io") else reg), repo, tag


def remote_digest(host, repo, tag):
    url = f"https://{host}/v2/{repo}/manifests/{tag}"
    hdr = {"Accept": ACCEPT}
    try:
        with _open(url, method="HEAD", headers=hdr) as r:
            return r.headers.get("Docker-Content-Digest")
    except urllib.error.HTTPError as e:
        if e.code != 401:
            raise
        ch = e.headers.get("WWW-Authenticate", "")
    m = dict(re.findall(r'(\w+)="([^"]*)"', ch))
    if "realm" not in m:
        raise RuntimeError("Registry requires a login")
    realm = urlparse(m["realm"])
    q = f"service={m.get('service', '')}&scope=repository:{repo}:pull"
    with _open(f"{m['realm']}{'&' if realm.query else '?'}{q}") as r:
        tok = json.loads(r.read())
    token = tok.get("token") or tok.get("access_token")
    with _open(url, method="HEAD", headers={**hdr, "Authorization": f"Bearer {token}"}) as r:
        return r.headers.get("Docker-Content-Digest")


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None


def registry_get(host, repo, path, accept):
    url = f"https://{host}/v2/{repo}/{path}"
    opener = urllib.request.build_opener(_NoRedirect)
    token = None
    for attempt in (0, 1):
        hdr = {"User-Agent": UA, "Accept": accept}
        if token:
            hdr["Authorization"] = f"Bearer {token}"
        try:
            with opener.open(urllib.request.Request(url, headers=hdr), timeout=20) as r:
                return json.loads(r.read())
        except urllib.error.HTTPError as e:
            if e.code == 401 and attempt == 0:
                m = dict(re.findall(r'(\w+)="([^"]*)"', e.headers.get("WWW-Authenticate", "")))
                if "realm" not in m:
                    raise RuntimeError("Registry requires a login")
                q = f"service={m.get('service', '')}&scope=repository:{repo}:pull"
                with _open(f"{m['realm']}{'&' if '?' in m['realm'] else '?'}{q}") as r2:
                    tok = json.loads(r2.read())
                token = tok.get("token") or tok.get("access_token")
                continue
            if e.code in (301, 302, 303, 307, 308) and e.headers.get("Location"):
                with _open(e.headers["Location"], headers={"Accept": "*/*"}) as r3:
                    return json.loads(r3.read())
            raise


def remote_env(host, repo, tag):
    mf = registry_get(host, repo, f"manifests/{tag}", ACCEPT)
    if "manifests" in mf:
        m = next((x for x in mf["manifests"] if (x.get("platform") or {}).get("os") == "linux"
                  and (x["platform"].get("architecture") == "amd64")), None)
        if not m:
            raise RuntimeError("No linux/amd64 manifest")
        mf = registry_get(host, repo, f"manifests/{m['digest']}", ACCEPT)
    cfg = registry_get(host, repo, f"blobs/{mf['config']['digest']}", "application/json")
    return (cfg.get("config") or {}).get("Env") or []


def _env_value(env, key):
    return next((e.split("=", 1)[1] for e in env or [] if e.startswith(key + "=")), None)


def node_guard(ref, local_env, host, repo, tag):
    loc = _env_value(local_env, "NODE_VERSION")
    out = dict(kind="node", local=loc, remote=None, major_jump=False)
    try:
        out["remote"] = _env_value(remote_env(host, repo, tag), "NODE_VERSION")
    except Exception as e:                              # noqa: BLE001
        out["error"] = f"{type(e).__name__}: {e}"[:120]
    if loc and out["remote"]:
        out["major_jump"] = loc.split(".")[0] != out["remote"].split(".")[0]
    return out


def guarded(ref):
    from . import docker
    return docker.repo_of(ref).lower() in {str(x).lower() for x in (U().get("docker_guarded") or [])}


def _container_images():
    from . import docker
    return {c["name"]: c["image_id"] for c in docker.inspect_all()}


def docker_check():
    from . import docker
    docker.inspect_all.clear()
    refs = {}
    for c in docker.inspect_all():
        refs.setdefault(c["image"], []).append(c["name"])
    res = {}
    for ref, names in refs.items():
        item = dict(ref=ref, containers=names, status="unknown", local_id=None)
        r = run(["docker", "image", "inspect", "--format", "{{.Id}}|{{json .RepoDigests}}|{{json .Config.Env}}", ref], timeout=15)
        if not r.ok or r.out.count("|") < 2:
            item.update(status="error", note="Image not present locally")
            res[ref] = item
            continue
        iid, dg, env = r.out.strip().split("|", 2)
        try:
            digests = json.loads(dg) or []
            env = json.loads(env) or []
        except ValueError:
            digests, env = [], []
        item["local_id"] = iid
        if "@" in ref:
            item.update(status="pinned", note="Pinned by digest")
        elif not digests:
            item.update(status="local", note="Built locally, no registry check")
        else:
            host, repo, tag = parse_ref(ref)
            try:
                rd = remote_digest(host, repo, tag)
                item["remote"] = rd
                local = {d.split("@", 1)[1] for d in digests if "@" in d}
                item["status"] = "ok" if rd in local else "update"
                if item["status"] == "update" and guarded(ref):
                    item["guard"] = node_guard(ref, env, host, repo, tag)
            except Exception as e:
                item.update(status="error", note=f"{type(e).__name__}: {e}"[:160])
        res[ref] = item
    state = dict(checked=int(time.time()), images=res, cimg=_container_images())
    store.kv_set("upd:docker", state)
    try:
        notify_docker(res)
    except Exception:
        pass
    return state


def notify_docker(images):
    from .. import health
    a = CFG["alerts"]
    if not a.get("enabled") or not a.get("docker_updates", True):
        return False
    pend = {f"{i['ref']}@{i['remote']}": i for i in images.values() if i.get("status") == "update" and i.get("remote")}
    seen = store.kv_get("upd:docker:notified") or {}
    new = {k: i for k, i in pend.items() if k not in seen}
    if not new:
        if set(seen) - set(pend):
            store.kv_set("upd:docker:notified", {k: v for k, v in seen.items() if k in pend})
        return False
    lines = []
    for i in new.values():
        g = i.get("guard") or {}
        extra = f" – Node {g.get('local') or '?'} → {g.get('remote') or '?'}" + (" (MAJOR VERSION)" if g.get("major_jump") else "") if g else ""
        lines.append(f"• {i['ref']}{extra} – Container: {', '.join(i['containers'])}")
    major = any((i.get("guard") or {}).get("major_jump") for i in new.values())
    subj = f"[Server Manager] Docker: {len(new)} new image version(s) available" + (" (major version)" if major else "")
    body = "\n".join(lines) + "\n\nTo update: Server Manager → Docker containers → Update button on the container " \
           "(Node containers are checked for the major version and working dependencies first; a rollback is possible afterwards).\n" \
           f"Time: {time.strftime('%Y-%m-%d %H:%M')}\n"
    if not health.send_notification(subj, body):
        return False
    now = int(time.time())
    store.kv_set("upd:docker:notified", {k: seen.get(k) or now for k in pend})
    return True


def docker_state(force=False):
    st = store.kv_get("upd:docker")
    if force:
        with _lock:
            if _busy["docker"]:
                return st or {}
            _busy["docker"] = True
        try:
            st = docker_check()
        finally:
            _busy["docker"] = False
    elif not st or time.time() - st.get("checked", 0) > U()["check_hours"] * 3600:
        _bg("docker", docker_check)
    else:
        try:
            if st.get("cimg") != _container_images():
                _bg("docker", docker_check)
        except Exception:
            pass
    return st or {}


def docker_info(container):
    st = store.kv_get("upd:docker") or {}
    it = (st.get("images") or {}).get(container["image"])
    if not it:
        return None
    rec = (st.get("cimg") or {}).get(container["name"])
    if rec is not None and rec != container.get("image_id"):
        return dict(status="pending", note="Container was recreated since the check, check is running")
    out = dict(status=it["status"], note=it.get("note"), guard=it.get("guard"))
    if it.get("local_id") and container.get("image_id") and it["local_id"] != container["image_id"]:
        out["stale_container"] = True
        if guarded(container["image"]):
            out["guard"] = _stale_guard(container["image_id"], it["local_id"])
    return out


@cached(300)
def _stale_guard(old_id, new_id):
    def node(i):
        r = run(["docker", "image", "inspect", "--format", "{{json .Config.Env}}", i], timeout=15)
        try:
            return _env_value(json.loads(r.out) or [], "NODE_VERSION") if r.ok else None
        except ValueError:
            return None
    loc, new = node(old_id), node(new_id)
    return dict(kind="node", local=loc, remote=new, major_jump=bool(loc and new and loc.split(".")[0] != new.split(".")[0]))


@bp.get("/minecraft")
def api_mc():
    st = mc_state()
    return jsonify(state=st, staged=staged_plugins(), busy=_busy["mc"], config_sources=list((U().get("plugin_sources") or {}).keys()),
                   channels=U().get("plugin_channels"))


@bp.post("/minecraft/check")
@admin_only
def api_mc_check():
    st = mc_state(force=True)
    auth.audit("updates.mc.check", "")
    return jsonify(state=st, staged=staged_plugins())


def mc_busy():
    return any(j["state"] == "running" and j["title"].startswith(("Paper-Update", "Minecraft-Upgrade", "Minecraft-Rollback")) for j in jobs.JOBS.values())


@bp.post("/minecraft/paper")
@admin_only
def api_paper():
    if mc_busy():
        return jsonify(error="A Paper update, upgrade or rollback is already running"), 409
    p = paper_check()
    if p.get("error") or not p.get("update"):
        return jsonify(error=p.get("error") or "No Paper update available"), 400
    if not p.get("url") or not p.get("sha256"):
        return jsonify(error="The source provides no checksum, update aborted"), 400
    auth.audit("updates.paper", f"{p['mc']} Build {p['build']} -> {p['latest']}")
    jid = jobs.start(f"Paper-Update {p['mc']}: Build {p['build']} → {p['latest']}",
                     [sys.executable, os.path.join(BASE_DIR, "tools", "mc_update.py"), "paper", "--dir", MC()["dir"], "--url", p["url"],
                      "--sha256", p["sha256"], "--build", p["latest"], "--old-build", p["build"] or 0, "--user", MC()["user"],
                      "--init", MC()["init_script"], "--port", MC()["port"]],
                     timeout=1500, on_done=lambda j: store.kv_set("upd:mc", {**(store.kv_get("upd:mc") or {}), "checked": 0}))
    return jsonify(job=jid)


@bp.post("/minecraft/plugin")
@admin_only
def api_plugin():
    if mc_busy():
        return jsonify(error="A Paper update, upgrade or rollback is running"), 409
    f = str((request.get_json(silent=True) or {}).get("file", ""))
    try:
        info = stage_plugin(f)
    except (ValueError, zipfile.BadZipFile, urllib.error.URLError, OSError) as e:
        auth.audit("updates.plugin", f, False)
        return jsonify(error=str(e)), 400
    auth.audit("updates.plugin", f"{info['file']}: {info['old']} -> {info['new']} (queued)")
    return jsonify(ok=True, **info)


@bp.post("/minecraft/plugin/unstage")
@admin_only
def api_unstage():
    f = str((request.get_json(silent=True) or {}).get("file", ""))
    try:
        unstage_plugin(f)
    except (ValueError, OSError) as e:
        return jsonify(error=str(e)), 400
    auth.audit("updates.plugin.unstage", f)
    return jsonify(ok=True)


@bp.get("/docker")
def api_docker():
    st = docker_state()
    return jsonify(state=st, busy=_busy["docker"])


@bp.post("/docker/check")
@admin_only
def api_docker_check():
    st = docker_state(force=True)
    auth.audit("updates.docker.check", "")
    return jsonify(state=st)


def checks():
    res = []
    st = store.kv_get("upd:mc")
    if st:
        p = st.get("paper") or {}
        if p.get("error"):
            res.append(dict(id="upd.paper", group="Updates", name="Paper server", status="info", message=p["error"][:160]))
        elif p.get("update"):
            res.append(dict(id="upd.paper", group="Updates", name="Paper server", status="info",
                            message=f"Build {p['latest']} available (running: {p['build']}, MC {p['mc']})"))
        else:
            extra = f" · new Minecraft version {p['newer_mc']} available" if p.get("newer_mc") else ""
            res.append(dict(id="upd.paper", group="Updates", name="Paper server", status="ok", message=f"up to date (build {p.get('build')}){extra}"))
        ups = [r for r in st.get("plugins", []) if r.get("update")]
        other = [r["name"] for r in st.get("plugins", []) if r.get("newer_other") and not r.get("update")]
        res.append(dict(id="upd.plugins", group="Updates", name="Minecraft-Plugins", status="info" if ups else "ok",
                        message=(f"{len(ups)} update(s): " + ", ".join(r["name"] for r in ups[:5]) if ups else "all plugins checked for this Minecraft version are up to date")
                        + (f" · newer versions only for another Minecraft version: {', '.join(other[:4])}" if other else "")))
    dk = store.kv_get("upd:docker")
    if dk:
        ups = [i for i in dk["images"].values() if i["status"] == "update"]
        cimg = dk.get("cimg") or {}
        stale = sorted(n for i in dk["images"].values() for n in i["containers"] if i.get("local_id") and cimg.get(n) and cimg[n] != i["local_id"])
        msg = f"{len(ups)} image(s) with a new version: " + ", ".join(i["ref"] for i in ups[:4]) if ups else "no newer version in the registry"
        if stale:
            msg += f" · {len(stale)} container(s) still run an older image: " + ", ".join(stale[:4])
        res.append(dict(id="upd.docker", group="Updates", name="Docker-Images", status="info" if ups or stale else "ok", message=msg))
    mc_state()
    docker_state()
    return res
