import glob
import json
import os
import re
import shutil
import sys
import time
from datetime import datetime

from flask import Blueprint, jsonify, request

from .. import auth, store
from ..auth import admin_only
from ..config import BASE_DIR, CFG, DATA_DIR
from ..util import cached, run
from . import jobs, minecraft, updates

bp = Blueprint("mcupgrade", __name__, url_prefix="/api/mcupgrade")
MC = lambda: CFG["minecraft"]
U = lambda: CFG["updates"]
STATE_DIR = os.path.join(DATA_DIR, "mcupgrade")
LOADERS = ["paper", "spigot", "bukkit", "purpur"]
JAVA_RE = re.compile(r'version "(\d+)')


def backup_root():
    return U().get("upgrade_backup_dir") or "/var/backups/minecraft-upgrades"


@cached(1800)
def _fill_index():
    return updates.get_json("https://fill.papermc.io/v3/projects/paper")


@cached(1800)
def _fill_version(v):
    return updates.get_json(f"https://fill.papermc.io/v3/projects/paper/versions/{v}")["version"]


def _stable(v):
    return not re.search(r"rc|pre|snapshot|alpha|beta", v, re.I)


def _vinfo(v):
    try:
        i = _fill_version(v)
        return dict(version=v, support=(i.get("support") or {}).get("status"), support_end=(i.get("support") or {}).get("end"),
                    java_min=((i.get("java") or {}).get("version") or {}).get("minimum"))
    except Exception:
        return dict(version=v, support=None, support_end=None, java_min=None)


def targets():
    mc, build = updates.paper_current()
    idx = _fill_index()
    vt = updates.vtuple
    allv = [v for grp in idx.get("versions", {}).values() for v in grp if _stable(v) and mc and vt(v) > vt(mc)]
    best = {}
    for v in sorted(allv, key=vt):
        best[vt(v)[:2]] = v
    chosen = sorted(best.values(), key=vt, reverse=True)[:6]
    return dict(current={**_vinfo(mc), "build": build} if mc else None, targets=[_vinfo(v) for v in chosen])


def _init_java():
    try:
        m = re.search(r'^INVOCATION="(\S+)', open(MC()["init_script"]).read(), re.M)
        return m.group(1) if m else "java"
    except OSError:
        return "java"


def _java_major(binary):
    r = run([binary, "-version"], sudo=False, timeout=20)
    m = JAVA_RE.search((r.err or "") + (r.out or ""))
    return int(m.group(1)) if m else None


def java_info(need):
    installed = []
    for b in sorted(glob.glob("/usr/lib/jvm/*/bin/java")):
        installed.append(dict(path=b, major=_java_major(b)))
    use = _init_java()
    use_path = shutil.which(use) if "/" not in use else use
    use_major = _java_major(use_path) if use_path else None
    out = dict(required=need, in_use=dict(path=use_path, major=use_major), installed=installed, ok=bool(need is None or (use_major and use_major >= need)),
               fix=None, package=None)
    if out["ok"]:
        return out
    alt = next((j for j in installed if j["major"] and j["major"] >= need), None)
    if alt:
        out.update(fix="use_installed", bin=alt["path"])
        return out
    pkg = f"temurin-{need}-jre"
    r = run(["apt-cache", "policy", pkg], sudo=False, timeout=30)
    if re.search(r"Candidate:\s*(?!\(none\))\S+", r.out or ""):
        out.update(fix="install", package=pkg)
    else:
        out.update(fix="manual")
    return out


def _release_or_none(latest, target, chans):
    if latest and latest.get("version_type") not in chans:
        try:
            lst = updates.get_json(f"https://api.modrinth.com/v2/project/{latest['project_id']}/version?loaders={json.dumps(LOADERS)}"
                                   f"&game_versions={json.dumps([target])}", timeout=20)
            return next((v for v in lst if v.get("version_type") in chans), None)
        except Exception:
            return None
    return latest


_gh_supports = updates.range_supports


def plugin_compat(target, current_mc):
    plugins = updates.scan_plugins()
    chans = U().get("plugin_channels") or ["release"]
    rows = []
    cur, upd, err = {}, {}, None
    if plugins:
        try:
            hashes = [p["sha512"] for p in plugins]
            cur = updates.get_json("https://api.modrinth.com/v2/version_files", {"hashes": hashes, "algorithm": "sha512"}, timeout=30)
            upd = updates.get_json("https://api.modrinth.com/v2/version_files/update",
                                   {"hashes": hashes, "algorithm": "sha512", "loaders": LOADERS, "game_versions": [target]}, timeout=30)
        except Exception as e:
            err = f"Modrinth: {type(e).__name__}: {e}"
    by_project = {}
    for p in plugins:
        c = cur.get(p["sha512"])
        if c:
            by_project[c["project_id"]] = p
    for p in plugins:
        h = p["sha512"]
        c = cur.get(h)
        src = (U().get("plugin_sources") or {}).get(p["name"] or "")
        row = dict(file=p["file"], name=p["name"] or p["file"], version=p["version"], api=p.get("api"), source=None, status="unknown",
                   latest=None, major=False, deps=[], note=None, default_action="keep")
        latest = _release_or_none(upd.get(h), target, chans)
        cur_ok = bool(c and target in (c.get("game_versions") or []))
        if src and src.get("jenkins"):
            row["source"] = "jenkins"
            try:
                jr = updates.jenkins_release(src, p["name"] or "")
                sup = _gh_supports(src["mc"], target) if src.get("mc") else None
                newer = updates.vkey(jr["version"]) > updates.vkey(p["version"] or "")
                row.update(latest=jr["version"], latest_type="dev", changelog=f"Dev build from {jr['date']} (CI server, no checksum from the vendor)",
                           file_name=jr["file_name"], url=jr["url"], project=src["jenkins"])
                if sup is False:
                    row["status"] = "no_compat"
                    row["note"] = f"The source does not list support for Minecraft {target}"
                elif newer:
                    row["status"] = "update" if sup else "update_unverified"
                    row["note"] = f"Dev build {jr['version']} from {jr['date']} (not stable, checksum only from this check's download)"
                else:
                    row["status"] = "ok_current"
            except Exception as e:
                row["note"] = f"CI server: {type(e).__name__}: {e}"[:160]
        elif c or latest:
            row["source"] = "modrinth"
            if c:
                row["project"] = f"https://modrinth.com/plugin/{c['project_id']}"
            if latest:
                pf = next((f for f in latest.get("files", []) if f.get("primary")), (latest.get("files") or [None])[0])
                same = any(f.get("hashes", {}).get("sha512") == h for f in latest.get("files", []))
                newer = updates.vtuple(latest["version_number"]) > updates.vtuple((c or {}).get("version_number") or p["version"] or "")
                row.update(latest=latest["version_number"], latest_id=latest["id"], latest_type=latest.get("version_type"),
                           changelog=(latest.get("changelog") or "")[:600], file_name=(pf or {}).get("filename"), url=(pf or {}).get("url"),
                           sha512=((pf or {}).get("hashes") or {}).get("sha512"), size=(pf or {}).get("size"),
                           _deps=latest.get("dependencies") or [])
                if pf and not same and newer:
                    row["status"] = "update"
                elif cur_ok or same:
                    row["status"] = "ok_current"
                else:
                    row["status"] = "no_compat"
            else:
                row["status"] = "ok_current" if cur_ok else "no_compat"
                if not cur_ok:
                    row["note"] = f"Modrinth has no version that supports Minecraft {target}"
        elif src and src.get("github"):
            row["source"] = "github"
            try:
                j = updates.github_release(src)
                a = updates._pick_asset(j.get("assets") or [], src.get("asset") or p["name"])
                tag = (j.get("tag_name") or "").lstrip("vV")
                sup = _gh_supports((j.get("name") or "") + " " + (j.get("body") or "")[:400], target)
                if src.get("mc"):
                    own = _gh_supports(src["mc"], target)
                    sup = own if own is not None else sup
                row["project"] = f"https://github.com/{src['github']}"
                if a:
                    dig = a.get("digest") or ""
                    row.update(latest=tag, latest_type="prerelease" if j.get("prerelease") else "release", changelog=(j.get("body") or "")[:600], file_name=a["name"], url=a["browser_download_url"],
                               size=a.get("size"), sha256=dig.split(":", 1)[1] if dig.startswith("sha256:") else None)
                newer = updates.vtuple(tag) > updates.vtuple(p["version"] or "")
                if sup and a and newer:
                    row["status"] = "update"
                elif sup:
                    row["status"] = "ok_current"
                elif sup is False:
                    row["status"] = "no_compat"
                    row["note"] = f"The latest version does not list support for Minecraft {target}"
                elif a and newer:
                    row["status"] = "update_unverified"
                    row["note"] = f"Newer version {tag.lstrip('vV')} exists{' (pre-release)' if j.get('prerelease') else ''}; the release lists no supported Minecraft versions"
                else:
                    row["note"] = f"The release lists no supported Minecraft versions (latest version: {tag})"
            except Exception as e:
                row["note"] = f"GitHub: {type(e).__name__}: {e}"[:160]
        else:
            row["note"] = "Unknown source (not on Modrinth): compatibility cannot be checked automatically"
        if p.get("api") and re.match(r"\d", p["api"]) and row["status"] == "unknown":
            row["note"] = (row["note"] or "") + f" (plugin.yml api-version {p['api']})"
        if row["status"] in ("update", "update_unverified"):
            a, b = updates.vtuple(p["version"] or ""), updates.vtuple(row["latest"] or "")
            row["major"] = bool(a and b and a[0] != b[0])
        if row["status"] == "no_compat" and src and src.get("mc") and _gh_supports(src["mc"], target):
            row["status"] = "declared"
            row["note"] = f"Not released for {target} on Modrinth; the project page claims support (set in the configuration), but this version is not explicitly tested for it"
        row["default_action"] = {"update": "update", "no_compat": "disable"}.get(row["status"], "keep")
        if row.get("latest_type") == "dev" and row["default_action"] == "update":
            row["default_action"] = "keep"
        row["_cur_id"] = (c or {}).get("id")
        rows.append(row)
    _resolve_deps(rows, by_project, cur)
    for r in rows:
        r.pop("_deps", None)
    return rows, err


def _resolve_deps(rows, by_project, cur):
    ids = {d["project_id"] for r in rows for d in r.get("_deps", []) if d.get("project_id") and d.get("dependency_type") == "required"}
    names = {}
    if ids:
        try:
            for pr in updates.get_json(f"https://api.modrinth.com/v2/projects?ids={json.dumps(sorted(ids))}"):
                names[pr["id"]] = pr["title"]
        except Exception:
            pass
    planned = {r["file"]: r for r in rows}
    for r in rows:
        if r["default_action"] != "update":
            continue
        for d in r.get("_deps", []):
            if d.get("dependency_type") != "required" or not d.get("project_id"):
                continue
            other = by_project.get(d["project_id"])
            item = dict(name=names.get(d["project_id"], d["project_id"]), state="ok")
            if not other:
                item["state"] = "missing"
            else:
                o = planned.get(other["file"])
                item["name"] = other["name"] or item["name"]
                vid = d.get("version_id")
                if o and r["major"] and o["status"] == "update" and o["major"]:
                    item["state"] = "together"
                elif vid and o:
                    installed_ok = o.get("_cur_id") == vid
                    planned_ok = o["default_action"] == "update" and o.get("latest_id") == vid
                    if not (installed_ok or planned_ok):
                        item["state"] = "wrong_version"
                    elif planned_ok and not installed_ok:
                        item["state"] = "together"
            r["deps"].append(item)


_java_need_cache = {}


def _jar_java_need(row):
    import struct
    import zipfile
    key = row.get("sha512") or row.get("sha256") or row["url"]
    if key in _java_need_cache:
        need, h = _java_need_cache[key]
        if h and not row.get("sha512") and not row.get("sha256"):
            row["sha256"] = h
        return need
    import io
    raw = updates._download(row["url"], row.get("sha512"), row.get("sha256"))
    if not row.get("sha512") and not row.get("sha256"):
        import hashlib
        row["sha256"] = hashlib.sha256(raw).hexdigest()
    mx = 0
    with zipfile.ZipFile(io.BytesIO(raw)) as z:
        for n in z.namelist():
            if n.endswith(".class") and not n.startswith("META-INF/versions"):
                mx = max(mx, struct.unpack(">H", z.read(n)[6:8])[0])
    need = mx - 44 if mx else 0
    _java_need_cache[key] = (need, row.get("sha256") if key == row["url"] else None)
    return need


def _annotate_java(rows, plan_java):
    for r in rows:
        if r["status"] in ("update", "update_unverified") and r.get("url"):
            try:
                need = _jar_java_need(r)
            except Exception:
                continue
            r["java_need"] = need
            if plan_java and need > plan_java:
                r["status"] = "needs_java"
                r["default_action"] = "keep"
                r["note"] = f"The new version {r['latest']} requires Java {need}, but the server runs Java {plan_java}"
    blocked = {r["name"] for r in rows if r["status"] == "needs_java"}
    for r in rows:
        if r["default_action"] == "update" and any(d["name"] in blocked for d in r["deps"]):
            r["status"] = "needs_java"
            r["default_action"] = "keep"
            r["note"] = "Postponed together with " + ", ".join(sorted(d["name"] for d in r["deps"] if d["name"] in blocked)) + " (needs its newer Java version)"


def check(target):
    mc, build = updates.paper_current()
    out = dict(target=target, current=dict(mc=mc, build=build), blockers=[], warnings=[], checked=int(time.time()))
    if not mc:
        out["blockers"].append("Current Paper version could not be determined")
        return out
    version_mode = updates.vtuple(target) != updates.vtuple(mc)
    out["mode"] = "version" if version_mode else "plugins"
    vi = _vinfo(target)
    cur_vi = _vinfo(mc)
    out["target_info"], out["current_info"] = vi, cur_vi
    if version_mode:
        if updates.vtuple(target) < updates.vtuple(mc):
            out["blockers"].append("Downgrading the Minecraft version is not supported (worlds cannot be converted back)")
            return out
        try:
            j = updates.get_json(f"https://fill.papermc.io/v3/projects/paper/versions/{target}/builds/latest")
            dl = j["downloads"]["server:default"]
            out["paper"] = dict(version=target, build=j["id"], channel=j.get("channel"), url=dl["url"], sha256=(dl.get("checksums") or {}).get("sha256"),
                                size=dl.get("size"), time=j.get("time"))
            if (j.get("channel") or "") != "STABLE":
                out["blockers"].append(f"Paper {target} only has a build on channel {j.get('channel')} (not STABLE)")
            if not out["paper"]["sha256"]:
                out["blockers"].append("The PaperMC API provides no checksum for the download")
        except Exception as e:
            out["blockers"].append(f"Paper build for {target} not available: {type(e).__name__}: {e}")
        if vi.get("support") and vi["support"] != "SUPPORTED":
            out["warnings"].append(f"According to PaperMC, Paper {target} is already {vi['support']} (no support, no security updates)")
        out["java"] = java_info(vi.get("java_min"))
        if not out["java"]["ok"]:
            f = out["java"]["fix"]
            if f == "manual":
                out["blockers"].append(f"Java {vi.get('java_min')} or newer is required and is neither installed nor available via apt")
            else:
                out["warnings"].append(f"Java {vi.get('java_min')} is required (running: {out['java']['in_use']['major']}): "
                                       + ("will be installed too" if f == "install" else "is installed and will be set for the server"))
    else:
        out["warnings"].append("Plugin update only: the Minecraft version stays the same")
    rows, err = plugin_compat(target, mc)
    j_ = out.get("java") or java_info(None)
    plan_java = (vi.get("java_min") if (version_mode and not j_.get("ok") and j_.get("fix") in ("install", "use_installed")) else (j_.get("in_use") or {}).get("major"))
    _annotate_java(rows, plan_java)
    out["plugins"] = rows
    if err:
        out["warnings"].append(err)
    n_bad = [r["name"] for r in rows if r["status"] == "no_compat"]
    n_unk = [r["name"] for r in rows if r["status"] == "unknown"]
    n_java = [f"{r['name']} {r['latest']} (Java {r.get('java_need')})" for r in rows if r["status"] == "needs_java"]
    if n_java:
        out["warnings"].append("New version requires newer Java than the server uses, so it is not in the plan: " + ", ".join(n_java))
    if n_bad:
        out["warnings"].append(f"No compatible version for Minecraft {target}: {', '.join(n_bad)}. These plugins are disabled by default")
    n_decl = [r["name"] for r in rows if r["status"] == "declared"]
    if n_decl:
        out["warnings"].append(f"Only the project page claims support for Minecraft {target} (not confirmed on Modrinth): {', '.join(n_decl)}. Check in the game after the start")
    if n_unk:
        out["warnings"].append(f"Compatibility cannot be checked: {', '.join(n_unk)}. Please check the plugin page")
    for r in rows:
        for d in r["deps"]:
            if d["state"] == "missing":
                out["blockers"].append(f"{r['name']} {r.get('latest')} needs {d['name']} (not installed)")
            elif d["state"] == "wrong_version":
                out["warnings"].append(f"{r['name']} {r.get('latest')} needs a specific version of {d['name']}")
    sizes = minecraft.world_sizes()
    est = sum(v or 0 for v in sizes.values()) + 2 * 1024 ** 3
    root = backup_root()
    probe = root if os.path.isdir(root) else os.path.dirname(root.rstrip("/")) or "/"
    free = shutil.disk_usage(probe).free
    out["disk"] = dict(free=free, need=est, path=root)
    if free < est * 1.1:
        out["blockers"].append(f"Not enough disk space for the backup in {root} ({free // 2**30} GiB free, about {int(est * 1.1) // 2**30} GiB needed)")
    pg = minecraft.ping()
    out["players"] = pg.get("players_online") if pg.get("online") else 0
    if out["players"]:
        out["warnings"].append(f"{out['players']} players online, they are warned before the restart and then disconnected")
    out["backup_estimate"] = est
    return out


def build_plan(chk, actions, opts):
    pid = datetime.now().strftime("%Y%m%d-%H%M%S")
    d = os.path.join(STATE_DIR, pid)
    items = []
    for r in chk["plugins"]:
        act = actions.get(r["file"], r["default_action"])
        if act not in ("keep", "update", "disable"):
            raise ValueError(f"Invalid action for {r['name']}")
        if act == "update" and not (r["status"] in ("update", "update_unverified") and r.get("url") and r.get("file_name")):
            raise ValueError(f"No update available for {r['name']}")
        items.append(dict(file=r["file"], name=r["name"], action=act, version=r["version"], new_version=r.get("latest"), new_file=r.get("file_name"),
                          url=r.get("url"), sha256=r.get("sha256"), sha512=r.get("sha512")))
    chosen = {i["file"]: i["action"] for i in items}
    for r in chk["plugins"]:
        if chosen.get(r["file"]) != "update":
            continue
        for dep in r["deps"]:
            if dep["state"] in ("together", "wrong_version"):
                other = next((x for x in chk["plugins"] if x["name"] == dep["name"]), None)
                if other and chosen.get(other["file"]) != "update":
                    raise ValueError(f"{r['name']} {r['latest']} needs the update of {dep['name']}, please update both together")
    java = None
    j = chk.get("java")
    if j and not j["ok"]:
        if j["fix"] == "install":
            if not opts.get("install_java"):
                raise ValueError(f"Java {j['required']} has to be installed, please enable the option")
            java = dict(install_package=j["package"], min=j["required"])
        elif j["fix"] == "use_installed":
            java = dict(bin=j["bin"], min=j["required"])
        else:
            raise ValueError("The required Java version is not available")
    paper = None
    if chk["mode"] == "version":
        paper = {k: chk["paper"][k] for k in ("version", "build", "url", "sha256")}
    plan = dict(
        id=pid, mode=chk["mode"], created=int(time.time()), mcdir=MC()["dir"], init=MC()["init_script"], port=MC()["port"], user=MC()["user"],
        backup_dir=os.path.join(backup_root(), pid), worlds=minecraft.world_dirs(),
        backup_worlds=True if chk["mode"] == "version" else bool(opts.get("backup_worlds")),
        backup_estimate=chk.get("backup_estimate", 0), paper=paper, java=java, plugins=items,
        countdown=int(U().get("countdown_seconds", 60)) if chk.get("players") else 0, start_timeout=int(U().get("start_timeout", 900)),
        keep_backups=int(U().get("keep_upgrade_backups", 2)), from_version=chk["current"]["mc"], from_build=chk["current"]["build"],
        to_version=chk["target"], state_file=os.path.join(d, "state.json"), lock_file=os.path.join(STATE_DIR, "upgrade.lock"))
    os.makedirs(d, mode=0o700, exist_ok=True)
    plan_path = os.path.join(d, "plan.json")
    with open(plan_path, "w") as f:
        json.dump(plan, f, indent=1)
    os.chmod(plan_path, 0o600)
    return plan, plan_path


def _history():
    return store.kv_get("mcupgrade:history", [])


def _hist_update(pid, **kw):
    h = _history()
    for e in h:
        if e["id"] == pid:
            e.update(kw)
    store.kv_set("mcupgrade:history", h)


def _running():
    return [j for j in jobs.JOBS.values() if j["state"] == "running" and j["title"].startswith(("Minecraft-Upgrade", "Minecraft-Rollback", "Paper-Update"))]


def _finish(pid):
    def cb(job):
        try:
            st = json.load(open(os.path.join(STATE_DIR, pid, "state.json")))
        except (OSError, ValueError):
            st = {}
        _hist_update(pid, status=st.get("status") or ("failed" if job["rc"] else "success"), finished=int(time.time()), stage=st.get("stage"),
                     warnings=st.get("warnings", []), error=st.get("error"))
        store.kv_set("upd:mc", {**(store.kv_get("upd:mc") or {}), "checked": 0})
    return cb


@bp.get("/targets")
def api_targets():
    try:
        return jsonify(targets())
    except Exception as e:
        return jsonify(error=f"PaperMC-API: {type(e).__name__}: {e}"), 502


@bp.post("/check")
@admin_only
def api_check():
    d = request.get_json(silent=True) or {}
    target = str(d.get("target") or "")
    mc, _ = updates.paper_current()
    if not re.fullmatch(r"\d+(?:\.\d+){1,3}", target) and target != "":
        return jsonify(error="Invalid target version"), 400
    try:
        chk = check(target or mc)
    except Exception as e:
        return jsonify(error=f"Check failed: {type(e).__name__}: {e}"), 502
    return jsonify(chk)


@bp.post("/start")
@admin_only
def api_start():
    d = request.get_json(silent=True) or {}
    if _running():
        return jsonify(error="An upgrade or rollback is already running"), 409
    if d.get("confirm") != "upgrade":
        return jsonify(error="Confirmation missing"), 400
    target = str(d.get("target") or "")
    if not re.fullmatch(r"\d+(?:\.\d+){1,3}", target):
        return jsonify(error="Invalid target version"), 400
    chk = check(target)
    if chk["blockers"]:
        return jsonify(error="Upgrade not possible: " + "; ".join(chk["blockers"])), 400
    if chk["mode"] == "plugins" and not any((d.get("actions") or {}).get(r["file"], r["default_action"]) == "update" for r in chk["plugins"]):
        return jsonify(error="No plugin updates selected"), 400
    try:
        plan, path = build_plan(chk, d.get("actions") or {}, d.get("options") or {})
    except ValueError as e:
        return jsonify(error=str(e)), 400
    store.kv_set("mcupgrade:history", ([dict(id=plan["id"], started=int(time.time()), mode=plan["mode"], from_version=plan["from_version"],
                                              from_build=plan["from_build"], to_version=plan["to_version"], status="running", backup_dir=plan["backup_dir"],
                                              plugins=[i["name"] for i in plan["plugins"] if i["action"] != "keep"], plan=path)] + _history())[:20])
    title = f"Minecraft-Upgrade {plan['from_version']} → {plan['to_version']}" if plan["mode"] == "version" else "Minecraft-Upgrade: Plugins"
    auth.audit("mcupgrade.start", f"{plan['from_version']} -> {plan['to_version']} ({plan['id']}), Plugins: " + ", ".join(i["name"] + ":" + i["action"] for i in plan["plugins"] if i["action"] != "keep"))
    jid = jobs.start(title, [sys.executable, os.path.join(BASE_DIR, "tools", "mc_upgrade.py"), "run", path], timeout=6 * 3600, on_done=_finish(plan["id"]))
    _hist_update(plan["id"], job=jid)
    return jsonify(job=jid, id=plan["id"])


@bp.get("/state")
def api_state():
    h = _history()
    for e in h:
        e["backup_exists"] = os.path.isdir(e.get("backup_dir", "")) and os.path.isfile(os.path.join(e["backup_dir"], "config.tar.gz"))
        try:
            e["backup_size"] = sum(os.path.getsize(os.path.join(e["backup_dir"], f)) for f in os.listdir(e["backup_dir"])) if e["backup_exists"] else None
        except OSError:
            e["backup_size"] = None
    run_ = _running()
    return jsonify(history=h, running=run_[0]["id"] if run_ else None, backup_root=backup_root())


def delete_backup(entry, root=None):
    root = os.path.realpath(root or backup_root())
    path = entry.get("backup_dir") or ""
    if not path or os.path.islink(path) or os.path.realpath(os.path.dirname(path.rstrip("/"))) != root or os.path.basename(path.rstrip("/")) in ("", ".", ".."):
        raise ValueError("Backup directory is not inside the upgrade backup folder")
    if not (os.path.isdir(path) and os.path.isfile(os.path.join(path, "config.tar.gz")) and os.path.isfile(os.path.join(path, "meta.json"))):
        raise ValueError("There is no backup left for this upgrade")
    size = sum(os.path.getsize(os.path.join(path, f)) for f in os.listdir(path) if os.path.isfile(os.path.join(path, f)))
    shutil.rmtree(path)
    return size


@bp.post("/backup/delete")
@admin_only
def api_backup_delete():
    d = request.get_json(silent=True) or {}
    if _running():
        return jsonify(error="An upgrade or rollback is running, backups stay untouched meanwhile"), 409
    if str(d.get("confirm", "")).strip().lower() != "delete":
        return jsonify(error="Confirmation missing"), 400
    e = next((x for x in _history() if x["id"] == d.get("id")), None)
    if not e:
        return jsonify(error="Unknown upgrade"), 404
    if e.get("status") == "running":
        return jsonify(error="This upgrade is still running"), 409
    try:
        size = delete_backup(e)
    except ValueError as ex:
        return jsonify(error=str(ex)), 404
    except OSError as ex:
        return jsonify(error=f"Delete failed: {ex}"), 500
    auth.audit("mcupgrade.backup_delete", f"{e['id']} ({e.get('from_version')} -> {e.get('to_version')}), {size // 2**20} MiB freed")
    return jsonify(ok=True, freed=size)


@bp.post("/rollback")
@admin_only
def api_rollback():
    d = request.get_json(silent=True) or {}
    if _running():
        return jsonify(error="An upgrade or rollback is already running"), 409
    if str(d.get("confirm", "")).strip().lower() != "rollback":
        return jsonify(error="Confirmation missing"), 400
    e = next((x for x in _history() if x["id"] == d.get("id")), None)
    if not e or not os.path.isfile(os.path.join(e.get("backup_dir", ""), "config.tar.gz")) or not os.path.isfile(e.get("plan", "")):
        return jsonify(error="There is no backup left for this upgrade"), 404
    auth.audit("mcupgrade.rollback", e["id"])
    jid = jobs.start(f"Minecraft rollback to {e['from_version']} (state before upgrade {e['id']})",
                     [sys.executable, os.path.join(BASE_DIR, "tools", "mc_upgrade.py"), "rollback", e["plan"]], timeout=6 * 3600, on_done=_finish(e["id"]))
    return jsonify(job=jid)
