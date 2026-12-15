import json
import os
import re
import sys
import time
from datetime import datetime, timezone

from flask import Blueprint, jsonify, request

from .. import auth
from ..auth import admin_only
from ..config import BASE_DIR, CFG
from ..util import cached, human_bytes, run
from . import jobs

bp = Blueprint("docker", __name__, url_prefix="/api/docker")
NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.\-]*$")
SECRET_RE = re.compile(r"(PASS|SECRET|TOKEN|KEY|AUTH|CREDENTIAL|PRIVATE|SALT|DSN|URL)", re.I)


def _ts(s):
    if not s or s.startswith("0001"):
        return None
    try:
        s = re.sub(r"(\.\d{6})\d*", r"\1", s).replace("Z", "+00:00")
        return datetime.fromisoformat(s).timestamp()
    except ValueError:
        return None


def _json_lines(text):
    out = []
    for l in text.splitlines():
        try:
            out.append(json.loads(l))
        except ValueError:
            pass
    return out


@cached(8)
def inspect_all():
    r = run(["docker", "ps", "-a", "-q", "--no-trunc"], timeout=15)
    ids = r.out.split()
    if not r.ok:
        raise RuntimeError(r.text or "Docker not reachable")
    if not ids:
        return []
    r = run(["docker", "inspect"] + ids, timeout=40)
    try:
        data = json.loads(r.out)
    except ValueError:
        raise RuntimeError("docker inspect returned no valid output")
    res = []
    for c in data:
        st, cfg, hc = c["State"], c["Config"], c["HostConfig"]
        health = (st.get("Health") or {}).get("Status")
        ports = []
        for cport, binds in (c["NetworkSettings"].get("Ports") or {}).items():
            cp, proto = cport.split("/")
            if binds:
                for b in binds:
                    ports.append(dict(proto=proto, host_ip=b["HostIp"], host_port=int(b["HostPort"]), container_port=int(cp)))
            else:
                ports.append(dict(proto=proto, host_ip=None, host_port=None, container_port=int(cp)))
        labels = cfg.get("Labels") or {}
        res.append(dict(
            id=c["Id"][:12], name=c["Name"].lstrip("/"), image=cfg["Image"], image_id=c.get("Image"), state=st["Status"], running=st["Running"],
            health=health, exit_code=st.get("ExitCode"), oom=st.get("OOMKilled"), restarting=st.get("Restarting"),
            started=_ts(st.get("StartedAt")), finished=_ts(st.get("FinishedAt")), created=_ts(c["Created"]),
            restart_count=c.get("RestartCount", 0), restart_policy=(hc.get("RestartPolicy") or {}).get("Name"),
            ports=ports, networks=list((c["NetworkSettings"].get("Networks") or {}).keys()),
            compose=labels.get("com.docker.compose.project"), compose_dir=labels.get("com.docker.compose.project.working_dir"),
            compose_service=labels.get("com.docker.compose.service"),
            mounts=[dict(type=m["Type"], src=m.get("Source"), dst=m["Destination"], rw=m.get("RW")) for m in c.get("Mounts", [])],
            env=[_mask(e) for e in cfg.get("Env") or []], cmd=" ".join((cfg.get("Entrypoint") or []) + (cfg.get("Cmd") or [])),
            mem_limit=hc.get("Memory") or None, privileged=hc.get("Privileged"), net_mode=hc.get("NetworkMode"),
            health_log=[h.get("Output", "")[-200:] for h in ((st.get("Health") or {}).get("Log") or [])[-2:]],
        ))
    return sorted(res, key=lambda x: x["name"])


def _mask(e):
    k, _, v = e.partition("=")
    return f"{k}=••••••" if SECRET_RE.search(k) and v else e


@cached(10)
def stats():
    r = run(["docker", "stats", "--no-stream", "--format", "{{json .}}"], timeout=40)
    out = {}
    for s in _json_lines(r.out):
        def pct(x):
            try:
                return float(x.strip("%"))
            except ValueError:
                return 0.0
        mem = s.get("MemUsage", "").split("/")[0].strip()
        out[s["Name"]] = dict(cpu=pct(s.get("CPUPerc", "0")), mem_pct=pct(s.get("MemPerc", "0")), mem=_parse_size(mem),
                              pids=s.get("PIDs"), net=s.get("NetIO"), block=s.get("BlockIO"))
    return out


def _parse_size(s):
    m = re.match(r"([\d.]+)\s*([KMGT]?i?B)", s)
    if not m:
        return None
    mult = {"B": 1, "KiB": 1024, "MiB": 1024 ** 2, "GiB": 1024 ** 3, "TiB": 1024 ** 4, "KB": 1000, "MB": 1000 ** 2, "GB": 1000 ** 3}
    return int(float(m.group(1)) * mult.get(m.group(2), 1))


def published_ports():
    out = []
    try:
        for c in inspect_all():
            if c["running"]:
                for p in c["ports"]:
                    if p["host_port"]:
                        out.append({**p, "container": c["name"]})
    except Exception:
        pass
    return out


@bp.get("/containers")
def api_containers():
    try:
        cs = inspect_all()
    except RuntimeError as e:
        return jsonify(error=str(e)), 500
    st = stats()
    from . import firewall
    expo = {}
    try:
        expo = firewall.docker_exposure()
    except Exception:
        pass
    from . import updates
    rb_all = rollback_info()
    out = []
    for c in cs:
        c = dict(c)
        c["stats"] = st.get(c["name"])
        c["update"] = updates.docker_info(c)
        mode, why = update_mode(c, c["update"])
        c["update_mode"], c["update_blocked"] = mode, why
        rb = rb_all.get(c["name"])
        c["rollback"] = dict(rb, image_id=rb["image_id"][7:19]) if rb and rb["available"] and rb["image_id"] != c["image_id"] and not c["compose"] else None
        c["env_count"] = len(c.pop("env", None) or [])
        c["ports"] = [dict(p, exposure=expo.get((p["proto"], p["host_port"]), None) if p["host_port"] else None) for p in c["ports"]]
        out.append(c)
    cs = out
    from .. import store
    dk = store.kv_get("upd:docker") or {}
    return jsonify(containers=cs, summary=dict(
        updates=sum(1 for c in cs if (c.get("update") or {}).get("status") == "update"), updates_checked=dk.get("checked"),
        total=len(cs), running=sum(1 for c in cs if c["running"]),
        unhealthy=sum(1 for c in cs if c["health"] == "unhealthy"), stopped=sum(1 for c in cs if not c["running"])))


@bp.get("/containers/<name>")
@admin_only
def api_container(name):
    c = next((x for x in inspect_all() if x["name"] == name), None)
    if not c:
        return jsonify(error="Container not found"), 404
    return jsonify(c)


@bp.post("/containers/<name>/<action>")
@admin_only
def api_action(name, action):
    if not NAME_RE.match(name) or name not in [c["name"] for c in inspect_all()]:
        return jsonify(error="Container not found"), 404
    if action not in ("start", "stop", "restart", "pause", "unpause", "kill", "rm"):
        return jsonify(error="Unknown action"), 400
    args = ["docker", action] + (["-t", "30"] if action in ("stop", "restart") else []) + [name]
    r = run(args, timeout=90)
    inspect_all.clear()
    stats.clear()
    auth.audit(f"docker.{action}", name, r.ok)
    return jsonify(ok=r.ok, output=r.text), (200 if r.ok else 500)


def repo_of(image):
    name = (image or "").split("@", 1)[0]
    if ":" in name.rsplit("/", 1)[-1]:
        name = name.rsplit(":", 1)[0]
    for pre in ("docker.io/", "registry-1.docker.io/", "index.docker.io/"):
        if name.startswith(pre):
            name = name[len(pre):]
    return name[len("library/"):] if name.startswith("library/") else name


def update_mode(c, info=None):
    skip = {str(x).lower() for x in (CFG["updates"].get("docker_no_update") or [])}
    if repo_of(c["image"]).lower() in skip:
        return None, "Excluded from automatic updates (setting updates.docker_no_update)"
    if info and info.get("status") == "local":
        return None, "Locally built image without a registry, no pull possible"
    if c["image"].startswith("sha256:") or "@" in c["image"]:
        return None, "Image is pinned by ID or digest"
    if c["compose"]:
        if c["compose_dir"] and os.path.isdir(c["compose_dir"]):
            return "compose", ""
        return None, "Compose project directory not found"
    return "recreate", ""


UPDATE_BACKUPS = "/var/backups/docker-updates"


@cached(20)
def _local_image_ids():
    r = run(["docker", "images", "-aq", "--no-trunc"], timeout=20)
    return set(r.out.split()) if r.ok else set()


def rollback_info():
    max_age = float(CFG["updates"].get("rollback_days", 14)) * 86400
    out = {}
    try:
        names = os.listdir(UPDATE_BACKUPS)
    except OSError:
        return out
    have = _local_image_ids()
    for n in names:
        d = os.path.join(UPDATE_BACKUPS, n)
        try:
            files = sorted(f for f in os.listdir(d) if f.endswith(".json"))
            if not files:
                continue
            with open(os.path.join(d, files[-1])) as f:
                b = json.load(f)
            ts = os.path.getmtime(os.path.join(d, files[-1]))
        except (OSError, ValueError):
            continue
        if b.get("image_id"):
            out[n] = dict(image_id=b["image_id"], ref=b.get("ref") or "", ts=ts,
                          available=b["image_id"] in have and time.time() - ts <= max_age)
    return out


def _invalidate_docker_check(job):
    from .. import store
    inspect_all.clear()
    st = store.kv_get("upd:docker")
    if st:
        store.kv_set("upd:docker", {**st, "checked": 0})


@bp.post("/containers/<name>/update")
@admin_only
def api_update(name):
    from . import updates
    c = next((x for x in inspect_all() if x["name"] == name), None)
    if not c:
        return jsonify(error="Container not found"), 404
    info = updates.docker_info(c)
    mode, why = update_mode(c, info)
    if not mode:
        return jsonify(error=why), 400
    allow_major = bool((request.get_json(silent=True) or {}).get("allow_major"))
    guard = (info or {}).get("guard") or {}
    if guard.get("major_jump") and not allow_major:
        return jsonify(error=f"Major version jump Node {guard['local']} → {guard['remote']}: please confirm explicitly (update with 'Allow major version')."), 400
    title = f"Docker-Update: {name}"
    if any(j["state"] == "running" and j["title"] == title for j in jobs.JOBS.values()):
        return jsonify(error="An update is already running for this container"), 409
    auth.audit("docker.update", f"{name} ({mode})" + (", major version allowed" if allow_major and guard.get("major_jump") else ""))
    if mode == "compose":
        cmd = f'docker compose --project-directory "{c["compose_dir"]}" pull {c["compose_service"]} && ' \
              f'docker compose --project-directory "{c["compose_dir"]}" up -d {c["compose_service"]}'
        jid = jobs.start(title, ["bash", "-c", cmd], timeout=1200, on_done=_invalidate_docker_check)
    else:
        jid = jobs.start(title, [sys.executable, os.path.join(BASE_DIR, "tools", "docker_recreate.py"), "update", name] + (["--allow-major"] if allow_major else []),
                         timeout=2400, on_done=_invalidate_docker_check)
    return jsonify(job=jid)


@bp.post("/containers/<name>/rollback")
@admin_only
def api_rollback(name):
    c = next((x for x in inspect_all() if x["name"] == name), None)
    if not c:
        return jsonify(error="Container not found"), 404
    rb = rollback_info().get(name)
    if c["compose"]:
        return jsonify(error="Compose containers are rolled back through the Compose project"), 400
    if not rb or not rb["available"]:
        return jsonify(error="No rollback possible: backup or old image is missing"), 400
    if rb["image_id"] == c["image_id"]:
        return jsonify(error="The container already uses the saved state"), 400
    title = f"Docker-Rollback: {name}"
    if any(j["state"] == "running" and j["title"] in (title, f"Docker-Update: {name}") for j in jobs.JOBS.values()):
        return jsonify(error="An update or rollback is already running for this container"), 409
    auth.audit("docker.rollback", f"{name} -> {rb['image_id'][7:19]}")
    jid = jobs.start(title, [sys.executable, os.path.join(BASE_DIR, "tools", "docker_recreate.py"), "rollback", name],
                     timeout=1200, on_done=_invalidate_docker_check)
    return jsonify(job=jid)


@bp.get("/images")
def api_images():
    r = run(["docker", "images", "--format", "{{json .}}", "--no-trunc=false"], timeout=20)
    used = {c["image"] for c in inspect_all()}
    cur = {c["name"]: c["image_id"] for c in inspect_all()}
    rb = {n: b for n, b in rollback_info().items() if b["available"] and cur.get(n) and cur[n] != b["image_id"]}
    imgs = []
    for i in _json_lines(r.out):
        ref = f"{i['Repository']}:{i['Tag']}" if i["Tag"] != "<none>" else i["Repository"]
        imgs.append(dict(id=i["ID"], repo=i["Repository"], tag=i["Tag"], size=i["Size"], created=i.get("CreatedSince"),
                         dangling=i["Repository"] == "<none>", in_use=ref in used or i["Repository"] in used,
                         rollback_for=sorted(n for n, b in rb.items() if b["image_id"][7:19] == i["ID"][:12])))
    return jsonify(images=imgs)


@bp.get("/system")
def api_system():
    df = run(["docker", "system", "df", "--format", "{{json .}}"], timeout=30)
    vols = run(["docker", "volume", "ls", "--format", "{{json .}}"], timeout=15)
    nets = run(["docker", "network", "ls", "--format", "{{json .}}"], timeout=15)
    ver = run(["docker", "version", "--format", "{{.Server.Version}}"], timeout=10)
    return jsonify(df=_json_lines(df.out), volumes=_json_lines(vols.out), networks=_json_lines(nets.out),
                   version=ver.out.strip())


@bp.post("/prune")
@admin_only
def api_prune():
    body = request.get_json(silent=True) or {}
    what = body.get("what")
    cmds = {"images": ["docker", "image", "prune", "-f"], "builder": ["docker", "builder", "prune", "-f"]}
    if what not in cmds:
        return jsonify(error="Only 'images' (dangling) or 'builder' allowed"), 400
    if what == "images" and not body.get("force_rollback"):
        cur = {c["name"]: c["image_id"] for c in inspect_all()}
        have = {i["ID"] for i in _json_lines(run(["docker", "images", "--filter", "dangling=true", "--format", "{{json .}}"], timeout=20).out)}
        hit = sorted(n for n, b in rollback_info().items() if b["available"] and cur.get(n) != b["image_id"] and b["image_id"][7:19] in {h[:12] for h in have})
        if hit:
            return jsonify(error="This would delete the rollback images of " + ", ".join(hit) + ".", rollback_for=hit), 409
    auth.audit("docker.prune", what)
    return jsonify(job=jobs.start(f"Docker prune:  {what}", cmds[what], timeout=600))


def checks():
    res = []
    try:
        cs = inspect_all()
    except RuntimeError as e:
        return [dict(id="docker.daemon", group="Docker", name="Docker-Daemon", status="crit", message=str(e)[:200])]
    now = time.time()
    for c in cs:
        cid = f"docker.{c['name']}"
        if c["restarting"]:
            st, msg = "crit", "restarting constantly"
        elif c["running"] and c["health"] == "unhealthy":
            st, msg = "crit", "Healthcheck failed"
        elif c["running"] and c["state"] == "paused":
            st, msg = "warn", "pausiert"
        elif c["running"]:
            st, msg = "ok", "running" + (", healthy" if c["health"] == "healthy" else "")
            if c["restart_count"] > 5 and c["started"] and now - c["started"] < 3600:
                st, msg = "warn", f"{c['restart_count']} restarts, last less than 1 h ago"
        else:
            recent = c["finished"] and now - c["finished"] < 7 * 86400
            if c["exit_code"] not in (0, None) and recent:
                st, msg = "crit", f"crashed (exit {c['exit_code']})" + (", OOM" if c["oom"] else "")
            elif c["restart_policy"] in ("always", "unless-stopped") and recent:
                st, msg = "warn", "stopped although the restart policy is active"
            else:
                st, msg = "info", "gestoppt"
        res.append(dict(id=cid, group="Docker", name=c["name"], status=st, message=msg))
    return res
