#!/usr/bin/env python3
"""Update a container that has no Compose project to the latest image of its tag. Runs as a job of the Server Manager
or standalone, and needs access to /var/run/docker.sock.

    docker_recreate.py update   NAME [--no-pull]     pull the image and recreate the container with the same settings
    docker_recreate.py rollback NAME                 go back to the state before the last update (backup in /var/backups/docker-updates)

The update saves the container settings, pulls the image, creates the new container under a temporary name, stops and
renames the old one, starts the new one and waits until it is stable or healthy. If any step after the stop fails the old
container is restored. Only after a successful check the old container is removed; volumes and bind mounts are never touched.
Settings that came from the old image (environment, command, labels, healthcheck) are not carried over, so the new image's
defaults apply; your own values are kept.
"""
import argparse
import http.client
import json
import os
import re
import socket
import subprocess
import sys
import time
from urllib.parse import quote

SOCK = "/var/run/docker.sock"
BACKUP_DIR = "/var/backups/docker-updates"
KEEP_BACKUPS = 5
ANON_VOL = re.compile(r"^[0-9a-f]{64}$")


def say(msg):
    print(msg, flush=True)


def die(msg, code=1):
    say("ERROR: " + msg)
    sys.exit(code)


class _Conn(http.client.HTTPConnection):
    def __init__(self):
        super().__init__("localhost", timeout=120)

    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(self.timeout)
        self.sock.connect(SOCK)


def api(method, path, body=None, ok=(200, 201, 204)):
    c = _Conn()
    try:
        data = json.dumps(body).encode() if body is not None else None
        c.request(method, path, body=data, headers={"Content-Type": "application/json"} if data else {})
        r = c.getresponse()
        raw = r.read()
    finally:
        c.close()
    try:
        out = json.loads(raw) if raw else None
    except ValueError:
        out = raw.decode("utf-8", "replace")
    if r.status not in ok:
        msg = out.get("message") if isinstance(out, dict) else out
        raise RuntimeError(f"{method} {path.split('?')[0]} -> HTTP {r.status}: {msg}")
    return out


def inspect_container(ref):
    return api("GET", f"/containers/{quote(ref, safe='')}/json")


def inspect_image(ref):
    return api("GET", f"/images/{quote(ref, safe='/:@')}/json")


def build_create(ci, old_img, image_ref):
    cfg, hc = ci["Config"], dict(ci["HostConfig"])
    img = (old_img or {}).get("Config") or {}

    new_cfg = {"Image": image_ref}
    img_env = set(img.get("Env") or [])
    env = [e for e in (cfg.get("Env") or []) if e not in img_env]
    if env:
        new_cfg["Env"] = env
    for key in ("Entrypoint", "Cmd", "User", "WorkingDir", "StopSignal"):
        if cfg.get(key) not in (None, "", []) and cfg.get(key) != img.get(key):
            new_cfg[key] = cfg[key]
    if cfg.get("Entrypoint") != img.get("Entrypoint") and "Cmd" not in new_cfg and cfg.get("Cmd"):
        new_cfg["Cmd"] = cfg["Cmd"]
    labels = {k: v for k, v in (cfg.get("Labels") or {}).items() if (img.get("Labels") or {}).get(k) != v}
    if labels:
        new_cfg["Labels"] = labels
    if cfg.get("Healthcheck") and cfg.get("Healthcheck") != img.get("Healthcheck"):
        new_cfg["Healthcheck"] = cfg["Healthcheck"]
    for key in ("Domainname", "Tty", "OpenStdin", "StdinOnce", "AttachStdin", "AttachStdout", "AttachStderr", "StopTimeout"):
        if cfg.get(key) not in (None, "", False):
            new_cfg[key] = cfg[key]
    host = cfg.get("Hostname")
    if host and host != ci["Id"][:12]:
        new_cfg["Hostname"] = host
    pb = hc.get("PortBindings") or {}
    if pb:
        new_cfg["ExposedPorts"] = {p: {} for p in pb}

    binds = list(hc.get("Binds") or [])
    declared = {b.split(":")[1] if ":" in b else b for b in binds} | {m.get("Target") for m in (hc.get("Mounts") or [])}
    for m in ci.get("Mounts") or []:
        if m.get("Type") == "volume" and ANON_VOL.match(m.get("Name") or "") and m["Destination"] not in declared:
            binds.append(f"{m['Name']}:{m['Destination']}" + ("" if m.get("RW", True) else ":ro"))
    if binds:
        hc["Binds"] = binds
    body = dict(new_cfg, HostConfig=hc)

    nets = ci["NetworkSettings"].get("Networks") or {}
    mode = hc.get("NetworkMode") or "default"
    cid = ci["Id"]
    def endpoint(n):
        e = nets[n]
        out = {}
        al = [a for a in (e.get("Aliases") or []) if not (len(a) >= 12 and cid.startswith(a))]
        if al:
            out["Aliases"] = al
        if e.get("IPAMConfig"):
            out["IPAMConfig"] = e["IPAMConfig"]
        if e.get("Links"):
            out["Links"] = e["Links"]
        return out
    primary, extra = None, {}
    if mode not in ("host", "none") and not mode.startswith("container:"):
        names = list(nets)
        primary = mode if mode in nets else (names[0] if names else None)
        ep = endpoint(primary) if primary else {}
        if primary and primary != "bridge" and ep:
            body["NetworkingConfig"] = {"EndpointsConfig": {primary: ep}}
        extra = {n: endpoint(n) for n in names if n != primary}
    return body, primary, extra


def split_repo(ref):
    name = ref.split("@", 1)[0]
    last = name.rsplit("/", 1)[-1]
    if ":" in last:
        name = name.rsplit(":", 1)[0]
    return name[len("docker.io/"):] if name.startswith("docker.io/") else name


def backup_config(name, ci, img):
    d = os.path.join(BACKUP_DIR, name)
    os.makedirs(d, mode=0o700, exist_ok=True)
    os.chmod(BACKUP_DIR, 0o700)
    path = os.path.join(d, time.strftime("%Y%m%d-%H%M%S") + ".json")
    with open(path, "w") as f:
        json.dump(dict(container=ci, image=img, image_id=ci["Image"], ref=ci["Config"]["Image"]), f, indent=1)
    os.chmod(path, 0o600)
    files = sorted(x for x in os.listdir(d) if x.endswith(".json"))
    for old in files[:-KEEP_BACKUPS]:
        os.remove(os.path.join(d, old))
    return path


def latest_backup(name):
    d = os.path.join(BACKUP_DIR, name)
    files = sorted(x for x in os.listdir(d) if x.endswith(".json")) if os.path.isdir(d) else []
    if not files:
        die(f"No backup available for {name}")
    with open(os.path.join(d, files[-1])) as f:
        return os.path.join(d, files[-1]), json.load(f)


def other_dependents(ci):
    out = []
    for c in api("GET", "/containers/json?all=true"):
        mode = (c.get("HostConfig") or {}).get("NetworkMode") or ""
        if mode in (f"container:{ci['Id']}", f"container:{ci['Name'].lstrip('/')}"):
            out.append(c["Names"][0].lstrip("/"))
    return out


def wait_healthy(cid, had_health, seconds=180):
    end = time.time() + seconds
    stable = 0
    while time.time() < end:
        st = inspect_container(cid)["State"]
        if st.get("Restarting") or st.get("Status") in ("exited", "dead"):
            say(f"Container is {st.get('Status')} (exit code {st.get('ExitCode')}).")
            return False
        health = (st.get("Health") or {}).get("Status")
        if had_health or health:
            if health == "healthy":
                return True
            if health == "unhealthy":
                say("Healthcheck reports 'unhealthy'.")
                return False
        else:
            stable += 1
            if stable >= 4:
                return True
        time.sleep(5)
    say("Timed out waiting for the start.")
    return False


def remap_binds(body, pairs):
    mapping = dict(p.split("=", 1) for p in pairs or [])
    out, used = [], set()
    for b in body["HostConfig"].get("Binds") or []:
        src, _, rest = b.partition(":")
        if src in mapping:
            used.add(src)
            b = mapping[src] + ":" + rest
        out.append(b)
    missing = set(mapping) - used
    if missing:
        die("No bind or volume with this source found: " + ", ".join(sorted(missing)))
    body["HostConfig"]["Binds"] = out


def add_env_file(body, path):
    new = {}
    with open(path) as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            k, v = line.split("=", 1)
            new[k.strip()] = v.strip().strip('"').strip("'")
    if not new:
        die(f"No variables found in {path}")
    env = [e for e in body.get("Env", []) if e.split("=", 1)[0] not in new]
    body["Env"] = env + [f"{k}={v}" for k, v in new.items()]
    return sorted(new)


def swap(name, ci, body, primary, extra, was_running):
    stamp = time.strftime("%Y%m%d%H%M%S")
    tmp, old_name = f"{name}-new-{stamp}", f"{name}-alt-{stamp}"
    try:
        new = api("POST", f"/containers/create?name={quote(tmp)}", body)
    except RuntimeError as e:
        die(f"The new container could not be created, nothing was changed: {e}")
    nid = new["Id"]
    for w in new.get("Warnings") or []:
        say("Note: " + str(w))
    say("New container created (not started yet).")

    def restore(reason):
        say(f"Restoring the old container ({reason})...")
        try:
            api("POST", f"/containers/{nid}/stop?t=20", ok=(204, 304, 404))
            api("DELETE", f"/containers/{nid}?force=true", ok=(204, 404))
        except RuntimeError as e:
            say(f"Note: the new container was not removed cleanly: {e}")
        try:
            api("POST", f"/containers/{ci['Id']}/rename?name={quote(name)}", ok=(204,))
        except RuntimeError:
            pass
        if was_running:
            api("POST", f"/containers/{ci['Id']}/start", ok=(204, 304))
        say("Old container is running again." if was_running else "Old container restored (it was stopped).")

    try:
        if was_running:
            say("Stopping the old container...")
            api("POST", f"/containers/{ci['Id']}/stop?t=30", ok=(204, 304))
        api("POST", f"/containers/{ci['Id']}/rename?name={quote(old_name)}", ok=(204,))
        api("POST", f"/containers/{nid}/rename?name={quote(name)}", ok=(204,))
        for n, ep in extra.items():
            api("POST", f"/networks/{quote(n, safe='')}/connect", {"Container": nid, "EndpointConfig": ep}, ok=(200, 204))
        if was_running:
            say("Starting the new container...")
            api("POST", f"/containers/{nid}/start", ok=(204, 304))
            if not wait_healthy(nid, bool(body.get("Healthcheck") or ci["Config"].get("Healthcheck"))):
                try:
                    tail = api("GET", f"/containers/{nid}/logs?stdout=true&stderr=true&tail=15", ok=(200,))
                    if isinstance(tail, str):
                        say("Last log lines of the failed container:\n" + re.sub(r"[\x00-\x08\x0e-\x1f]", "", tail)[-1500:])
                except RuntimeError:
                    pass
                api("POST", f"/containers/{nid}/rename?name={quote(tmp)}", ok=(204,))
                restore("the new container is not stable")
                return False
        say("Removing the old container (volumes and directories are kept)...")
        api("DELETE", f"/containers/{ci['Id']}?v=false", ok=(204, 404))
        return True
    except Exception as e:
        say(f"Error while swapping: {e}")
        try:
            cur = inspect_container(nid)
            if cur["Name"].lstrip("/") == name:
                api("POST", f"/containers/{nid}/rename?name={quote(tmp)}", ok=(204,))
            restore("error")
        except Exception as e2:
            say(f"RESTORE FAILED: {e2}, please check manually (docker ps -a)")
            sys.exit(3)
        return False


SMOKE_JS = r"""
import { createRequire } from 'module';
import fs from 'fs';
const req = createRequire(process.cwd() + '/package.json');
let pkg = {};
try { pkg = JSON.parse(fs.readFileSync('package.json', 'utf8')); } catch { console.log(JSON.stringify({ nopkg: true })); process.exit(0); }
const res = {};
for (const d of Object.keys(pkg.dependencies || {})) {
  try { req(d); res[d] = 'ok'; }
  catch (e1) {
    try { await import(d); res[d] = 'ok'; }
    catch (e2) { res[d] = String((e2 && (e2.code || e2.message)) || e2).split('\n')[0].slice(0, 160); }
  }
}
console.log(JSON.stringify(res));
process.exit(0);
"""


def node_version(img):
    for e in (img.get("Config") or {}).get("Env") or []:
        if e.startswith("NODE_VERSION="):
            return e.split("=", 1)[1]
    return None


def smoke_test(image, ci):
    cmd = ["docker", "run", "--rm", "--network", "none", "--read-only", "--tmpfs", "/tmp", "--cap-drop", "ALL",
           "--security-opt", "no-new-privileges", "--memory", "512m", "--cpus", "1", "--entrypoint", "node",
           "-w", ci["Config"].get("WorkingDir") or "/app"]
    if ci["Config"].get("User"):
        cmd += ["--user", ci["Config"]["User"]]
    binds = 0
    for m in ci.get("Mounts") or []:
        if m.get("Type") == "bind":
            cmd += ["-v", f"{m['Source']}:{m['Destination']}:ro"]
            binds += 1
    if not binds:
        return {"nopkg": True}
    cmd += [image, "--input-type=module", "-e", SMOKE_JS]
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
    except subprocess.TimeoutExpired:
        return {"_error": "Timeout"}
    try:
        return json.loads((r.stdout.strip().splitlines() or ["{}"])[-1])
    except ValueError:
        return {"_error": (r.stderr or r.stdout).strip()[-200:] or f"Exit {r.returncode}"}


def node_checks(a, ci, old_img, new_img, name):
    old_v, new_v = node_version(old_img), node_version(new_img)
    if not (old_v or new_v):
        return
    say(f"Node check: {old_v or '?'} -> {new_v or '?'}")
    major = lambda v: (v or "0").split(".")[0]
    if old_v and new_v and major(old_v) != major(new_v):
        if not a.allow_major:
            die(f"Major version jump Node {major(old_v)} -> {major(new_v)}: update aborted, nothing was changed. "
                "Confirm the major version explicitly to continue.")
        say(f"Major version jump Node {major(old_v)} -> {major(new_v)} confirmed explicitly.")
    if a.skip_smoke:
        say("App check skipped.")
        return
    say("Checking the app dependencies with the old and the new image (throwaway container, no network, app directory read-only)...")
    old_r, new_r = smoke_test(ci["Image"], ci), smoke_test(new_img["Id"], ci)
    if old_r.get("nopkg") or new_r.get("nopkg"):
        say("No package.json in the app directory, so the dependency check is not possible; only the start and stability test applies.")
        return
    if "_error" in new_r:
        die(f"App check with the new image failed ({new_r['_error']}). Nothing was changed.")
    ok_old = {k for k, v in old_r.items() if v == "ok"}
    bad = {k: v for k, v in new_r.items() if v != "ok" and k in ok_old}
    both = [k for k, v in new_r.items() if v != "ok" and k not in ok_old]
    say(f"{sum(1 for v in new_r.values() if v == 'ok')} of {len(new_r)} dependencies load with the new image.")
    if both:
        say("Note: not loadable with the old image either (unchanged): " + ", ".join(sorted(both)))
    if bad:
        die("No longer loadable with the new image, but loadable with the old one: " + "; ".join(f"{k} ({v})" for k, v in sorted(bad.items()))
            + ". Update aborted, nothing was changed.")
    say("App check passed.")


def cmd_update(a):
    name = a.name
    try:
        ci = inspect_container(name)
    except RuntimeError as e:
        die(f"Container not found: {e}")
    labels = ci["Config"].get("Labels") or {}
    ref = ci["Config"]["Image"]
    if "com.docker.compose.project" in labels:
        die("Compose containers are updated through the Compose project.")
    if ref.startswith("sha256:") or "@" in ref:
        die(f"The image is pinned by ID or digest ({ref[:40]}), there is no tag to update.")
    if ci["HostConfig"].get("AutoRemove"):
        die("Containers with auto-remove are not replaced automatically.")
    dep = other_dependents(ci)
    if dep:
        die("These containers use this container's network and would lose their connection: " + ", ".join(dep))
    old_img = inspect_image(ci["Image"])
    if not (old_img.get("RepoDigests") or []) and not a.allow_local:
        die("Locally built image without a registry, no update possible.")
    was_running = bool(ci["State"]["Running"])
    say(f"Container {name}: Image {ref}, Status {ci['State']['Status']}")
    if a.dry_run:
        body, primary, extra = build_create(ci, old_img, ref)
        remap_binds(body, a.remap_bind)
        if a.env_file:
            add_env_file(body, a.env_file)
        shown = json.loads(json.dumps(body))
        shown["Env"] = [e.split("=", 1)[0] + "=…" for e in shown.get("Env", [])]
        say("Dry run, this is how the new container would be created (environment values hidden, nothing is changed):")
        say(json.dumps(dict(create=shown, primary_network=primary, weitere_netzwerke=extra), indent=1, ensure_ascii=False))
        return

    if not a.no_pull:
        say(f"Pulling {ref}...")
        r = subprocess.run(["docker", "pull", ref], capture_output=True, text=True, timeout=1500)
        say((r.stdout.strip().splitlines() or [""])[-1] if r.returncode == 0 else r.stdout.strip()[-600:] + r.stderr.strip()[-600:])
        if r.returncode != 0:
            die("The image could not be pulled, nothing was changed.")
    new_img = inspect_image(ref)
    if new_img["Id"] == ci["Image"] and not a.force:
        say("The container already runs the latest image. Nothing to do.")
        return
    say(f"New image:  {new_img['Id'][7:19]} (was {ci['Image'][7:19]})")
    node_checks(a, ci, old_img, new_img, name)
    path = backup_config(name, ci, old_img)
    say(f"Settings saved: {path}")
    body, primary, extra = build_create(ci, old_img, ref)
    remap_binds(body, a.remap_bind)
    if a.env_file:
        say("Setting environment variables from " + a.env_file + ": " + ", ".join(add_env_file(body, a.env_file)))
    if swap(name, ci, body, primary, extra, was_running):
        say(f"Update finished: {name} runs image {new_img['Id'][7:19]}." if was_running
            else f"Update finished: {name} was recreated with the new image (it was stopped and stays stopped).")
        say("To roll back: tools/docker_recreate.py rollback " + name)
        return
    die("Update failed, the old container was restored.", 2)


def cmd_rollback(a):
    name = a.name
    path, b = latest_backup(name)
    old_id = b["image_id"]
    try:
        inspect_image(old_id)
    except RuntimeError:
        die(f"The old image {old_id[7:19]} is no longer present locally (removed by prune, for example). Rollback not possible.")
    try:
        cur = inspect_container(name)
    except RuntimeError as e:
        die(f"Container not found: {e}")
    if cur["Image"] == old_id:
        say("The container already uses the old image. Nothing to do.")
        return
    say(f"Rolling back {name} to image {old_id[7:19]} (backup {os.path.basename(path)})...")
    ref = b.get("ref") or ""
    image_ref = old_id
    if ref and "@" not in ref and not ref.startswith("sha256:"):
        name_part = ref
        tag = "latest"
        if ":" in ref.rsplit("/", 1)[-1]:
            name_part, tag = ref.rsplit(":", 1)
        api("POST", f"/images/{quote(old_id, safe=':')}/tag?repo={quote(name_part, safe='/')}&tag={quote(tag)}", ok=(201,))
        say(f"Tag {ref} points to the old image again.")
        image_ref = ref
    body, primary, extra = build_create(b["container"], b["image"], image_ref)
    if swap(name, cur, body, primary, extra, bool(cur["State"]["Running"])):
        say("Rollback finished.")
        return
    die("Rollback failed, the current container was restored.", 2)


def main():
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    u = sub.add_parser("update")
    u.add_argument("name")
    u.add_argument("--no-pull", action="store_true", help="no docker pull (for testing only)")
    u.add_argument("--remap-bind", action="append", metavar="OLD=NEW",
                   help="replace the source of a bind or volume, for example app_data=/srv/docker/app/data (can be repeated)")
    u.add_argument("--env-file", metavar="PATH", help="add the variables from this .env file to the container")
    u.add_argument("--force", action="store_true", help="replace even if the image is unchanged (for example after changing --env-file or --remap-bind)")
    u.add_argument("--allow-major", action="store_true", help="Node: update even across a major version jump")
    u.add_argument("--skip-smoke", action="store_true", help="Node: skip the app dependency check")
    u.add_argument("--dry-run", action="store_true", help="only show how the new container would be created")
    u.add_argument("--allow-local", action="store_true", help="also allow images without a registry (for testing only)")
    r = sub.add_parser("rollback")
    r.add_argument("name")
    a = ap.parse_args()
    if not re.match(r"^[A-Za-z0-9][A-Za-z0-9_.\-]*$", a.name):
        die("Invalid container name")
    if not os.path.exists(SOCK):
        die("Docker socket not found")
    {"update": cmd_update, "rollback": cmd_rollback}[a.cmd](a)


if __name__ == "__main__":
    main()
