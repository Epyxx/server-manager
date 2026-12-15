#!/usr/bin/env python3
"""Minecraft version upgrade and major plugin updates with backup, start check and rollback.

Started by the Server Manager as a job, also runnable on its own. Everything comes from the plan file:

    mc_upgrade.py run      <plan.json>     perform the upgrade (rolls back automatically if the server does not start)
    mc_upgrade.py rollback <plan.json>     restore the state before the upgrade (worlds, plugins, config, jar, Java)

"run" checks the prerequisites, downloads with checksums, installs Java if needed, warns players, stops the server, makes a
verified backup of worlds and config, swaps Paper and plugins, starts the server, waits for "Done" in the log and evaluates
it. If the server does not start, everything is restored from the backup.
"""
import fcntl
import hashlib
import io
import json
import os
import pwd
import re
import shutil
import socket
import subprocess
import sys
import time
import urllib.request
import zipfile
from urllib.parse import urlparse

DL_HOSTS = ("fill-data.papermc.io", "cdn.modrinth.com", "github.com", "objects.githubusercontent.com",
            "release-assets.githubusercontent.com", "github-releases.githubusercontent.com", "ci.ender.zone")
WORLD_RE = re.compile(r"^[A-Za-z0-9_.\-]{1,64}$")
LOG_WARN = [re.compile(p) for p in (r"Could not load '", r"Error occurred while enabling", r"Disabling [A-Za-z]", r"UnsupportedClassVersionError",
                                    r"Unsupported (?:API|Java)", r"Ambiguous plugin name", r"Plugin .* requires")]


def say(msg):
    print(msg, flush=True)


class Fail(Exception):
    pass


def sh(argv, timeout=3600, check=True, **kw):
    r = subprocess.run([str(a) for a in argv], capture_output=True, text=True, timeout=timeout, **kw)
    if check and r.returncode != 0:
        raise Fail(f"{argv[0]} failed (exit {r.returncode}): {(r.stderr or r.stdout).strip()[-300:]}")
    return r


def server_running(p):
    r = subprocess.run(["pgrep", "-f", "java .*paper.jar"], capture_output=True, text=True)
    for pid in r.stdout.split():
        try:
            if os.path.realpath(f"/proc/{pid}/cwd") == os.path.realpath(p["mcdir"]):
                return True
        except OSError:
            pass
    return False


def port_open(port):
    try:
        socket.create_connection(("127.0.0.1", port), timeout=3).close()
        return True
    except OSError:
        return False


def init(p, action, *args):
    r = subprocess.run([p["init"], action, *args], capture_output=True, text=True, timeout=180)
    if r.stdout.strip():
        say("   " + r.stdout.strip().replace("\n", "\n   ")[-500:])
    return r.returncode == 0


def wait_for(cond, seconds, step=3):
    end = time.time() + seconds
    while time.time() < end:
        if cond():
            return True
        time.sleep(step)
    return cond()


def chown(path, user):
    try:
        pw = pwd.getpwnam(user)
        os.chown(path, pw.pw_uid, pw.pw_gid)
    except (KeyError, PermissionError):
        pass


def write_state(p, **kw):
    st = {}
    try:
        st = json.load(open(p["state_file"]))
    except (OSError, ValueError):
        pass
    st.update(kw)
    st["updated"] = int(time.time())
    tmp = p["state_file"] + ".tmp"
    with open(tmp, "w") as f:
        json.dump(st, f, indent=1)
    os.replace(tmp, p["state_file"])


def download(url, dest, sha256=None, sha512=None):
    u = urlparse(url)
    if u.scheme != "https" or u.hostname not in DL_HOSTS:
        raise Fail(f"Download address not allowed: {u.hostname}")
    req = urllib.request.Request(url, headers={"User-Agent": "ServerManager-Upgrade/1.0", "Accept": "*/*"})
    h256, h512, size = hashlib.sha256(), hashlib.sha512(), 0
    with urllib.request.urlopen(req, timeout=90) as r, open(dest, "wb") as out:
        if urlparse(r.geturl()).hostname not in DL_HOSTS:
            raise Fail("Redirect to a host that is not allowed")
        while True:
            chunk = r.read(1 << 20)
            if not chunk:
                break
            size += len(chunk)
            if size > 200 * 1024 * 1024:
                raise Fail("File larger than 200 MB")
            h256.update(chunk)
            h512.update(chunk)
            out.write(chunk)
    if sha256 and h256.hexdigest() != sha256.lower():
        os.remove(dest)
        raise Fail(f"SHA-256 mismatch ({os.path.basename(dest)})")
    if sha512 and h512.hexdigest() != sha512.lower():
        os.remove(dest)
        raise Fail(f"SHA-512 mismatch ({os.path.basename(dest)})")
    try:
        with zipfile.ZipFile(dest) as z:
            z.namelist()
    except zipfile.BadZipFile:
        os.remove(dest)
        raise Fail(f"{os.path.basename(dest)} is not a valid Java archive")
    return size


def plugin_name(jar):
    import yaml
    with zipfile.ZipFile(jar) as z:
        for pn in ("paper-plugin.yml", "plugin.yml"):
            if pn in z.namelist():
                return str((yaml.safe_load(z.read(pn).decode("utf-8", "replace")) or {}).get("name"))
    return None


def jar_java_needed(path):
    import struct
    mx = 0
    with zipfile.ZipFile(path) as z:
        for n in z.namelist():
            if n.endswith(".class") and not n.startswith("META-INF/versions"):
                v = struct.unpack(">H", z.read(n)[6:8])[0]
                mx = max(mx, v)
    return mx - 44 if mx else 0


def java_major(binary):
    r = subprocess.run([binary, "-version"], capture_output=True, text=True, timeout=30)
    m = re.search(r'version "(\d+)', (r.stderr or "") + (r.stdout or ""))
    return int(m.group(1)) if m else None


def preflight(p, stage):
    mc, bk = p["mcdir"], p["backup_dir"]
    os.makedirs(bk, exist_ok=True)
    free = shutil.disk_usage(bk).free
    need = int(p.get("backup_estimate", 0) * 1.1) + 500 * 1024 * 1024
    say(f"Free space at the backup target: {free / 2**30:.1f} GiB (about {need / 2**30:.1f} GiB needed)")
    if free < need:
        raise Fail("Not enough free disk space for the backup")
    os.makedirs(stage, exist_ok=True)

    jv = p.get("java") or {}
    if jv.get("install_package"):
        say(f"Installing Java ({jv['install_package']}) …")
        env = {**os.environ, "DEBIAN_FRONTEND": "noninteractive"}
        before = None
        try:
            q = subprocess.run(["update-alternatives", "--query", "java"], capture_output=True, text=True).stdout
            m = re.search(r"^Value: (\S+)", q, re.M)
            before = m.group(1) if m else None
        except OSError:
            pass
        sh([p.get("apt", "apt-get"), "install", "-y", "-q", jv["install_package"]], timeout=900, env=env)
        if before:
            subprocess.run(["update-alternatives", "--set", "java", before], capture_output=True)
            say(f"System Java stays unchanged ({before}); only the Minecraft server gets the new Java.")
        out = sh(["dpkg", "-L", jv["install_package"]]).stdout
        binary = next((l for l in out.splitlines() if l.endswith("/bin/java")), None)
        if not binary:
            raise Fail("Java binary of the installed package not found")
        jv["bin"] = binary
    if jv.get("bin"):
        major = java_major(jv["bin"])
        say(f"Java for the server: {jv['bin']} (version {major})")
        if not major or major < jv.get("min", 0):
            raise Fail(f"Java {major} does not meet the requirement (at least {jv.get('min')})")

    server_java = None
    try:
        jb = (jv.get("bin") if jv else None) or re.search(r'^INVOCATION="(\S+)', open(p["init"]).read(), re.M).group(1)
        server_java = java_major(shutil.which(jb) or jb)
    except Exception:
        pass
    if p.get("paper"):
        pp = p["paper"]
        say(f"Downloading Paper {pp['version']} build {pp['build']}...")
        n = download(pp["url"], os.path.join(stage, "paper.jar"), sha256=pp["sha256"])
        say(f"   {n / 1024 / 1024:.1f} MB, SHA-256 stimmt")
    for it in p.get("plugins", []):
        if it["action"] != "update":
            continue
        dest = os.path.join(stage, it["new_file"])
        say(f"Downloading {it['name']} {it.get('new_version')}...")
        download(it["url"], dest, sha256=it.get("sha256"), sha512=it.get("sha512"))
        if plugin_name(dest) != it["name"]:
            raise Fail(f"{it['new_file']}: plugin name does not match ({plugin_name(dest)} instead of {it['name']})")
        need = jar_java_needed(dest)
        if server_java and need > server_java:
            raise Fail(f"{it['name']} {it.get('new_version')} requires Java {need}, but the server would run with Java {server_java}. "
                       f"Nothing was changed. Skip the plugin or use Java {need}.")
    say("All downloads verified.")


def countdown(p):
    cd = int(p.get("countdown", 0))
    if cd <= 10 or not server_running(p):
        return
    say(f"Warning players in game, maintenance in {cd} seconds...")
    init(p, "command", f"say Server maintenance (update) in {cd} seconds, please log out!")
    time.sleep(cd - 10)
    init(p, "command", "say Server maintenance in 10 seconds!")
    time.sleep(10)


def stop_server(p):
    say("Stopping the Minecraft server (saves the world)...")
    init(p, "stop")
    if not wait_for(lambda: not server_running(p), 180):
        raise Fail("The server did not stop within 180 s, nothing was changed")
    say("Server stopped.")


def make_backup(p):
    mc, bk = p["mcdir"], p["backup_dir"]
    worlds = [w for w in p.get("worlds", []) if WORLD_RE.match(w) and os.path.isdir(os.path.join(mc, w))]
    nice = ["nice", "-n", "10"]
    if p.get("backup_worlds", True) and worlds:
        say(f"Backing up worlds ({', '.join(worlds)}), this takes a few minutes...")
        sh(nice + ["tar", "-C", mc, "-czf", os.path.join(bk, "worlds.tar.gz")] + worlds, timeout=7200)
        sh(["gzip", "-t", os.path.join(bk, "worlds.tar.gz")], timeout=3600)
        say("   World backup verified.")
    say("Backing up config, plugins and server jar...")
    skip = set(worlds) | {"backup", "logs", "crash-reports", "cache"}
    items = sorted(n for n in os.listdir(mc) if n not in skip)
    sh(nice + ["tar", "-C", mc, "-czf", os.path.join(bk, "config.tar.gz")] + items, timeout=3600)
    sh(["gzip", "-t", os.path.join(bk, "config.tar.gz")], timeout=1200)
    shutil.copy2(os.path.join(mc, "paper.jar"), os.path.join(bk, "paper.jar.old"))
    shutil.copy2(p["init"], os.path.join(bk, "init-minecraft.old"))
    json.dump(dict(worlds=worlds, backup_worlds=bool(p.get("backup_worlds", True) and worlds)), open(os.path.join(bk, "meta.json"), "w"))
    say("Backup finished and verified: " + bk)


def update_motd(path, old, new):
    try:
        raw = open(path, encoding="utf-8").read()
    except OSError:
        return False, "server.properties not readable"
    rx = re.compile(r"(?<![\d.])" + re.escape(old) + r"(?![\d])")
    out, changed = [], False
    for line in raw.splitlines(keepends=True):
        if line.startswith("motd=") and rx.search(line):
            line = rx.sub(new, line)
            changed = True
        out.append(line)
    if not changed:
        return False, f"MOTD does not contain version {old}, left unchanged"
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        f.write("".join(out))
    st = os.stat(path)
    shutil.copystat(path, tmp)
    try:
        os.chown(tmp, st.st_uid, st.st_gid)
    except PermissionError:
        pass
    os.replace(tmp, path)
    return True, f"MOTD updated: version {old} → {new}"


def apply_changes(p, stage):
    mc, bk, user = p["mcdir"], p["backup_dir"], p.get("user", "minecraft")
    changed = []
    jv = p.get("java") or {}
    if jv.get("bin"):
        txt = open(p["init"]).read()
        new = re.sub(r'^(INVOCATION=")java\b', lambda m: m.group(1) + jv["bin"], txt, count=1, flags=re.M)
        if new == txt and jv["bin"] not in txt:
            raise Fail("INVOCATION line in the init script not recognised, cannot switch Java")
        open(p["init"], "w").write(new)
        say(f"The init script now starts the server with {jv['bin']} (original saved).")
        changed.append("java")
    if p.get("paper"):
        jar = os.path.join(mc, "paper.jar")
        p3, p2, p1 = (os.path.join(mc, f"paper.jar.{i}") for i in (3, 2, 1))
        if os.path.exists(p3):
            os.remove(p3)
        if os.path.exists(p2):
            shutil.move(p2, p3)
        if os.path.exists(p1):
            shutil.move(p1, p2)
        shutil.move(jar, p1)
        shutil.copy2(os.path.join(stage, "paper.jar"), jar)
        chown(jar, user)
        open(os.path.join(mc, "current.build"), "w").write(str(p["paper"]["build"]) + "\n")
        say(f"paper.jar set to version {p['paper']['version']} (build {p['paper']['build']}).")
        changed.append("paper")
        if p.get("from_version") and p.get("to_version") and p["from_version"] != p["to_version"]:
            ok, msg = update_motd(os.path.join(mc, "server.properties"), p["from_version"], p["to_version"])
            say(msg)
    plug = os.path.join(mc, "plugins")
    for it in p.get("plugins", []):
        old = os.path.join(plug, it["file"])
        if it["action"] == "update":
            if os.path.exists(old):
                os.remove(old)
            dest = os.path.join(plug, it["new_file"])
            shutil.copy2(os.path.join(stage, it["new_file"]), dest)
            chown(dest, user)
            stale = os.path.join(plug, "update", it["file"])
            if os.path.exists(stale):
                os.remove(stale)
            say(f"Plugin {it['name']}: {it.get('version')} → {it.get('new_version')}")
            changed.append(it["name"])
        elif it["action"] == "disable":
            if os.path.exists(old):
                os.remove(old)
            say(f"Plugin {it['name']}: disabled (jar removed, stays in the backup)")
            changed.append(it["name"])
    return changed


def log_path(p):
    return os.path.join(p["mcdir"], "logs", "latest.log")


def start_and_verify(p):
    say("Starting the Minecraft server...")
    t0 = time.time()
    init(p, "start")
    timeout = int(p.get("start_timeout", 900))
    seen = {"done": False, "died": False}
    warns = []

    def scan():
        try:
            st = os.stat(log_path(p))
            if st.st_mtime < t0 - 2:
                return False
            with open(log_path(p), "rb") as f:
                f.seek(max(0, st.st_size - 2 * 1024 * 1024))
                data = f.read().decode("utf-8", "replace")
        except OSError:
            return False
        idx = data.rfind("Starting minecraft server version")
        if idx < 0:
            return False
        for line in data[idx:].splitlines():
            if any(rx.search(line) for rx in LOG_WARN) and line.strip()[:240] not in warns:
                warns.append(line.strip()[:240])
            if re.search(r"Done \([\d.,]+s\)! For help", line):
                seen["done"] = True
        return seen["done"]

    end = time.time() + timeout
    time.sleep(8)
    while time.time() < end:
        if scan():
            break
        if not server_running(p) and time.time() - t0 > 30:
            seen["died"] = True
            break
        time.sleep(4)
    scan()
    if seen["done"] and port_open(p["port"]):
        say(f"Server is up (started after {int(time.time() - t0)} s).")
        return True, warns
    say("Server did not come up normally" + (" (process ended)." if seen["died"] else f" (no 'Done' after {timeout} s)."))
    return False, warns


def restore(p, reason):
    mc, bk, user = p["mcdir"], p["backup_dir"], p.get("user", "minecraft")
    meta = json.load(open(os.path.join(bk, "meta.json")))
    say(f"== Rollback ({reason}) ==")
    if server_running(p):
        init(p, "stop")
        if not wait_for(lambda: not server_running(p), 180):
            raise Fail("Server cannot be stopped for the rollback")
    if meta.get("backup_worlds"):
        say("Restoring worlds from the backup...")
        for w in meta["worlds"]:
            if not WORLD_RE.match(w):
                continue
            path = os.path.join(mc, w)
            if os.path.isdir(path) and os.path.realpath(path).startswith(os.path.realpath(mc) + os.sep):
                shutil.rmtree(path)
        sh(["tar", "-C", mc, "-xzf", os.path.join(bk, "worlds.tar.gz")], timeout=7200)
    say("Restoring config, plugins and server jar...")
    plug = os.path.join(mc, "plugins")
    for f in os.listdir(plug):
        if f.endswith(".jar"):
            os.remove(os.path.join(plug, f))
    shutil.rmtree(os.path.join(plug, "update"), ignore_errors=True)
    sh(["tar", "-C", mc, "-xzf", os.path.join(bk, "config.tar.gz")], timeout=3600)
    shutil.copy2(os.path.join(bk, "paper.jar.old"), os.path.join(mc, "paper.jar"))
    chown(os.path.join(mc, "paper.jar"), user)
    shutil.copy2(os.path.join(bk, "init-minecraft.old"), p["init"])
    say("Restore finished, starting the server...")
    ok, warns = start_and_verify(p)
    return ok, warns


def prune(p):
    root = os.path.dirname(p["backup_dir"])
    keep = int(p.get("keep_backups", 2))
    try:
        dirs = sorted((d for d in os.listdir(root) if re.fullmatch(r"\d{8}-\d{6}", d)), reverse=True)
    except OSError:
        return
    for d in dirs[keep:]:
        shutil.rmtree(os.path.join(root, d), ignore_errors=True)
        say(f"Old upgrade backup removed:  {d}")


def run(p):
    stage = os.path.join(p["backup_dir"], "new")
    write_state(p, status="running", stage="Vorbereitung", messages=[])
    try:
        preflight(p, stage)
        write_state(p, stage="Warn players")
        countdown(p)
        write_state(p, stage="Stopping server")
        stop_server(p)
        write_state(p, stage="Backup")
        make_backup(p)
    except Fail as e:
        say(f"ERROR: {e}")
        write_state(p, status="failed", stage="abgebrochen", error=str(e))
        if not server_running(p) and p.get("restart_on_abort", True):
            say("Starting the server again, unchanged...")
            init(p, "start")
        return 1
    try:
        write_state(p, stage="Austausch")
        changed = apply_changes(p, stage)
        write_state(p, stage="Start", changed=changed)
        ok, warns = start_and_verify(p)
    except Exception as e:
        say(f"ERROR while swapping: {e}")
        ok, warns = False, [str(e)]
    shutil.rmtree(stage, ignore_errors=True)
    if ok:
        status = "warnings" if warns else "success"
        write_state(p, status=status, stage="fertig", warnings=warns)
        for w in warns:
            say("   Note in the log: " + w)
        say("Upgrade finished." if not warns else "Upgrade finished, but with notes in the log (see above).")
        prune(p)
        return 0
    write_state(p, stage="Rollback", warnings=warns)
    try:
        ok2, _ = restore(p, "server did not start")
    except Exception as e:
        say(f"ERROR during rollback: {e}")
        write_state(p, status="rollback_failed", stage="Rollback failed", error=str(e))
        return 3
    write_state(p, status="rolled_back" if ok2 else "rollback_failed", stage="rolled back")
    say("The server was restored to the state before the upgrade." if ok2 else "Rollback done, but the server does not start there either. Please check manually.")
    return 2 if ok2 else 3


def rollback(p):
    write_state(p, stage="Rollback (manuell)")
    try:
        ok, warns = restore(p, "requested manually")
    except Exception as e:
        say(f"ERROR: {e}")
        write_state(p, status="rollback_failed", error=str(e))
        return 3
    write_state(p, status="rolled_back" if ok else "rollback_failed", stage="rolled back")
    say("Rolled back." if ok else "Rolled back, but the server does not start. Please check manually.")
    return 0 if ok else 3


def main():
    if len(sys.argv) != 3 or sys.argv[1] not in ("run", "rollback"):
        print(__doc__)
        return 64
    p = json.load(open(sys.argv[2]))
    lock = open(p["lock_file"], "w")
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        print("ERROR: An upgrade or rollback is already running.")
        return 4
    try:
        return run(p) if sys.argv[1] == "run" else rollback(p)
    except Fail as e:
        say(f"ERROR: {e}")
        return 1


if __name__ == "__main__":
    sys.exit(main())
