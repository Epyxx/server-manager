#!/usr/bin/env python3
"""Install a new Paper build. Started by the Server Manager as a job, also runnable on its own.

Download, verify SHA-256, check the jar, stop the server, rotate old jars (paper.jar.1-3), put the new paper.jar in place,
start the server and wait for the port. If the server does not come up, the previous version is restored and started again.

    mc_update.py paper --dir /opt/minecraft --url URL --sha256 HEX --build 61 --user minecraft --init /etc/init.d/minecraft --port 25565
"""
import argparse
import hashlib
import os
import pwd
import shutil
import socket
import subprocess
import sys
import time
import urllib.request
import zipfile

ALLOWED_HOSTS = ("fill-data.papermc.io", "api.papermc.io", "fill.papermc.io")


def say(msg):
    print(msg, flush=True)


def die(msg, code=1):
    say("ERROR: " + msg)
    sys.exit(code)


def server_running(mcdir):
    r = subprocess.run(["pgrep", "-f", "java .*paper.jar"], capture_output=True, text=True)
    for pid in r.stdout.split():
        try:
            if os.path.realpath(f"/proc/{pid}/cwd") == os.path.realpath(mcdir):
                return True
        except OSError:
            continue
    return False


def port_open(port):
    try:
        socket.create_connection(("127.0.0.1", port), timeout=3).close()
        return True
    except OSError:
        return False


def init(script, action):
    r = subprocess.run([script, action], capture_output=True, text=True, timeout=120)
    if r.stdout.strip():
        say(r.stdout.strip()[-400:])
    return r.returncode == 0


def wait_for(cond, seconds, step=3):
    end = time.time() + seconds
    while time.time() < end:
        if cond():
            return True
        time.sleep(step)
    return cond()


def download(url, sha256, dest):
    from urllib.parse import urlparse
    host = urlparse(url).hostname
    if urlparse(url).scheme != "https" or host not in ALLOWED_HOSTS:
        die(f"Download address not allowed: {url}")
    req = urllib.request.Request(url, headers={"User-Agent": "ServerManager-Update/1.0"})
    h = hashlib.sha256()
    size = 0
    with urllib.request.urlopen(req, timeout=60) as resp, open(dest, "wb") as out:
        if urlparse(resp.geturl()).hostname not in ALLOWED_HOSTS:
            die("Redirect to a host that is not allowed")
        while True:
            chunk = resp.read(1 << 20)
            if not chunk:
                break
            size += len(chunk)
            if size > 200 * 1024 * 1024:
                die("File larger than 200 MB, aborting")
            h.update(chunk)
            out.write(chunk)
    def bad(msg):
        try:
            os.remove(dest)
        except OSError:
            pass
        die(msg)

    if h.hexdigest().lower() != sha256.lower():
        bad(f"SHA-256 mismatch (expected {sha256[:12]}..., got {h.hexdigest()[:12]}...)")
    try:
        with zipfile.ZipFile(dest) as z:
            if "META-INF/MANIFEST.MF" not in z.namelist():
                bad("The downloaded file is not a valid Java archive")
    except zipfile.BadZipFile:
        bad("The downloaded file is not a valid Java archive")
    say(f"Download verified: {size / 1024 / 1024:.1f} MB, SHA-256 matches")


def chown(path, user):
    try:
        pw = pwd.getpwnam(user)
        os.chown(path, pw.pw_uid, pw.pw_gid)
    except (KeyError, PermissionError):
        pass


def paper(a):
    d = a.dir
    jar, tmp = os.path.join(d, "paper.jar"), os.path.join(d, "paper.jar.tmp")
    if not os.path.isfile(jar):
        die(f"{jar} not found")
    say(f"Downloading Paper build {a.build}...")
    download(a.url, a.sha256, tmp)
    chown(tmp, a.user)

    say("Stopping the Minecraft server (saves the world)...")
    init(a.init, "stop")
    if not wait_for(lambda: not server_running(d), 150):
        os.remove(tmp)
        die("The server did not stop within 150 s. Update aborted, nothing was changed. "
            "Please check the server status (it may still be running or stopped).")
    say("Server stopped.")

    p3, p2, p1 = (os.path.join(d, f"paper.jar.{i}") for i in (3, 2, 1))
    if os.path.exists(p3):
        os.remove(p3)
    if os.path.exists(p2):
        shutil.move(p2, p3)
    if os.path.exists(p1):
        shutil.move(p1, p2)
    shutil.move(jar, p1)
    shutil.move(tmp, jar)
    chown(jar, a.user)
    with open(os.path.join(d, "current.build"), "w") as f:
        f.write(str(a.build) + "\n")
    chown(os.path.join(d, "current.build"), a.user)
    say(f"New paper.jar (build {a.build}) installed, the previous one is saved as paper.jar.1.")

    say("Starting the Minecraft server...")
    init(a.init, "start")
    if wait_for(lambda: port_open(a.port), 300):
        say(f"Server answers on port {a.port}. Update finished.")
        return
    say("Server does not answer, restoring the previous version...")
    init(a.init, "stop")
    wait_for(lambda: not server_running(d), 90)
    shutil.move(jar, os.path.join(d, "paper.jar.failed"))
    shutil.move(p1, jar)
    with open(os.path.join(d, "current.build"), "w") as f:
        f.write(str(a.old_build) + "\n")
    init(a.init, "start")
    if wait_for(lambda: port_open(a.port), 300):
        die("The new version did not start, the old one is running again (failed file: paper.jar.failed). See logs/latest.log.", 2)
    die("Neither the new nor the old version answers. Please check manually right away (logs/latest.log).", 3)


def main():
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("paper")
    p.add_argument("--dir", required=True)
    p.add_argument("--url", required=True)
    p.add_argument("--sha256", required=True)
    p.add_argument("--build", required=True, type=int)
    p.add_argument("--old-build", type=int, default=0)
    p.add_argument("--user", default="minecraft")
    p.add_argument("--init", default="/etc/init.d/minecraft")
    p.add_argument("--port", type=int, default=25565)
    a = ap.parse_args()
    if a.cmd == "paper":
        paper(a)


if __name__ == "__main__":
    main()
