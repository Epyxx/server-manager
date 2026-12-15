import hashlib
import hmac
import io
import os
import re
import subprocess
import tarfile
import time

from .config import DATA_DIR

MAGIC = b"SMBK1\n"
ITER = 600_000
MAX_BYTES = 300 * 1024 * 1024
SKIP_DIRS = {"backups", "convert", "cve", "geoip", "mcupgrade", "__pycache__"}
SKIP_FILES = re.compile(r"\.(pkl|log|jsonl|tmp|pyc|smbk)$|\.bak|\.pre-restore|^weblogs-cache")
MIN_PASS = 10


class BackupError(Exception):
    pass


def _check_pass(pw):
    if not isinstance(pw, str) or len(pw) < MIN_PASS:
        raise BackupError(f"The passphrase needs at least {MIN_PASS} characters")


def _openssl(mode, data, pw):
    r_fd, w_fd = os.pipe()
    try:
        os.write(w_fd, pw.encode() + b"\n")
        os.close(w_fd)
        p = subprocess.run(["openssl", "enc", mode, "-aes-256-cbc", "-pbkdf2", "-iter", str(ITER), "-salt", "-pass", f"fd:{r_fd}"],
                           input=data, capture_output=True, pass_fds=(r_fd,), timeout=300)
    except FileNotFoundError:
        raise BackupError("openssl is not installed (package openssl)")
    finally:
        os.close(r_fd)
    if p.returncode:
        raise BackupError("Encryption or decryption failed")
    return p.stdout


def _mac(pw, salt, body):
    key = hashlib.pbkdf2_hmac("sha256", pw.encode(), b"mac" + salt, ITER, 32)
    return hmac.new(key, MAGIC + salt + body, hashlib.sha256).digest()


def _members(root):
    for dirpath, dirnames, filenames in os.walk(root):
        rel = os.path.relpath(dirpath, root)
        top = rel.split(os.sep)[0] if rel != "." else ""
        dirnames[:] = sorted(d for d in dirnames if not (rel == "." and (d in SKIP_DIRS or d.startswith("backup-"))) and d != "__pycache__")
        for f in sorted(filenames):
            if (rel == "." and SKIP_FILES.search(f)) or (top == "plugins" and f.endswith(".pyc")):
                continue
            p = os.path.join(dirpath, f)
            if os.path.islink(p) or not os.path.isfile(p):
                continue
            yield p, os.path.relpath(p, root)


def create(passphrase, root=None):
    _check_pass(passphrase)
    root = root or DATA_DIR
    buf = io.BytesIO()
    total = 0
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        for path, rel in _members(root):
            total += os.path.getsize(path)
            if total > MAX_BYTES:
                raise BackupError("The data folder is larger than 300 MB, backup aborted (clean up caches?)")
            tar.add(path, arcname=rel, recursive=False)
    salt = os.urandom(16)
    body = _openssl("-e", buf.getvalue(), passphrase)
    return MAGIC + salt + _mac(passphrase, salt, body) + body


def _safe_name(name):
    parts = name.split("/")
    return bool(name) and not name.startswith("/") and ".." not in parts and "\x00" not in name


def restore(blob, passphrase, root=None, dry_run=False):
    _check_pass(passphrase)
    root = root or DATA_DIR
    if not blob.startswith(MAGIC) or len(blob) < len(MAGIC) + 48:
        raise BackupError("This is not a Server Manager backup")
    salt, mac, body = blob[len(MAGIC):len(MAGIC) + 16], blob[len(MAGIC) + 16:len(MAGIC) + 48], blob[len(MAGIC) + 48:]
    if not hmac.compare_digest(mac, _mac(passphrase, salt, body)):
        raise BackupError("Wrong passphrase or damaged file")
    raw = _openssl("-d", body, passphrase)
    stamp = time.strftime("%Y%m%d-%H%M%S")
    done = []
    with tarfile.open(fileobj=io.BytesIO(raw), mode="r:gz") as tar:
        members = tar.getmembers()
        for m in members:
            if not m.isreg() or not _safe_name(m.name):
                raise BackupError(f"Invalid entry in the backup: {m.name[:80]}")
        for m in members:
            done.append(m.name)
            if dry_run:
                continue
            dest = os.path.join(root, m.name)
            os.makedirs(os.path.dirname(dest), exist_ok=True, mode=0o700 if "/" not in m.name else 0o755)
            if os.path.exists(dest):
                os.replace(dest, f"{dest}.pre-restore-{stamp}")
            data = tar.extractfile(m).read()
            fd = os.open(dest + ".tmp", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "wb") as fh:
                fh.write(data)
            mode = (m.mode & 0o755) if m.name.startswith("plugins/") else 0o600
            os.chmod(dest + ".tmp", mode)
            os.replace(dest + ".tmp", dest)
    return done
