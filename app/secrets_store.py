import json
import os
import tempfile
import threading

from .config import DATA_DIR

PATH = os.path.join(DATA_DIR, "secrets.json")
_lock = threading.Lock()

NAMES = {
    "jellyfin_api_key": ("Jellyfin API key", "Jellyfin → Dashboard → API keys. Lets the manager read sessions and trigger scans."),
    "cloudflare_token": ("Cloudflare API token", "Needs the permission Account → Account Firewall Access Rules: Edit. Used for the scanner block at Cloudflare."),
    "cloudflare_account_id": ("Cloudflare account ID", "The account ID from the Cloudflare dashboard (not really secret, but kept here with the token)."),
    "alert_webhook_url": ("Alert webhook URL", "For example a Discord or Slack webhook URL. The URL usually contains a secret."),
}


def _load():
    try:
        with open(PATH, encoding="utf-8") as fh:
            d = json.load(fh)
        return d if isinstance(d, dict) else {}
    except (OSError, ValueError):
        return {}


def get(name, default=""):
    v = _load().get(name)
    return v if isinstance(v, str) and v else default


def status():
    d = _load()
    return {n: bool(isinstance(d.get(n), str) and d.get(n)) for n in NAMES}


def _write(data):
    os.makedirs(DATA_DIR, mode=0o700, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=DATA_DIR, prefix=".secrets-")
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(data, fh, indent=1)
        os.replace(tmp, PATH)
    except Exception:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def set_value(name, value):
    if name not in NAMES:
        raise ValueError("Unknown secret")
    value = (value or "").strip()
    if not value:
        raise ValueError("Empty value (use delete to remove a secret)")
    if len(value) > 2000 or any(c in value for c in "\r\n\x00"):
        raise ValueError("Invalid value (line break or too long)")
    with _lock:
        d = _load()
        d[name] = value
        _write(d)


def delete(name):
    if name not in NAMES:
        raise ValueError("Unknown secret")
    with _lock:
        d = _load()
        d.pop(name, None)
        _write(d)
