import base64
import functools
import hashlib
import hmac
import json
import os
import secrets
import struct
import threading
import time

from flask import Blueprint, jsonify, request, session, g

from . import store
from .config import CFG, DATA_DIR

bp = Blueprint("auth", __name__, url_prefix="/api/auth")
USERS_FILE = os.path.join(DATA_DIR, "users.json")
_users_lock = threading.Lock()
_fails = {}
MAX_FAILS, WINDOW, LOCK = 5, 900, 900


def load_users():
    try:
        with open(USERS_FILE, encoding="utf-8") as fh:
            return json.load(fh)
    except FileNotFoundError:
        return {}


def save_users(users):
    os.makedirs(DATA_DIR, exist_ok=True)
    tmp = USERS_FILE + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        json.dump(users, fh, indent=2)
    os.replace(tmp, USERS_FILE)


def hash_password(pw, salt=None):
    salt = salt or secrets.token_bytes(16)
    h = hashlib.scrypt(pw.encode(), salt=salt, n=2 ** 15, r=8, p=1, maxmem=64 * 1024 * 1024, dklen=32)
    return "scrypt$" + base64.b64encode(salt).decode() + "$" + base64.b64encode(h).decode()


def verify_password(pw, stored):
    try:
        _, s, h = stored.split("$")
        calc = hashlib.scrypt(pw.encode(), salt=base64.b64decode(s), n=2 ** 15, r=8, p=1,
                              maxmem=64 * 1024 * 1024, dklen=32)
        return hmac.compare_digest(calc, base64.b64decode(h))
    except Exception:
        return False


def set_user(name, password=None, role="admin", totp_secret=None):
    with _users_lock:
        users = load_users()
        u = users.get(name, {"role": role})
        u["role"] = role
        if password:
            if len(password) < 10:
                raise ValueError("Password must be at least 10 characters")
            u["hash"] = hash_password(password)
        if totp_secret is not None:
            u["totp"] = totp_secret or None
        users[name] = u
        save_users(users)


def totp_new_secret():
    return base64.b32encode(secrets.token_bytes(20)).decode().rstrip("=")


def totp_code(secret, t=None, step=30):
    key = base64.b32decode(secret + "=" * (-len(secret) % 8))
    counter = int((t or time.time()) // step)
    d = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()
    o = d[-1] & 15
    return f"{(struct.unpack('>I', d[o:o + 4])[0] & 0x7fffffff) % 1000000:06d}"


def totp_verify(secret, code):
    code = (code or "").strip().replace(" ", "")
    now = time.time()
    return any(hmac.compare_digest(totp_code(secret, now + off * 30), code) for off in (-1, 0, 1))


def client_ip():
    ip = request.remote_addr or "?"
    if ip in CFG["trusted_proxies"]:
        xff = request.headers.get("X-Forwarded-For", "")
        if xff:
            return xff.split(",")[0].strip()
    return ip


def current_user():
    return g.get("user")


def _locked(key):
    now = time.time()
    _fails[key] = [t for t in _fails.get(key, []) if now - t < WINDOW]
    return len(_fails[key]) >= MAX_FAILS


def login_required(role=None):
    def deco(fn):
        @functools.wraps(fn)
        def wrapper(*a, **kw):
            if not g.get("user"):
                return jsonify(error="Not signed in"), 401
            if role == "admin" and g.user["role"] != "admin":
                return jsonify(error="Administrator rights required"), 403
            return fn(*a, **kw)
        return wrapper
    return deco


def admin_only(fn):
    return login_required("admin")(fn)


def audit(action, detail="", ok=True):
    u = g.get("user")
    store.audit(u["name"] if u else "-", client_ip(), action, detail, ok)


def init_app(app):
    secret_path = os.path.join(DATA_DIR, "secret.key")
    os.makedirs(DATA_DIR, exist_ok=True)
    if not os.path.exists(secret_path):
        fd = os.open(secret_path, os.O_WRONLY | os.O_CREAT, 0o600)
        with os.fdopen(fd, "w") as fh:
            fh.write(secrets.token_hex(32))
    app.secret_key = open(secret_path).read().strip()
    app.config.update(
        SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE="Strict",
        SESSION_COOKIE_SECURE=bool(CFG["secure_cookies"]), SESSION_COOKIE_NAME="sm_session",
        PERMANENT_SESSION_LIFETIME=CFG["session_hours"] * 3600, MAX_CONTENT_LENGTH=2 * 1024 * 1024)

    def _cfg_changed():
        app.config.update(SESSION_COOKIE_SECURE=bool(CFG["secure_cookies"]),
                          PERMANENT_SESSION_LIFETIME=CFG["session_hours"] * 3600)
    from . import config as _config
    _config.on_reload(_cfg_changed)

    @app.before_request
    def _auth():
        g.user = None
        name = session.get("u")
        if name:
            u = load_users().get(name)
            if u:
                g.user = {"name": name, "role": u.get("role", "viewer")}
        if request.method not in ("GET", "HEAD", "OPTIONS") and request.path.startswith("/api/") \
                and request.path != "/api/auth/login":
            tok = request.headers.get("X-CSRF-Token", "")
            if not g.user or not session.get("csrf") or not hmac.compare_digest(tok, session["csrf"]):
                return jsonify(error="Invalid or missing CSRF token"), 403
            if g.user["role"] != "admin" and request.path != "/api/auth/logout":
                return jsonify(error="Write access is for administrators only"), 403
        if request.path.startswith("/api/") and not request.path.startswith("/api/auth/") and not g.user:
            return jsonify(error="Not signed in"), 401

    @app.after_request
    def _headers(resp):
        resp.headers.setdefault("X-Content-Type-Options", "nosniff")
        resp.headers.setdefault("X-Frame-Options", "DENY")
        resp.headers.setdefault("Referrer-Policy", "same-origin")
        resp.headers.setdefault("Content-Security-Policy",
                                "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; frame-ancestors 'none'")
        if request.path.startswith("/api/"):
            resp.headers["Cache-Control"] = "no-store"
        return resp


@bp.post("/login")
def login():
    d = request.get_json(silent=True) or {}
    name, pw, code = str(d.get("username", "")), str(d.get("password", "")), d.get("totp", "")
    key = (client_ip(), name.lower())
    if _locked(key):
        return jsonify(error="Too many failed attempts. Please try again later."), 429
    u = load_users().get(name)
    ok = bool(u and u.get("hash") and verify_password(pw, u["hash"]))
    if not u:
        verify_password(pw, "scrypt$AAAAAAAAAAAAAAAAAAAAAA==$AAAA")
    if ok and u.get("totp"):
        if not code:
            return jsonify(error="Two-factor code required", totp_required=True), 401
        ok = totp_verify(u["totp"], code)
    if not ok:
        _fails.setdefault(key, []).append(time.time())
        store.audit(name, client_ip(), "login", "failed", False)
        time.sleep(0.5)
        return jsonify(error="Wrong username or password"), 401
    _fails.pop(key, None)
    session.clear()
    session.permanent = True
    session["u"] = name
    session["csrf"] = secrets.token_urlsafe(32)
    store.audit(name, client_ip(), "login", "success", True)
    return jsonify(user=name, role=u.get("role", "viewer"), csrf=session["csrf"])


@bp.post("/logout")
def logout():
    session.clear()
    return jsonify(ok=True)


@bp.get("/me")
def me():
    if not g.user:
        return jsonify(authenticated=False, setup_needed=not load_users())
    return jsonify(authenticated=True, user=g.user["name"], role=g.user["role"], csrf=session.get("csrf"))
