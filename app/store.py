import json
import os
import sqlite3
import threading
import time

from .config import DATA_DIR

_lock = threading.Lock()
_conn = None


def conn():
    global _conn
    if _conn is None:
        os.makedirs(DATA_DIR, exist_ok=True)
        os.chmod(DATA_DIR, 0o700)
        _conn = sqlite3.connect(os.path.join(DATA_DIR, "manager.db"), check_same_thread=False)
        _conn.row_factory = sqlite3.Row
        _conn.executescript("""
        CREATE TABLE IF NOT EXISTS metrics(ts INTEGER PRIMARY KEY, cpu REAL, mem REAL, load1 REAL,
            net_rx REAL, net_tx REAL, disk_r REAL, disk_w REAL);
        CREATE TABLE IF NOT EXISTS events(id INTEGER PRIMARY KEY AUTOINCREMENT, ts INTEGER, check_id TEXT,
            name TEXT, old TEXT, new TEXT, message TEXT);
        CREATE TABLE IF NOT EXISTS audit(id INTEGER PRIMARY KEY AUTOINCREMENT, ts INTEGER, user TEXT,
            ip TEXT, action TEXT, detail TEXT, ok INTEGER);
        CREATE TABLE IF NOT EXISTS kv(k TEXT PRIMARY KEY, v TEXT);
        """)
        try:
            os.chmod(os.path.join(DATA_DIR, "manager.db"), 0o600)
        except OSError:
            pass
    return _conn


def execute(sql, args=()):
    with _lock:
        c = conn()
        cur = c.execute(sql, args)
        c.commit()
        return cur


def query(sql, args=()):
    with _lock:
        return [dict(r) for r in conn().execute(sql, args).fetchall()]


def kv_get(key, default=None):
    rows = query("SELECT v FROM kv WHERE k=?", (key,))
    return json.loads(rows[0]["v"]) if rows else default


def kv_set(key, value):
    execute("INSERT INTO kv(k,v) VALUES(?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v",
            (key, json.dumps(value)))


def audit(user, ip, action, detail="", ok=True):
    execute("INSERT INTO audit(ts,user,ip,action,detail,ok) VALUES(?,?,?,?,?,?)",
            (int(time.time()), user, ip, action, detail[:2000], 1 if ok else 0))


def add_metric(ts, cpu, mem, load1, rx, tx, dr, dw):
    execute("INSERT OR REPLACE INTO metrics VALUES(?,?,?,?,?,?,?,?)", (ts, cpu, mem, load1, rx, tx, dr, dw))


def prune(days=7):
    now = int(time.time())
    execute("DELETE FROM metrics WHERE ts<?", (now - days * 86400,))
    execute("DELETE FROM events WHERE ts<?", (now - days * 4 * 86400,))
    execute("DELETE FROM audit WHERE ts<?", (now - days * 12 * 86400,))