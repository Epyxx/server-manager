import ipaddress
import os
import threading
import time

from .config import DATA_DIR

DB_PATH = os.path.join(DATA_DIR, "geoip", "dbip-country-lite.mmdb")
ATTRIBUTION = "IP geolocation data by DB-IP.com (CC BY 4.0)"
_lock = threading.Lock()
_reader = False
_cache = {}


def _open():
    global _reader
    with _lock:
        if _reader is False:
            try:
                import maxminddb
                _reader = maxminddb.open_database(DB_PATH)
            except Exception:                      # noqa: BLE001
                _reader = None
    return _reader


SHORT_NAMES = {"US": "USA", "GB": "United Kingdom", "CN": "China", "RU": "Russia", "KR": "South Korea", "KP": "North Korea", "IR": "Iran",
               "VN": "Vietnam", "TW": "Taiwan", "CZ": "Czechia", "SY": "Syria", "LA": "Laos", "MD": "Moldova", "BO": "Bolivia",
               "VE": "Venezuela", "TZ": "Tanzania", "PS": "Palestine", "HK": "Hong Kong", "MO": "Macau", "AE": "UAE", "CD": "DR Congo"}


def flag(code):
    if not code or len(code) != 2 or not code.isalpha():
        return ""
    return "".join(chr(0x1F1E6 + ord(c) - 65) for c in code.upper())


def country(ip):
    if ip in _cache:
        return _cache[ip]
    res = None
    r = _open()
    if r is not None:
        try:
            if ipaddress.ip_address(ip).is_global:
                c = (r.get(ip) or {}).get("country") or {}
                if c.get("iso_code"):
                    res = (c["iso_code"], SHORT_NAMES.get(c["iso_code"]) or (c.get("names") or {}).get("de") or (c.get("names") or {}).get("en") or c["iso_code"])
        except (ValueError, Exception):            # noqa: BLE001
            res = None
    if len(_cache) > 50000:
        _cache.clear()
    _cache[ip] = res
    return res


def available():
    return _open() is not None


def info():
    r = _open()
    build = None
    if r is not None:
        try:
            build = int(r.metadata().build_epoch)
        except Exception:                          # noqa: BLE001
            build = None
    return dict(available=r is not None, build=build, age_days=int((time.time() - build) / 86400) if build else None)


DOWNLOAD_URL = "https://download.db-ip.com/free/dbip-country-lite-{y:04d}-{m:02d}.mmdb.gz"
MAX_DOWNLOAD = 100 * 1024 * 1024


def update(now=None):
    global _reader
    import gzip
    import urllib.error
    import urllib.request
    import maxminddb
    t = time.gmtime(now or time.time())
    months = [(t.tm_year, t.tm_mon), (t.tm_year - (t.tm_mon == 1), (t.tm_mon - 2) % 12 + 1)]
    os.makedirs(os.path.dirname(DB_PATH), exist_ok=True)
    tmp = DB_PATH + ".new"
    last_err = "no release found"
    for y, m in months:
        url = DOWNLOAD_URL.format(y=y, m=m)
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "server-manager-geoip-update"})
            with urllib.request.urlopen(req, timeout=60) as r, open(tmp, "wb") as out:
                size = 0
                with gzip.GzipFile(fileobj=r) as gz:
                    while True:
                        chunk = gz.read(1 << 20)
                        if not chunk:
                            break
                        size += len(chunk)
                        if size > MAX_DOWNLOAD:
                            raise ValueError("File too large")
                        out.write(chunk)
            db = maxminddb.open_database(tmp)
            md = db.metadata()
            ok = "country" in md.database_type.lower() and md.node_count > 1000 and db.get("8.8.8.8") is not None
            db.close()
            if not ok:
                raise ValueError("File is not a valid country database")
            os.chmod(tmp, 0o644)
            os.replace(tmp, DB_PATH)
            with _lock:
                if _reader:
                    try:
                        _reader.close()
                    except Exception:              # noqa: BLE001
                        pass
                _reader = False
                _cache.clear()
            return dict(ok=True, month=f"{y:04d}-{m:02d}", build=int(md.build_epoch))
        except urllib.error.HTTPError as e:
            last_err = f"{url.rsplit('/', 1)[-1]}: HTTP {e.code}"
        except Exception as e:                     # noqa: BLE001
            last_err = f"{type(e).__name__}: {e}"[:160]
        finally:
            if os.path.exists(tmp):
                os.remove(tmp)
    return dict(ok=False, error=last_err)
