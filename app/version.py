import json
import re
import time
import urllib.error
import urllib.request

from . import store
from .config import BASE_DIR, CFG
from .util import cached, run

TTL_OK, TTL_ERR = 6 * 3600, 3600
_REPO_RE = re.compile(r"[:/]([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+?)(?:\.git)?/?$")


def _git(*args):
    r = run(["git", "-c", f"safe.directory={BASE_DIR}", "-C", BASE_DIR] + list(args), timeout=10, sudo=False)
    return r.out.strip() if r.ok else ""


@cached(60)
def local():
    sha = _git("rev-parse", "HEAD")
    if not sha:
        try:
            ver = open(BASE_DIR + "/VERSION", encoding="utf-8").read().strip()[:40]
        except OSError:
            ver = ""
        return dict(sha="", short="", version=ver or "unknown", date="", dirty=False, git=False)
    return dict(sha=sha, short=sha[:7], date=_git("log", "-1", "--format=%cs"), dirty=bool(_git("status", "--porcelain", "--untracked-files=no")),
                git=True, version=sha[:7])


def repo():
    cfg = ((CFG.get("selfupdate") or {}).get("repo") or "").strip()
    m = re.fullmatch(r"([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+)", cfg)
    if m:
        return m.group(1), m.group(2)
    m = _REPO_RE.search(_git("remote", "get-url", "origin") or "")
    return (m.group(1), m.group(2)) if m else None


def _get(url):
    req = urllib.request.Request(url, headers={"User-Agent": "server-manager-update-check", "Accept": "application/vnd.github+json"})
    with urllib.request.urlopen(req, timeout=6) as r:
        return json.loads(r.read(200_000).decode("utf-8", "replace"))


def update_info(force=False):
    cfg = CFG.get("selfupdate") or {}
    if not cfg.get("check", True):
        return dict(state="off", text="Update check is turned off")
    loc = local()
    rp = repo()
    if not loc["git"] or not rp:
        return dict(state="unknown", text="No git revision or repository detected")
    cached_ = store.kv_get("selfupdate")
    now = time.time()
    if cached_ and not force and cached_.get("sha") == loc["sha"] and now - cached_.get("ts", 0) < (TTL_OK if cached_["state"] != "unknown" else TTL_ERR):
        return cached_["info"] | {"checked": cached_["ts"]}
    branch = re.sub(r"[^A-Za-z0-9_./-]", "", cfg.get("branch") or "main") or "main"
    try:
        d = _get(f"https://api.github.com/repos/{rp[0]}/{rp[1]}/compare/{loc['sha']}...{branch}")
        st, n = d.get("status"), int(d.get("ahead_by") or 0)
        if st == "identical":
            info = dict(state="current", text="Up to date")
        elif st == "ahead":
            info = dict(state="new", text=f"{n} new change(s) in the repository", behind=n)
        elif st == "behind":
            info = dict(state="ahead", text="This server is ahead of the repository (not pushed yet)")
        else:
            info = dict(state="diverged", text="This server and the repository have diverged")
    except urllib.error.HTTPError as e:
        info = dict(state="unknown", text="Repository is not publicly reachable" if e.code in (403, 404) else f"GitHub answered with {e.code}")
    except Exception as e:
        info = dict(state="unknown", text=f"No connection ({type(e).__name__})")
    store.kv_set("selfupdate", dict(sha=loc["sha"], ts=now, state=info["state"], info=info))
    return info | {"checked": now}


def summary(admin=False):
    loc = local()
    out = dict(version=loc["version"], short=loc["short"], date=loc["date"], dirty=loc["dirty"], git=loc["git"])
    if admin:
        out["update"] = update_info()
        out["repo"] = "/".join(repo() or ())
    return out
