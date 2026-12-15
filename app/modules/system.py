import collections
import json
import os
import platform
import re
import socket
import time

import psutil
from flask import Blueprint, jsonify, request

from .. import config, store
from ..auth import admin_only
from ..config import CFG
from ..util import cached, human_bytes, level, run, uptime_str, read_text

bp = Blueprint("system", __name__, url_prefix="/api/system")

RING = collections.deque(maxlen=360)
_prev = {"t": None, "net": None, "disk": None}
_minute = []
FS_SKIP = {"squashfs", "tmpfs", "devtmpfs", "overlay", "proc", "sysfs", "cgroup2", "efivarfs", "fuse.portal"}


def sample():
    now = time.time()
    cpu = psutil.cpu_percent(None)
    vm = psutil.virtual_memory()
    load1 = os.getloadavg()[0]
    nic = CFG["public_iface"]
    nets = psutil.net_io_counters(pernic=True)
    n = nets.get(nic) or psutil.net_io_counters()
    dio = psutil.disk_io_counters()
    rx = tx = dr = dw = 0.0
    if _prev["t"]:
        dt = max(now - _prev["t"], 0.001)
        rx = (n.bytes_recv - _prev["net"][0]) / dt
        tx = (n.bytes_sent - _prev["net"][1]) / dt
        if dio and _prev["disk"]:
            dr = (dio.read_bytes - _prev["disk"][0]) / dt
            dw = (dio.write_bytes - _prev["disk"][1]) / dt
    _prev.update(t=now, net=(n.bytes_recv, n.bytes_sent), disk=(dio.read_bytes, dio.write_bytes) if dio else None)
    row = dict(ts=int(now), cpu=cpu, mem=vm.percent, load1=load1, net_rx=max(rx, 0), net_tx=max(tx, 0),
               disk_r=max(dr, 0), disk_w=max(dw, 0))
    RING.append(row)
    _minute.append(row)
    if len(_minute) >= 6:
        avg = {k: sum(r[k] for r in _minute) / len(_minute) for k in row if k != "ts"}
        store.add_metric(int(now), avg["cpu"], avg["mem"], avg["load1"], avg["net_rx"], avg["net_tx"],
                         avg["disk_r"], avg["disk_w"])
        _minute.clear()
    return row


@bp.get("/metrics")
def metrics():
    rng = request.args.get("range", "1h")
    if rng == "1h":
        return jsonify(points=list(RING), step=10)
    secs = {"6h": 6 * 3600, "24h": 86400, "7d": 7 * 86400}.get(rng, 3600)
    rows = store.query("SELECT * FROM metrics WHERE ts>=? ORDER BY ts", (int(time.time()) - secs,))
    stride = max(1, len(rows) // 400)
    return jsonify(points=rows[::stride], step=60 * stride)


def disks():
    out, seen = [], set()
    for p in psutil.disk_partitions(all=False):
        if p.fstype in FS_SKIP or p.device in seen or p.mountpoint.startswith(("/snap", "/var/lib/docker", "/run")):
            continue
        seen.add(p.device)
        try:
            u = psutil.disk_usage(p.mountpoint)
        except OSError:
            continue
        t = CFG["thresholds"]
        out.append(dict(device=p.device, mount=p.mountpoint, fstype=p.fstype, total=u.total, used=u.used,
                        free=u.free, percent=u.percent, status=level(u.percent, t["disk_warn"], t["disk_crit"])))
    return out


def raid():
    try:
        txt = read_text("/proc/mdstat")
    except Exception:
        return []
    arrays = []
    cur = None
    for line in txt.splitlines():
        m = re.match(r"^(md\d+) : (\w+) (\w+) (.*)$", line)
        if m:
            members = re.findall(r"(\w+)\[(\d+)\](\(F\))?", m.group(4))
            cur = dict(name=m.group(1), state=m.group(2), level=m.group(3),
                       members=[dict(dev=a, failed=bool(c)) for a, _, c in members], blocks=None,
                       health="", sync=None)
            arrays.append(cur)
        elif cur and (mm := re.search(r"(\d+) blocks.*\[(\d+)/(\d+)\] \[([U_]+)\]", line)):
            cur.update(blocks=int(mm.group(1)) * 1024, total=int(mm.group(2)), active=int(mm.group(3)), health=mm.group(4))
        elif cur and (mm := re.search(r"(resync|recovery|check|reshape)\s*=\s*([\d.]+)%.*finish=([\d.]+min)", line)):
            cur["sync"] = dict(action=mm.group(1), percent=float(mm.group(2)), finish=mm.group(3))
    for a in arrays:
        a["status"] = "ok"
        if "_" in a["health"] or any(m["failed"] for m in a["members"]):
            a["status"] = "crit"
        elif a["sync"]:
            a["status"] = "info" if a["sync"]["action"] == "check" else "warn"
    return arrays


@cached(600)
def smart():
    res = []
    scan = run(["smartctl", "--scan", "-j"], timeout=15)
    try:
        devs = json.loads(scan.out).get("devices", [])
    except Exception:
        devs = []
    for d in devs:
        args = ["smartctl", "-j", "-a", d["name"]]
        r = run(args, timeout=30)
        try:
            j = json.loads(r.out)
        except Exception:
            res.append(dict(device=d["name"], status="unknown", error=r.text[:200]))
            continue
        attrs = {a["name"]: a for a in j.get("ata_smart_attributes", {}).get("table", [])}
        passed = j.get("smart_status", {}).get("passed")
        realloc = attrs.get("Reallocated_Sector_Ct", {}).get("raw", {}).get("value")
        pending = attrs.get("Current_Pending_Sector", {}).get("raw", {}).get("value")
        temp = (j.get("temperature") or {}).get("current")
        status = "unknown" if passed is None else "ok" if passed else "crit"
        if status == "ok" and ((realloc or 0) > 0 or (pending or 0) > 0):
            status = "warn"
        res.append(dict(device=d["name"], model=j.get("model_name"), serial=j.get("serial_number"),
                        firmware=j.get("firmware_version"), size=(j.get("user_capacity") or {}).get("bytes"),
                        rotation=j.get("rotation_rate"), passed=passed, temp=temp,
                        power_on_hours=(j.get("power_on_time") or {}).get("hours"),
                        reallocated=realloc, pending=pending,
                        wear=attrs.get("Wear_Leveling_Count", {}).get("value"), status=status))
    return res


def temps():
    out = []
    try:
        for chip, entries in psutil.sensors_temperatures().items():
            for e in entries:
                out.append(dict(chip=chip, label=e.label or chip, current=e.current, high=e.high, crit=e.critical))
    except Exception:
        pass
    return out


@cached(86400)
def hardware_info():
    info = {}
    lc = run(["lscpu"], sudo=False).out
    for key, name in (("Model name", "cpu_model"), ("Socket(s)", "sockets"), ("Core(s) per socket", "cores_per_socket"),
                      ("Thread(s) per core", "threads_per_core"), ("CPU max MHz", "max_mhz")):
        m = re.search(rf"^{re.escape(key)}:\s+(.*)$", lc, re.M)
        info[name] = m.group(1).strip() if m else None
    dmi = {}
    for f in ("sys_vendor", "product_name", "board_vendor", "board_name", "bios_version", "bios_date"):
        try:
            dmi[f] = open(f"/sys/class/dmi/id/{f}").read().strip()
        except OSError:
            pass
    info["dmi"] = dmi
    dimms = []
    r = run(["dmidecode", "-t", "17"], timeout=15)
    for blk in r.out.split("\n\n"):
        if "Memory Device" in blk and "Size: No Module" not in blk:
            g = lambda k: (re.search(rf"^\s*{k}:\s+(.*)$", blk, re.M) or [None, None])[1]
            if g("Size"):
                dimms.append(dict(slot=g("Locator"), size=g("Size"), type=g("Type"), speed=g("Speed"),
                                  vendor=g("Manufacturer")))
    info["dimms"] = dimms
    lb = run(["lsblk", "-J", "-b", "-o", "NAME,SIZE,TYPE,MOUNTPOINT,MODEL,FSTYPE,ROTA"], sudo=False)
    try:
        info["blockdevices"] = json.loads(lb.out).get("blockdevices", [])
    except Exception:
        info["blockdevices"] = []
    gpu = run(["lspci"], sudo=False).out
    info["gpus"] = [l.split(": ", 1)[1] for l in gpu.splitlines() if re.search(r"VGA|3D|Display", l) and ": " in l]
    return info


@cached(3600)
def updates():
    r = run(["apt", "list", "--upgradable"], timeout=60, sudo=False)
    lines = [l for l in r.out.splitlines() if "/" in l and "upgradable" in l]
    return dict(count=len(lines), security=sum(1 for l in lines if "-security" in l),
                packages=[l.split("/")[0] for l in lines][:60],
                reboot_required=os.path.exists("/var/run/reboot-required"))


_UNIT_RE = re.compile(r"/([^/]+\.(?:service|scope|mount|socket))$")
_DOCKER_RE = re.compile(r"docker-([0-9a-f]{64})\.scope")


@cached(30)
def _container_names():
    r = run(["docker", "ps", "--no-trunc", "--format", "{{.ID}}\t{{.Names}}"], timeout=10)
    return dict(l.split("\t", 1) for l in r.out.splitlines() if "\t" in l) if r.ok else {}


def _cgroup_path(pid):
    try:
        return open(f"/proc/{pid}/cgroup").read().strip().splitlines()[0].split(":", 2)[-1]
    except (OSError, IndexError):
        return None


def _origin(pid, names, is_kernel):
    if is_kernel:
        return "kernel", "Kernel"
    path = _cgroup_path(pid)
    if path is None:
        return "other", "unknown"
    if path.startswith("/init.scope") or path == "/":
        return "system", "systemd / init"
    m = _DOCKER_RE.search(path)
    if m:
        return "docker", names.get(m.group(1), m.group(1)[:12])
    um = re.search(r"user-(\d+)\.slice", path)
    if um:
        return "session", f"Sitzung (UID {um.group(1)})"
    m = _UNIT_RE.search(path)
    if m:
        return "service", m.group(1)
    return "other", path.strip("/") or "unknown"


def _pss(pid):
    try:
        for l in open(f"/proc/{pid}/smaps_rollup"):
            if l.startswith("Pss:"):
                return int(l.split()[1]) * 1024
    except (OSError, ValueError, IndexError):
        pass
    return None


@cached(5)
def top_processes(n=12, window=0.8, limit=40):
    ncpu = psutil.cpu_count() or 1
    vm_total = psutil.virtual_memory().total
    names = _container_names()
    first = {}
    for p in psutil.process_iter():
        try:
            with p.oneshot():
                ct = p.cpu_times()
                try:
                    io = p.io_counters()
                    io = (io.read_bytes, io.write_bytes)
                except (psutil.Error, AttributeError):
                    io = None
                first[p.pid] = (p, ct.user + ct.system, io)
        except psutil.Error:
            pass
    t0 = time.monotonic()
    time.sleep(window)
    dt = max(time.monotonic() - t0, 0.05)
    rows = []
    now = time.time()
    for pid, (p, c0, io0) in first.items():
        try:
            with p.oneshot():
                ct = p.cpu_times()
                rss = p.memory_info().rss
                try:
                    io = p.io_counters()
                    io = (io.read_bytes, io.write_bytes)
                except (psutil.Error, AttributeError):
                    io = None
                cmd = p.cmdline()
                kernel = not cmd and p.ppid() in (0, 2)
                kind, label = _origin(pid, names, kernel or pid == 2)
                rows.append(dict(
                    pid=pid, name=p.name(), user=p.username(), cmd=(" ".join(cmd).replace("\n", " ") if cmd else f"[{p.name()}]")[:200],
                    cpu=max(0.0, (ct.user + ct.system - c0) / dt * 100), mem=rss, pss=_pss(pid) or rss,
                    mem_pct=rss / vm_total * 100, threads=p.num_threads(), age=max(0, int(now - p.create_time())),
                    status=p.status(), kind=kind, origin=label,
                    io_r=(io[0] - io0[0]) / dt if io and io0 else None, io_w=(io[1] - io0[1]) / dt if io and io0 else None))
        except (psutil.Error, OSError):
            pass
    for r in rows:
        r["cpu_total"] = r["cpu"] / ncpu
    grp = {}
    for r in rows:
        label = f'{r["origin"]} · {r["name"]}' if r["kind"] == "session" else r["origin"]
        g = grp.setdefault((r["kind"], label), dict(kind=r["kind"], origin=label, procs=0, threads=0, cpu=0.0,
                                                          mem=0, pss=0, io_r=0.0, io_w=0.0, top=None, top_cpu=-1))
        g["procs"] += 1
        g["threads"] += r["threads"]
        g["cpu"] += r["cpu"]
        g["mem"] += r["mem"]
        g["pss"] += r["pss"]
        g["io_r"] += r["io_r"] or 0
        g["io_w"] += r["io_w"] or 0
        if r["cpu"] + r["mem"] / 1e12 > g["top_cpu"]:
            g["top_cpu"], g["top"] = r["cpu"] + r["mem"] / 1e12, r["cmd"][:120]
    groups = sorted(grp.values(), key=lambda g: -g["cpu"])
    for g in groups:
        g.pop("top_cpu")
        g["cpu_total"] = g["cpu"] / ncpu
        g["mem_pct"] = g["pss"] / vm_total * 100
    pick = {}
    for key in ("cpu", "mem"):
        for r in sorted(rows, key=lambda r: -r[key])[:limit]:
            pick[r["pid"]] = r
    for r in sorted(rows, key=lambda r: -((r["io_r"] or 0) + (r["io_w"] or 0)))[:limit]:
        if (r["io_r"] or 0) + (r["io_w"] or 0) > 0:
            pick[r["pid"]] = r
    by_state = collections.Counter(r["status"] for r in rows)
    totals = dict(procs=len(rows), threads=sum(r["threads"] for r in rows), running=by_state.get("running", 0),
                  sleeping=by_state.get("sleeping", 0) + by_state.get("idle", 0), blocked=by_state.get("disk-sleep", 0),
                  zombie=by_state.get("zombie", 0), ncpu=ncpu, window=round(dt, 2),
                  io_r=sum(r["io_r"] or 0 for r in rows), io_w=sum(r["io_w"] or 0 for r in rows))
    return dict(procs=sorted(pick.values(), key=lambda r: -r["cpu"]), groups=groups, totals=totals,
                by_cpu=sorted(rows, key=lambda r: -r["cpu"])[:n], by_mem=sorted(rows, key=lambda r: -r["mem"])[:n])


def network():
    addrs = psutil.net_if_addrs()
    stats = psutil.net_if_stats()
    io = psutil.net_io_counters(pernic=True)
    out = []
    for name, st in stats.items():
        if name == "lo" or name.startswith(("veth", "br-")):
            continue
        ips = [a.address for a in addrs.get(name, []) if a.family in (socket.AF_INET, socket.AF_INET6)]
        c = io.get(name)
        out.append(dict(name=name, up=st.isup, speed=st.speed, ips=ips, rx=c.bytes_recv if c else 0,
                        tx=c.bytes_sent if c else 0, errin=c.errin if c else 0, errout=c.errout if c else 0,
                        public=name == CFG["public_iface"]))
    return out


def overview():
    vm, sw = psutil.virtual_memory(), psutil.swap_memory()
    load = os.getloadavg()
    boot = psutil.boot_time()
    cores = psutil.cpu_count()
    return dict(
        hostname=socket.getfqdn(), os=_os_name(), kernel=platform.release(), arch=platform.machine(),
        uptime=uptime_str(time.time() - boot), uptime_seconds=int(time.time() - boot), boot_time=boot,
        cpu=dict(percent=psutil.cpu_percent(None), cores=cores, per_core=psutil.cpu_percent(None, percpu=True),
                 freq=(psutil.cpu_freq().current if psutil.cpu_freq() else None)),
        load=dict(l1=load[0], l5=load[1], l15=load[2], cores=cores),
        memory=dict(total=vm.total, used=vm.total - vm.available, available=vm.available, cached=getattr(vm, "cached", 0),
                    percent=vm.percent, swap_total=sw.total, swap_used=sw.used, swap_percent=sw.percent),
        disks=disks(), raid=raid(), temps=temps(), network=network(),
        users=[dict(name=u.name, terminal=u.terminal, host=u.host, started=u.started) for u in psutil.users()],
    )


def _os_name():
    try:
        return re.search(r'PRETTY_NAME="(.*)"', open("/etc/os-release").read()).group(1)
    except Exception:
        return platform.platform()


@bp.get("/overview")
def api_overview():
    return jsonify(overview())


@bp.get("/hardware")
def api_hardware():
    return jsonify(info=hardware_info(), smart=smart(), raid=raid(), temps=temps())


@bp.get("/processes")
def api_processes():
    return jsonify(top_processes())


@bp.get("/updates")
def api_updates():
    return jsonify(updates())


@bp.post("/updates/refresh")
@admin_only
def api_updates_refresh():
    run(["apt-get", "update", "-q"], timeout=120)
    updates.clear()
    return jsonify(updates())


def cpu_pressure():
    try:
        for l in open("/proc/pressure/cpu"):
            if l.startswith("some"):
                return float(dict(x.split("=") for x in l.split()[1:])["avg60"])
    except (OSError, KeyError, ValueError):
        pass
    return None


TEMP_WINDOW = 300
TEMP_CLEAR_MARGIN = 5
_temp_hist = collections.deque(maxlen=600)
_temp_state = {"warn": False}


def temp_status(hot, warn, now=None, hist=None, state=None):
    now = time.time() if now is None else now
    hist = _temp_hist if hist is None else hist
    state = _temp_state if state is None else state
    hist.append((now, hot))
    vals = [v for ts, v in hist if now - ts <= TEMP_WINDOW]
    avg = sum(vals) / len(vals)
    if len(vals) < 3:
        return "ok", f"{hot:.0f}°C"
    if state["warn"]:
        state["warn"] = avg >= warn - TEMP_CLEAR_MARGIN
    else:
        state["warn"] = avg >= warn
    return ("warn" if state["warn"] else "ok"), f"{hot:.0f}°C (Ø {TEMP_WINDOW // 60} Min.: {avg:.0f}°C)"


def checks():
    t = CFG["thresholds"]
    res = []
    load1 = os.getloadavg()[0]
    cores = psutil.cpu_count()
    st = "crit" if load1 >= cores * t["load_crit_factor"] else "warn" if load1 >= cores * t["load_warn_factor"] else "ok"
    msg = f"Load {load1:.2f} on {cores} cores"
    psi = cpu_pressure()
    if st != "ok" and psi is not None:
        msg += f" · CPU-Druck {psi:.0f} %"
        if psi < t.get("cpu_pressure_warn", 25):
            st = "ok"
            msg += " (load comes from low-priority background processes, other services do not wait)"
        elif psi < t.get("cpu_pressure_crit", 60) and st == "crit":
            st = "warn"
    res.append(dict(id="sys.load", group="System", name="CPU-Last", status=st, message=msg, value=load1))
    cs = config.STATUS
    res.append(dict(id="sys.config", group="Manager", name="Konfiguration (config.json)",
                    status="warn" if cs["error"] or cs["restart_needed"] or cs.get("unknown") else "ok",
                    message=(f"config.json invalid, keeping previous values: {cs['error']}" if cs["error"] else
                             "Unknown setting(s) in config.json (no effect, typo or wrong nesting?): " +
                             ", ".join(cs["unknown"]) if cs.get("unknown") else
                             f"Change to {', '.join(cs['restart_needed'])} only takes effect after a restart" if cs["restart_needed"] else
                             "loaded " + time.strftime("%H:%M:%S", time.localtime(cs["loaded"] or time.time())) + ", changes are picked up automatically")))
    vm = psutil.virtual_memory()
    res.append(dict(id="sys.mem", group="System", name="Arbeitsspeicher",
                    status=level(vm.percent, t["mem_warn"], t["mem_crit"]),
                    message=f"{vm.percent:.0f}% used ({human_bytes(vm.total - vm.available)} of {human_bytes(vm.total)})"))
    sw = psutil.swap_memory()
    if sw.total:
        res.append(dict(id="sys.swap", group="System", name="Swap", status=level(sw.percent, t["swap_warn"], t["swap_crit"]),
                        message=f"{sw.percent:.0f}% used"))
    for d in disks():
        res.append(dict(id=f"sys.disk.{d['mount']}", group="Storage", name=f"Disk {d['mount']}", status=d["status"],
                        message=f"{d['percent']:.0f}% used, {human_bytes(d['free'])} free"))
    for a in raid():
        msg = f"{a['level']} {a['health']}" + (f", {a['sync']['action']} {a['sync']['percent']}%" + (f", about {a['sync']['finish']} left" if a["sync"]["action"] == "check" else "") if a["sync"] else "")
        res.append(dict(id=f"sys.raid.{a['name']}", group="Storage", name=f"RAID {a['name']}", status=a["status"], message=msg))
    for s in smart():
        res.append(dict(id=f"sys.smart.{s['device']}", group="Storage", name=f"SMART {s['device']}", status=s["status"],
                        message=("Healthy" if s.get("passed") else "Check failed" if s.get("passed") is False
                                 else s.get("error", "unknown")) + (f", {s['temp']}°C" if s.get("temp") else "")))
    tp = temps()
    hot = max((x["current"] for x in tp if x["chip"] in ("coretemp", "k10temp") or "Package" in x["label"]), default=None)
    if hot is not None:
        st, msg = temp_status(hot, t["temp_warn"])
        res.append(dict(id="sys.temp", group="System", name="CPU-Temperatur", status=st, message=msg))
    up = updates()
    res.append(dict(id="sys.updates", group="System", name="Systemupdates",
                    status="warn" if up["security"] else "ok",
                    message=f"{up['count']} available ({up['security']} security)" + (", reboot needed" if up["reboot_required"] else "")))
    r = run(["systemctl", "--failed", "--no-legend", "--plain"], sudo=False)
    failed = [l.split()[0] for l in r.out.splitlines() if l.strip()]
    res.append(dict(id="sys.failed", group="System", name="Failed units", status="warn" if failed else "ok",
                    message=", ".join(failed) if failed else "none"))
    return res
