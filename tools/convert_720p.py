#!/usr/bin/env python3
"""Re-encode videos to x265/HEVC, optionally scaling 1080p down to 720p. The result is always an MKV.

Modes (--mode):
  scale  (default)  1080p files to 720p, codec x265; the file name changes 1080p -> 720p and x264 -> x265
  codec             keep the resolution, only switch the codec to x265

For each file: probe with ffprobe, encode next to the original as <name>.mkv.convert720.part, verify the result
(codec, resolution, duration, audio and subtitle tracks, size, sample decode), and only then move the original away
(--backup-dir) or delete it (--delete) and put the new file in its place. Sidecar files (.srt, .nfo, .jpg) are renamed
along. Audio, subtitles, chapters, attachments and metadata are copied unchanged, owner and permissions are kept.

Examples:
  ./convert_720p.py /srv/media/Series/Show --backup-dir /srv/media/_backup_1080p --dry-run
  sudo ./convert_720p.py /srv/media/Movies --delete --limit 1
  sudo ./convert_720p.py /srv/media/Series --mode codec --delete --crf 24 --preset fast

Runs with low priority (nice/ionice). For long runs start it in `screen`. Ctrl+C is safe at any time: the original
stays untouched and partial files are removed.
"""
import argparse
import fcntl
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import threading
import time
from pathlib import Path

PART_SUFFIX = ".convert720.part"
LOCK_FILE = f"/tmp/convert_720p.{os.getuid()}.lock"
TARGET_W, TARGET_H = 1280, 720
CONVERT_EXT = {".mkv", ".mp4", ".m4v", ".avi", ".mov", ".mpg", ".mpeg"}
OLD_CODECS = {"h264", "mpeg4", "mpeg2video", "mpeg1video", "msmpeg4v1", "msmpeg4v2", "msmpeg4v3", "vc1", "wmv1", "wmv2", "wmv3"}
GIB = 1024 ** 3

JSON_MODE = False
USE_COLOR = sys.stdout.isatty()
C = lambda code, s: f"\033[{code}m{s}\033[0m" if USE_COLOR and not JSON_MODE else s
green, red, yellow, cyan, dim, bold = (lambda s: C(32, s), lambda s: C(31, s), lambda s: C(33, s),
                                       lambda s: C(36, s), lambda s: C(2, s), lambda s: C(1, s))

STOP = {"flag": False, "proc": None, "count": 0}


def say(*a, **k):
    if not JSON_MODE:
        print(*a, **k)


def ev(kind, **kw):
    if JSON_MODE:
        sys.stdout.write(json.dumps({"ev": kind, **kw}, ensure_ascii=False) + "\n")
        sys.stdout.flush()


RES_RE = re.compile(r"1080p", re.I)
H264_RE = re.compile(r"(?<![0-9A-Za-z])([xXhH])([._ -]?)264(?![0-9])")
AVC_RE = re.compile(r"(?<![0-9A-Za-z])(avc)(?![0-9A-Za-z])", re.I)
XVID_RE = re.compile(r"(?<![0-9A-Za-z])(xvid|divx)(?![0-9A-Za-z])", re.I)


def _avc(m):
    t = m.group(1)
    return "HEVC" if t.isupper() else "hevc" if t.islower() else "Hevc"


def _xvid(m):
    return "X265" if m.group(1).isupper() else "x265"


def new_name(name, mode="scale", src_codec="h264"):
    n = name
    if mode == "scale":
        n = RES_RE.sub("720p", n)
    if src_codec != "hevc":
        n = H264_RE.sub(lambda m: m.group(1) + m.group(2) + "265", n)
        n = AVC_RE.sub(_avc, n)
        n = XVID_RE.sub(_xvid, n)
    stem, ext = os.path.splitext(n)
    if ext.lower() in CONVERT_EXT and ext.lower() != ".mkv":
        n = stem + ".mkv"
    return n


def human(n):
    n = float(n)
    for u in ("B", "KiB", "MiB", "GiB", "TiB"):
        if abs(n) < 1024 or u == "TiB":
            return f"{n:.0f} {u}" if u == "B" else f"{n:.1f} {u}"
        n /= 1024


def hms(sec):
    if sec is None or sec < 0 or sec != sec or sec == float("inf"):
        return "--:--"
    sec = int(sec)
    h, r = divmod(sec, 3600)
    m, s = divmod(r, 60)
    return f"{h}:{m:02d}:{s:02d}" if h else f"{m:02d}:{s:02d}"


def bar(frac, width):
    frac = max(0.0, min(1.0, frac))
    full = int(frac * width)
    return "█" * full + "░" * (width - full)


def trunc(s, width):
    return s if len(s) <= width else "…" + s[-(width - 1):]


class Logger:
    def __init__(self, path):
        self.fh = open(path, "a", encoding="utf-8")

    def __call__(self, level, msg):
        self.fh.write(f"{time.strftime('%Y-%m-%d %H:%M:%S')} [{level}] {msg}\n")
        self.fh.flush()


def probe(path):
    r = subprocess.run(["ffprobe", "-v", "error", "-print_format", "json", "-show_streams", "-show_format", str(path)],
                       capture_output=True, text=True)
    if r.returncode != 0:
        raise RuntimeError(r.stderr.strip() or "ffprobe failed")
    d = json.loads(r.stdout)
    streams = d.get("streams", [])
    vids = [s for s in streams if s.get("codec_type") == "video" and not s.get("disposition", {}).get("attached_pic")]
    if not vids:
        raise RuntimeError("no video track found")
    v = vids[0]
    dur = float(d.get("format", {}).get("duration") or v.get("duration") or 0)
    return dict(
        width=int(v.get("width", 0)), height=int(v.get("height", 0)), codec=v.get("codec_name"), pix_fmt=v.get("pix_fmt", ""),
        transfer=v.get("color_transfer", ""), duration=dur, size=int(d.get("format", {}).get("size") or 0),
        audio=sum(1 for s in streams if s.get("codec_type") == "audio"),
        subs=sum(1 for s in streams if s.get("codec_type") == "subtitle"),
        sub_codecs=[s.get("codec_name") for s in streams if s.get("codec_type") == "subtitle"],
        bit_depth=10 if "10" in v.get("pix_fmt", "") else 8)


def classify(info, args):
    w, h = info["width"], info["height"]
    if info["duration"] <= 0:
        return False, "duration unknown"
    if info["transfer"] in ("smpte2084", "arib-std-b67") and not args.include_hdr:
        return False, "HDR (allowed with --include-hdr, tone mapping not included)"
    if args.mode == "codec":
        if info["codec"] == "hevc":
            return False, "already x265/HEVC"
        if info["codec"] not in OLD_CODECS:
            return False, f"codec {info['codec']} (not converted)"
        return True, "Codec -> x265"
    if w > 2100 or h > 1300:
        return (False, "4K/UHD (allowed with --include-4k)") if not args.include_4k else (True, "4K")
    if not (w >= 1700 or h >= 900):
        return False, f"already {w}x{h}"
    return True, "1080p-Klasse"


def est_saving(info, mode):
    c = info.get("codec")
    if mode == "codec":
        return 0.40 if c == "h264" else 0.50 if c in OLD_CODECS else 0.0
    return 0.62 if c == "h264" else 0.65 if c in OLD_CODECS else 0.35


def build_cmd(src, tmp, info, args):
    ten = args.ten_bit or (args.mode == "codec" and info["bit_depth"] == 10)
    pix = "yuv420p10le" if ten else "yuv420p"
    cmd = []
    if shutil.which("nice"):
        cmd += ["nice", "-n", "19"]
    if shutil.which("ionice"):
        cmd += ["ionice", "-c", "3"]
    cmd += ["ffmpeg", "-hide_banner", "-nostdin", "-y", "-v", "error", "-progress", "pipe:1", "-nostats"]
    if Path(src).suffix.lower() in (".avi", ".mpg", ".mpeg"):
        cmd += ["-fflags", "+genpts"]
    cmd += ["-i", str(src),
            "-map", "0:v:0", "-map", "0:a?", "-map", "0:s?", "-map", "0:t?", "-map_chapters", "0", "-map_metadata", "0",
            "-c", "copy", "-c:v:0", "libx265", "-preset", args.preset, "-crf", str(args.crf), "-pix_fmt", pix]
    for i, sc in enumerate(info.get("sub_codecs", [])):
        if sc == "mov_text":
            cmd += [f"-c:s:{i}", "srt"]
    if args.mode == "scale":
        cmd += ["-vf", f"scale=w={TARGET_W}:h={TARGET_H}:force_original_aspect_ratio=decrease:force_divisible_by=2:flags=lanczos"]
    cmd += ["-x265-params", f"pools={args.threads}:log-level=error", "-max_muxing_queue_size", "2048",
            "-f", "matroska", str(tmp)]
    return cmd


class Progress:
    def __init__(self):
        self.drawn = False
        self.last_plain = 0

    def draw(self, l1, l2):
        if JSON_MODE:
            return
        if USE_COLOR:
            if self.drawn:
                sys.stdout.write("\033[2A")
            sys.stdout.write("\r\033[K" + l1 + "\n\r\033[K" + l2 + "\n")
            sys.stdout.flush()
            self.drawn = True
        elif time.time() - self.last_plain > 30:
            print(l1 + " | " + l2, flush=True)
            self.last_plain = time.time()

    def done(self):
        self.drawn = False


def encode(src, tmp, info, args, idx, total, stats, prog):
    cmd = build_cmd(src, tmp, info, args)
    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, bufsize=1)
    STOP["proc"] = proc
    t0 = time.time()
    cols = shutil.get_terminal_size((100, 20)).columns
    state = dict(out_time=0.0, fps=0.0, speed="", size=0)
    err_lines = []

    def drain():
        for l in proc.stderr:
            err_lines.append(l.rstrip())
    th = threading.Thread(target=drain, daemon=True)
    th.start()
    last = 0
    for line in proc.stdout:
        k, _, v = line.strip().partition("=")
        if k in ("out_time_us", "out_time_ms"):
            try:
                state["out_time"] = max(0.0, int(v) / 1_000_000)
            except ValueError:
                pass
        elif k == "fps":
            try:
                state["fps"] = float(v or 0)
            except ValueError:
                pass
        elif k == "speed":
            state["speed"] = v.strip()
        elif k == "total_size":
            state["size"] = int(v) if v.isdigit() else state["size"]
        elif k == "progress":
            now = time.time()
            if now - last >= (2.0 if JSON_MODE else 0.5) or v == "end":
                last = now
                frac = min(1.0, state["out_time"] / info["duration"]) if info["duration"] else 0
                el = now - t0
                eta = el / frac - el if frac > 0.01 else None
                est = state["size"] / frac if frac > 0.02 else 0
                done_media = stats["media_done"] + state["out_time"]
                el_total = stats["enc_time"] + el
                tp = done_media / el_total if el_total > 5 else 0
                rest_eta = (stats["media_total"] - done_media) / tp if tp > 0 else None
                overall = done_media / stats["media_total"] if stats["media_total"] else 0
                ev("progress", idx=idx, total=total, frac=round(frac, 4), fps=state["fps"], speed=state["speed"],
                   elapsed=round(el), eta=None if eta is None else round(eta), out_size=state["size"], est_size=round(est),
                   overall_frac=round(overall, 4), overall_eta=None if rest_eta is None else round(rest_eta),
                   saved=stats["saved"], done=stats["done"], failed=stats["failed"], skipped=stats["skipped"])
                if not JSON_MODE:
                    width = max(10, min(40, cols - 75))
                    l1 = (f"{cyan(f'[{idx}/{total}]')} {bar(frac, width)} {bold(f'{frac * 100:5.1f}%')}  "
                          f"{state['fps']:5.1f} fps  {state['speed']:>6}  vergangen {hms(el)}  ETA {hms(eta)}  "
                          f"{human(state['size'])}" + (f" (~{human(est)})" if est else ""))
                    l2 = (f"Gesamt: {bar(overall, width)} {overall * 100:5.1f}%  "
                          f"done {stats['done']}  skipped {stats['skipped']}  failed {stats['failed']}  "
                          f"gespart {green(human(stats['saved']))}  Rest-ETA {hms(rest_eta)}")
                    prog.draw(trunc(l1, cols + 20), trunc(l2, cols + 20))
    rc = proc.wait()
    th.join(timeout=2)
    STOP["proc"] = None
    stats["enc_time"] += time.time() - t0
    stats["media_done"] += info["duration"] if rc == 0 else state["out_time"]
    return rc, "\n".join(err_lines[-8:])


def decode_test(path, start, length):
    cmd = ["ffmpeg", "-v", "error", "-nostdin", "-ss", str(max(0, start)), "-i", str(path), "-t", str(length), "-f", "null", "-"]
    r = subprocess.run((["nice", "-n", "19"] if shutil.which("nice") else []) + cmd, capture_output=True, text=True)
    return r.returncode == 0 and not r.stderr.strip(), r.stderr.strip()[:200]


def validate(src_info, tmp, args):
    try:
        o = probe(tmp)
    except Exception as e:
        return False, f"Output not readable: {e}"
    if o["codec"] != "hevc":
        return False, f"Video codec is {o['codec']}, not hevc"
    if args.mode == "scale":
        if o["width"] > TARGET_W or o["height"] > TARGET_H or o["width"] < 16:
            return False, f"unexpected resolution {o['width']}x{o['height']}"
    elif (o["width"], o["height"]) != (src_info["width"], src_info["height"]):
        return False, f"Resolution changed ({o['width']}x{o['height']} instead of {src_info['width']}x{src_info['height']})"
    tol = max(2.0, src_info["duration"] * 0.005)
    if abs(o["duration"] - src_info["duration"]) > tol:
        return False, f"Duration differs ({o['duration']:.1f}s instead of {src_info['duration']:.1f}s)"
    if o["audio"] != src_info["audio"]:
        return False, f"Audio tracks: {o['audio']} instead of {src_info['audio']}"
    if o["subs"] != src_info["subs"]:
        return False, f"Subtitle tracks: {o['subs']} instead of {src_info['subs']}"
    if o["size"] < max(50 * 1024, src_info["size"] * 0.02):
        return False, "Output suspiciously small"
    need = src_info["size"] * (1 - args.min_saving / 100)
    if o["size"] > need:
        return False, (f"not small enough ({human(o['size'])} instead of under {human(need)}; "
                       f"--min-saving {args.min_saving}%), original stays")
    if args.deep_verify:
        r = subprocess.run((["nice", "-n", "19"] if shutil.which("nice") else []) +
                           ["ffmpeg", "-v", "error", "-nostdin", "-i", str(tmp), "-f", "null", "-"], capture_output=True, text=True)
        if r.returncode != 0 or r.stderr.strip():
            return False, "Decode error (full test):  " + r.stderr.strip()[:200]
    else:
        d = src_info["duration"]
        for start, length in ((0, 20), (max(0, d / 2 - 10), 20), (max(0, d - 30), 30)):
            ok, msg = decode_test(tmp, start, length)
            if not ok:
                return False, f"Decode error from  {start:.0f}s: {msg}"
    return True, f"{o['width']}x{o['height']} hevc, {human(o['size'])}"


def sidecars(src):
    out = []
    for p in src.parent.iterdir():
        if p.is_file() and p != src and p.name.startswith(src.stem + ".") and p.suffix.lower() not in CONVERT_EXT \
                and not p.name.endswith(PART_SUFFIX):
            out.append(p)
    return out


def finalize(src, tmp, rel, st, args, info):
    nm = lambda n: new_name(n, args.mode, info["codec"])
    dst = src.with_name(nm(src.name))
    if os.geteuid() == 0:
        os.chown(tmp, st.st_uid, st.st_gid)
    os.chmod(tmp, st.st_mode & 0o7777)
    os.utime(tmp, (st.st_atime, st.st_mtime))
    side = sidecars(src) if dst != src else []
    if args.backup_dir:
        dest = Path(args.backup_dir) / rel
        dest.parent.mkdir(parents=True, exist_ok=True)
        if dest.exists():
            dest = dest.with_name(dest.stem + f".{int(time.time())}" + dest.suffix)
        shutil.move(str(src), str(dest))
        os.replace(tmp, dst)
        action = f"Original saved:  {dest}"
    else:
        os.replace(tmp, dst)
        if dst != src:
            src.unlink()
        action = "original replaced (deleted)"
    renamed = []
    for p in side:
        target = p.with_name(nm(p.name))
        if target != p and not target.exists():
            p.rename(target)
            renamed.append(target.name)
    if dst != src:
        action += f"; renamed: {dst.name}"
    if renamed:
        action += f"; {len(renamed)} Begleitdatei(en) umbenannt"
    return action, dst


def collect(root, args):
    backup = Path(args.backup_dir).resolve() if args.backup_dir else None
    if args.files_from:
        files = []
        rr = root.resolve()
        for line in Path(args.files_from).read_text(encoding="utf-8").splitlines():
            p = Path(line.strip())
            if not line.strip() or p.suffix.lower() not in CONVERT_EXT or not p.is_file():
                continue
            if rr not in p.resolve().parents:
                continue
            files.append(p)
        return sorted(set(files))
    files = []
    it = root.rglob("*") if not args.no_recursive else root.glob("*")
    for p in it:
        if p.suffix.lower() not in CONVERT_EXT or not p.is_file() or p.name.startswith("."):
            continue
        if backup and backup in p.resolve().parents:
            continue
        files.append(p)
    return sorted(files)


def handle_sigint(sig, frame):
    STOP["count"] += 1
    STOP["flag"] = True
    if STOP["proc"] and STOP["proc"].poll() is None:
        STOP["proc"].terminate()
    if STOP["count"] >= 2:
        os._exit(130)
    say("\n" + yellow("Cancel requested, stopping the running encode, original stays unchanged... (Ctrl+C again = immediately)"))


def fail(msg, code=1):
    if JSON_MODE:
        ev("error", message=msg)
        sys.exit(code)
    sys.exit(red(msg))


def main():
    global JSON_MODE
    ap = argparse.ArgumentParser(description="Convert videos to x265 (optionally 1080p -> 720p)",
                                 formatter_class=argparse.RawDescriptionHelpFormatter, epilog=__doc__)
    ap.add_argument("folder", help="folder with video files (mkv/mp4/avi, searched recursively)")
    ap.add_argument("--mode", choices=["scale", "codec"], default="scale",
                    help="scale: 1080p -> 720p + x265 (default); codec: keep the resolution, x264 -> x265")
    g = ap.add_argument_group("What to do with the original (one option is required unless --dry-run)")
    g.add_argument("--backup-dir", metavar="DIR", help="move the original here after verification (folder structure is kept)")
    g.add_argument("--delete", action="store_true", help="delete the original after verification")
    q = ap.add_argument_group("Quality / performance")
    q.add_argument("--crf", type=int, default=23, help="x265 quality, lower is better and larger (default 23)")
    q.add_argument("--preset", default="medium", choices=["ultrafast", "superfast", "veryfast", "faster", "fast", "medium", "slow", "slower"],
                   help="x265 preset (default medium; fast is much faster)")
    q.add_argument("--threads", type=int, default=max(2, (os.cpu_count() or 4) // 2), help="x265 threads (default: half the CPU count)")
    q.add_argument("--ten-bit", action="store_true", help="10-bit output (less banding, not every device plays it directly)")
    f = ap.add_argument_group("Auswahl / Sicherheit")
    f.add_argument("--dry-run", action="store_true", help="only show what would happen")
    f.add_argument("--limit", type=int, default=0, help="convert at most N files (for testing)")
    f.add_argument("--no-recursive", action="store_true", help="do not search subfolders")
    f.add_argument("--files-from", metavar="LIST", help="only the files from this text file (one path per line, inside FOLDER)")
    f.add_argument("--min-saving", type=float, default=10.0, help="result must be at least X %% smaller, otherwise the original stays (default 10)")
    f.add_argument("--deep-verify", action="store_true", help="decode the result completely (slow but the most thorough check)")
    f.add_argument("--include-4k", action="store_true", help="also convert 4K files (scale mode only; default: skip)")
    f.add_argument("--include-hdr", action="store_true", help="also convert HDR files (colours may look flat, no tone mapping)")
    f.add_argument("--yes", "-y", action="store_true", help="do not ask before starting")
    ap.add_argument("--json-progress", action="store_true", help="machine-readable JSON lines instead of the status display (for the Server Manager)")
    ap.add_argument("--log", default=str(Path(__file__).resolve().with_name("convert_720p.log")), help="Logdatei")
    args = ap.parse_args()
    JSON_MODE = args.json_progress
    if JSON_MODE:
        args.yes = True

    root = Path(args.folder)
    if not root.is_dir():
        fail(f"Folder not found: {root}")
    for tool in ("ffmpeg", "ffprobe"):
        if not shutil.which(tool):
            fail(f"{tool} not found")
    if not args.dry_run and not args.delete and not args.backup_dir:
        fail("Please decide what happens to the original: --backup-dir DIR or --delete (or try --dry-run first)")
    if args.delete and args.backup_dir:
        fail("--delete and --backup-dir cannot be combined")
    if args.backup_dir:
        bd = Path(args.backup_dir).resolve()
        if bd == root.resolve():
            fail("The backup folder must not be the source folder itself")
    log = Logger(args.log)

    try:
        lockfh = open(LOCK_FILE, "w")
    except OSError as e:
        fail(f"Lock file {LOCK_FILE} could not be created: {e}")
    try:
        fcntl.flock(lockfh, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        fail("A conversion is already running (lock file " + LOCK_FILE + ")")

    signal.signal(signal.SIGINT, handle_sigint)
    signal.signal(signal.SIGTERM, handle_sigint)

    for p in root.rglob("*" + PART_SUFFIX):
        if not args.dry_run:
            p.unlink(missing_ok=True)
            say(dim(f"Leftover of an aborted run removed:  {p.name}"))

    files = collect(root, args)
    say(bold(f"Analysiere {len(files)} Videodatei(en) in {root} …"))
    todo, skipped = [], []
    for i, p in enumerate(files, 1):
        if STOP["flag"]:
            break
        if USE_COLOR and not JSON_MODE:
            sys.stdout.write(f"\r\033[K{dim(f'  checking {i}/{len(files)}: ' + trunc(p.name, 70))}")
            sys.stdout.flush()
        try:
            info = probe(p)
        except Exception as e:
            skipped.append((p, f"not readable: {e}"))
            continue
        ok, why = classify(info, args)
        (todo if ok else skipped).append((p, info) if ok else (p, why))
    if USE_COLOR and not JSON_MODE:
        sys.stdout.write("\r\033[K")

    skip_reasons = {}
    for _, why in skipped:
        key = why.split(":")[0] if why.startswith("not readable") else why
        skip_reasons[key] = skip_reasons.get(key, 0) + 1
    total_size = sum(i["size"] for _, i in todo)
    total_dur = sum(i["duration"] for _, i in todo)
    est = sum(i["size"] * est_saving(i, args.mode) for _, i in todo)
    say(f"\n{bold('Analysis result')}: {green(str(len(todo)))} to convert ({human(total_size)}, {hms(total_dur)} runtime), "
        f"{len(skipped)} skipped")
    for why, n in sorted(skip_reasons.items(), key=lambda x: -x[1]):
        say(f"   · {n}× {why}")
    if todo:
        say(f"   estimated saving: ~{human(est)} (rough estimate at CRF {args.crf}, depends a lot on the material)")
    ev("analysis", files=len(files), todo=len(todo), skipped=len(skipped), skip_reasons=skip_reasons, size=total_size,
       duration=total_dur, est_saving=round(est))
    if args.dry_run or not todo:
        for p, info in todo[:50]:
            nn = new_name(p.name, args.mode, info["codec"])
            say(f"   {info['width']}x{info['height']} {info['codec']:5} {human(info['size']):>10}  {p.relative_to(root)}"
                + (f"  {dim('→ ' + nn)}" if nn != p.name else "")
                + (red("  ⚠ Target name already exists, skipping") if nn != p.name and p.with_name(nn).exists() else ""))
        if len(todo) > 50:
            say(f"   ... and {len(todo) - 50} more")
        say(dim("(dry run, nothing was changed)") if args.dry_run else "")
        ev("summary", done=0, failed=0, skipped=len(skipped), saved=0, duration=0, aborted=False, dry_run=bool(args.dry_run))
        return
    if args.limit:
        todo = todo[:args.limit]
        total_dur = sum(i["duration"] for _, i in todo)
    mode_txt = f"original -> {args.backup_dir}" if args.backup_dir else red("original is DELETED after verification")
    label = "1080p → 720p + x265" if args.mode == "scale" else "codec -> x265 (resolution stays)"
    say(f"\nModus: {label}, CRF {args.crf}, Preset {args.preset}, {args.threads} Threads, {'10' if args.ten_bit else '8'}-Bit, {mode_txt}")
    if not args.yes:
        if not sys.stdin.isatty() or input("Start? [y/N] ").strip().lower() not in ("y", "yes"):
            sys.exit("Abgebrochen.")

    stats = dict(done=0, failed=0, skipped=len(skipped), saved=0, media_done=0.0, media_total=total_dur, enc_time=0.0)
    prog = Progress()
    t_start = time.time()
    log("INFO", f"Start: {len(todo)} files in {root}, mode={args.mode} crf={args.crf} preset={args.preset} delete={args.delete} backup={args.backup_dir}")
    ev("start", total=len(todo), media_total=total_dur, mode=args.mode)
    say()
    for idx, (src, info) in enumerate(todo, 1):
        if STOP["flag"]:
            break
        rel = src.relative_to(root)
        tmp = src.with_name(src.name + PART_SUFFIX)
        st = src.stat()
        nn = new_name(src.name, args.mode, info["codec"])
        dst = src.with_name(nn)
        ev("file_start", idx=idx, total=len(todo), path=str(rel), name=src.name, new_name=nn, size=info["size"],
           width=info["width"], height=info["height"], codec=info["codec"], duration=info["duration"])
        if dst != src and dst.exists():
            msg = f"Target name already exists: {dst.name}"
            say(red(f"\n✖ {rel}: {msg}") + "   -> skipped")
            log("ERROR", f"{rel}: {msg}")
            stats["failed"] += 1
            ev("file_fail", idx=idx, path=str(rel), error=msg)
            continue
        free = shutil.disk_usage(src.parent).free
        if free < info["size"] * 0.6 + GIB:
            msg = f"not enough free space ({human(free)})"
            say(red(f"\n✖ {rel}: {msg}"))
            log("ERROR", f"{rel}: {msg}")
            stats["failed"] += 1
            ev("file_fail", idx=idx, path=str(rel), error=msg)
            continue
        say(bold(f"{src.name}") + dim(f"   {info['width']}x{info['height']} {info['codec']} {human(info['size'])}  {hms(info['duration'])}"))
        prog.done()
        rc, err = encode(src, tmp, info, args, idx, len(todo), stats, prog)
        if STOP["flag"]:
            tmp.unlink(missing_ok=True)
            break
        if rc != 0:
            tmp.unlink(missing_ok=True)
            stats["failed"] += 1
            say(red(f"✖ Encoding failed: {err}"))
            log("ERROR", f"{rel}: ffmpeg rc={rc}: {err}")
            ev("file_fail", idx=idx, path=str(rel), error=f"Encoding failed: {err}")
            continue
        if not JSON_MODE:
            sys.stdout.write("   " + dim("checking result...") + "\r")
            sys.stdout.flush()
        ev("verify", idx=idx)
        ok, msg = validate(info, tmp, args)
        if not ok:
            tmp.unlink(missing_ok=True)
            stats["failed"] += 1
            say(red(f"✖ Verification failed: {msg}") + "   -> original unchanged")
            log("ERROR", f"{rel}: validation failed: {msg}")
            ev("file_fail", idx=idx, path=str(rel), error=f"Verification failed: {msg}")
            continue
        new_size = tmp.stat().st_size
        try:
            action, final = finalize(src, tmp, rel, st, args, info)
        except Exception as e:
            tmp.unlink(missing_ok=True)
            stats["failed"] += 1
            say(red(f"✖ Replacing failed: {e}"))
            log("ERROR", f"{rel}: finalize: {e}")
            ev("file_fail", idx=idx, path=str(rel), error=f"Replacing failed: {e}")
            continue
        stats["done"] += 1
        stats["saved"] += info["size"] - new_size
        say(green(f"✔ {msg}") + dim(f"  (−{(1 - new_size / info['size']) * 100:.0f} %, {action})"))
        log("OK", f"{rel}: {human(info['size'])} -> {human(new_size)}; {action}")
        ev("file_ok", idx=idx, path=str(rel), new_path=str(final.relative_to(root)), new_name=final.name, old_size=info["size"],
           new_size=new_size, action=action, msg=msg, mode=args.mode, old_codec=info["codec"], duration=info["duration"])

    say()
    el = time.time() - t_start
    say(bold("Summary") + f": {green(str(stats['done']))} converted, {stats['skipped']} skipped, "
        f"{red(str(stats['failed'])) if stats['failed'] else '0'} failed · {green(human(stats['saved']))} saved · took {hms(el)}")
    log("INFO", f"End: ok={stats['done']} failed={stats['failed']} saved={human(stats['saved'])} took={hms(el)}")
    ev("summary", done=stats["done"], failed=stats["failed"], skipped=stats["skipped"], saved=stats["saved"],
       duration=round(el), aborted=bool(STOP["flag"]), dry_run=False)
    if STOP["flag"]:
        say(yellow("Run was cancelled; finished files stay converted, the current one stayed unchanged."))
        sys.exit(130)
    sys.exit(1 if stats["failed"] else 0)


if __name__ == "__main__":
    main()
