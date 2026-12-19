"""Unit tests for the plain logic (no access to a running server)."""
import collections
import os
import sys
import tempfile
import json
import time
import unittest
import unittest.mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("SM_DATA_DIR", tempfile.mkdtemp(prefix="sm-test-"))
os.environ["SM_NO_BG"] = "1"

from app import auth, util  # noqa: E402
from app.config import CFG  # noqa: E402
from app.modules import apache, configfiles, firewall  # noqa: E402

SAVE = """*filter
:INPUT ACCEPT [0:0]
:FORWARD DROP [0:0]
:DOCKER-USER - [0:0]
:f2b-sshd - [0:0]
[5:300] -A INPUT -p tcp -m multiport --dports 22 -j f2b-sshd
[0:0] -A INPUT -p tcp -m tcp --dport 38281 -j ACCEPT
[0:0] -A INPUT -i eno1 -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
[0:0] -A INPUT -s 203.0.113.7/32 -i eno1 -p tcp -m tcp --dport 9090 -j ACCEPT
[0:0] -A INPUT -i eno1 -p tcp -m multiport --dports 80,443 -j ACCEPT
[0:0] -A INPUT -i eno1 -j DROP
[0:0] -A f2b-sshd -s 6.6.6.6/32 -j REJECT --reject-with icmp-port-unreachable
[0:0] -A f2b-sshd -j RETURN
[0:0] -A DOCKER-USER -i eno1 -p udp -m udp --dport 5000 -j ACCEPT
[0:0] -A DOCKER-USER -i eno1 -j DROP
COMMIT
"""


class FirewallSim(unittest.TestCase):
    def setUp(self):
        self.ch = firewall.parse_save(SAVE)["filter"]

    def test_parse(self):
        self.assertEqual(self.ch["INPUT"]["policy"], "ACCEPT")
        self.assertEqual(len(self.ch["INPUT"]["rules"]), 6)
        self.assertEqual(self.ch["INPUT"]["rules"][0]["pkts"], 5)

    def test_bind_info_v4_mapped_is_ipv4(self):
        self.assertEqual(firewall._bind_info("[::ffff:0.0.0.0]:30120"), ("0.0.0.0", 30120))
        self.assertEqual(firewall._bind_info("[::]:443"), ("::", 443))
        self.assertEqual(firewall._bind_info("0.0.0.0:80"), ("0.0.0.0", 80))

    def test_open_port(self):
        v, _ = firewall.classify(self.ch, "INPUT", "tcp", 443, "eno1", 4)
        self.assertEqual(v, "open")

    def test_default_deny(self):
        v, _ = firewall.classify(self.ch, "INPUT", "tcp", 3306, "eno1", 4)
        self.assertEqual(v, "blocked")

    def test_restricted(self):
        v, d = firewall.classify(self.ch, "INPUT", "tcp", 9090, "eno1", 4)
        self.assertEqual(v, "restricted")
        self.assertIn("203.0.113.7", d)

    def test_banned_ip_is_rejected_but_world_passes_f2b(self):
        res, _ = firewall.simulate(self.ch, "INPUT", "tcp", 22, "eno1", "6.6.6.6")
        self.assertEqual(res, "REJECT")
        res, _ = firewall.simulate(self.ch, "INPUT", "tcp", 22, "eno1", "203.0.113.77")
        self.assertEqual(res, "DROP")

    def test_docker_user_chain(self):
        self.assertEqual(firewall.classify(self.ch, "DOCKER-USER", "udp", 5000, "eno1", 4)[0], "open")
        self.assertEqual(firewall.classify(self.ch, "DOCKER-USER", "tcp", 9000, "eno1", 4)[0], "blocked")

    def test_port_ranges(self):
        self.assertTrue(firewall._port_match("1000:2000", 1500))
        self.assertFalse(firewall._port_match("22,80", 443))


VHOST = """<VirtualHost *:80>
    ServerName example.org
    ServerAlias www.example.org
    DocumentRoot /var/www/example
    ErrorLog ${APACHE_LOG_DIR}/error_example.org.log
</VirtualHost>
<IfModule mod_ssl.c>
<VirtualHost *:443>
    ServerName example.org
    ProxyPass / http://127.0.0.1:3000/
    SSLCertificateFile /etc/letsencrypt/live/example.org/fullchain.pem
</VirtualHost>
</IfModule>
"""


class ApacheParse(unittest.TestCase):
    def test_parse_vhosts(self):
        with tempfile.NamedTemporaryFile("w", suffix=".conf", delete=False) as fh:
            fh.write(VHOST)
        blocks = apache.parse_file(fh.name)
        os.unlink(fh.name)
        self.assertEqual(len(blocks), 2)
        self.assertEqual(blocks[0]["aliases"], ["www.example.org"])
        self.assertEqual(blocks[1]["proxies"][0]["target"], "http://127.0.0.1:3000/")
        self.assertTrue(blocks[1]["cert"].endswith("fullchain.pem"))


class AuthTests(unittest.TestCase):
    def test_password_hash(self):
        h = auth.hash_password("correct horse battery")
        self.assertTrue(auth.verify_password("correct horse battery", h))
        self.assertFalse(auth.verify_password("wrong", h))

    def test_totp_rfc6238_vector(self):
        import base64
        secret = base64.b32encode(b"12345678901234567890").decode()
        self.assertEqual(auth.totp_code(secret, t=59), "287082")
        self.assertTrue(auth.totp_verify(secret, auth.totp_code(secret)))
        self.assertFalse(auth.totp_verify(secret, "000000"))


class ConfigRollback(unittest.TestCase):
    def test_invalid_change_is_rolled_back(self):
        d = tempfile.mkdtemp()
        path = os.path.join(d, "x.conf")
        open(path, "w").write("good = 1\n")
        entry = dict(id="test.x", path=path, validate=lambda p: (("bad" not in open(p).read()), "contains bad"),
                     apply=None, readonly=False, note="")
        ok, msg = configfiles.save_config(entry, "bad = 1\n", apply=False)
        self.assertFalse(ok)
        self.assertEqual(open(path).read(), "good = 1\n")
        ok, msg = configfiles.save_config(entry, "good = 2\n", apply=False)
        self.assertTrue(ok)
        self.assertEqual(open(path).read(), "good = 2\n")
        self.assertTrue(configfiles.list_backups("test.x"))

    def test_conflict_detection(self):
        d = tempfile.mkdtemp()
        path = os.path.join(d, "y.conf")
        open(path, "w").write("a\n")
        entry = dict(id="test.y", path=path, validate=None, apply=None, readonly=False, note="")
        ok, msg = configfiles.save_config(entry, "b\n", apply=False, base_mtime=1)
        self.assertFalse(ok)
        self.assertIn("changed", msg)


class Utils(unittest.TestCase):
    def test_safe_join(self):
        root = tempfile.mkdtemp()
        self.assertTrue(util.safe_join(root, "a/b").startswith(os.path.realpath(root)))
        with self.assertRaises(ValueError):
            util.safe_join(root, "../etc/passwd")
        with self.assertRaises(ValueError):
            util.safe_join(root, "a/../../etc")

    def test_validators(self):
        self.assertTrue(util.valid_domain("sub.example.org"))
        self.assertFalse(util.valid_domain("bad domain.org"))
        self.assertFalse(util.valid_domain("x;rm -rf.org"))

    def test_screen_command_validation(self):
        from app.modules import screenutil
        self.assertTrue(screenutil.valid_command("say hello"))
        self.assertFalse(screenutil.valid_command("say a\nstop"))
        self.assertFalse(screenutil.valid_command("say \\015stop"))


class MediaTools(unittest.TestCase):
    def setUp(self):
        import importlib.util
        spec = importlib.util.spec_from_file_location("conv", os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "tools", "convert_720p.py"))
        self.conv = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.conv)

    def test_names_scale(self):
        n = self.conv.new_name
        self.assertEqual(n("Show.S01E01.1080p.WEB.H264-GRP.mkv", "scale", "h264"), "Show.S01E01.720p.WEB.H265-GRP.mkv")
        self.assertEqual(n("Movie x264 1080P.mkv", "scale", "h264"), "Movie x265 720p.mkv")
        self.assertEqual(n("Film.1080p.x265.mkv", "scale", "hevc"), "Film.720p.x265.mkv")
        self.assertEqual(n("Movie AVC 1080p.mkv", "scale", "h264"), "Movie HEVC 720p.mkv")

    def test_names_codec(self):
        n = self.conv.new_name
        self.assertEqual(n("Film.1080p.H.264.mkv", "codec", "h264"), "Film.1080p.H.265.mkv")
        self.assertEqual(n("Film.x264.mkv", "codec", "hevc"), "Film.x264.mkv")
        self.assertEqual(n("x2640.mkv", "scale", "h264"), "x2640.mkv")

    def test_names_container_and_old_codecs(self):
        n = self.conv.new_name
        self.assertEqual(n("Film.DVDRip.XviD-GRP.avi", "codec", "mpeg4"), "Film.DVDRip.x265-GRP.mkv")
        self.assertEqual(n("Film.1080p.WEB.H264.mp4", "scale", "h264"), "Film.720p.WEB.H265.mkv")
        self.assertEqual(n("Film.DivX.mpg", "codec", "mpeg2video"), "Film.x265.mkv")
        self.assertEqual(n("Film.srt", "codec", "h264"), "Film.srt")

    def test_res_class(self):
        from app.modules import medialib
        rc = medialib.res_class
        self.assertEqual(rc(1920, 1080), "1080p")
        self.assertEqual(rc(1920, 800), "1080p")
        self.assertEqual(rc(1280, 536), "720p")
        self.assertEqual(rc(3840, 2160), "2160p")
        self.assertEqual(rc(720, 576), "576p")
        self.assertEqual(rc(640, 480), "480p")


class ConfigReload(unittest.TestCase):
    def test_reload(self):
        import subprocess, sys, tempfile, json as _j, textwrap
        d = tempfile.mkdtemp()
        code = textwrap.dedent(f"""
            import json, os, sys, time
            sys.path.insert(0, {os.path.dirname(os.path.dirname(os.path.abspath(__file__)))!r})
            from app import config
            from app.config import CFG
            p = config.CONFIG_PATH
            ref = CFG["thresholds"]               
            assert CFG["jellyfin"]["api_key"] == ""
            def write(t):
                time.sleep(0.01); open(p, "w").write(t); os.utime(p, (time.time() + write.n, time.time() + write.n)); write.n += 1
            write.n = 1
            write(json.dumps({{"jellyfin": {{"api_key": "abc"}}, "thresholds": {{"disk_warn": 70}}}}))
            assert config.check_reload() and CFG["jellyfin"]["api_key"] == "abc" and CFG["thresholds"]["disk_warn"] == 70
            assert CFG["thresholds"]["disk_crit"] == 95, "deep merge with defaults"
            assert not config.check_reload(), "unchanged -> no reload"
            write("{{kaputt")
            assert not config.check_reload() and config.STATUS["error"] and CFG["jellyfin"]["api_key"] == "abc"
            write(json.dumps({{"listen_port": 9999}}))
            assert config.check_reload() and config.STATUS["error"] is None and CFG["jellyfin"]["api_key"] == ""
            assert config.STATUS["restart_needed"] == ["listen_port"]
            hits = []
            config.on_reload(lambda: hits.append(1))
            write(json.dumps({{"listen_port": 8437}}))
            assert config.check_reload() and hits == [1] and config.STATUS["restart_needed"] == []
            print("OK")
        """)
        r = subprocess.run([sys.executable, "-c", code], env={**os.environ, "SM_DATA_DIR": d}, capture_output=True, text=True)
        self.assertEqual(r.stdout.strip(), "OK", r.stderr)


class HwHealth(unittest.TestCase):
    def test_clean_boot_detection(self):
        from app.modules import hwhealth
        self.assertTrue(hwhealth._CLEAN.search("systemd-journald[510]: Journal stopped"))
        self.assertTrue(hwhealth._CLEAN.search("systemd[1]: Shutting down."))
        self.assertFalse(hwhealth._CLEAN.search("obs-launch.sh[12770]: warning: MP: Failed to open media"))
        self.assertTrue(hwhealth._HW.search("kernel: mce: [Hardware Error]: CPU 3: Machine Check"))
        self.assertFalse(hwhealth._HW.search("kernel: random decrypted message"))

    def test_clock_and_power_aggregation(self):
        from app.modules import hwhealth
        self.assertEqual(hwhealth.parse_base_mhz("model name\t: Intel(R) Core(TM) i9-9900K CPU @ 3.60GHz\n"), 3600)
        self.assertIsNone(hwhealth.parse_base_mhz("model name\t: Some CPU without clock\n"))
        r = hwhealth.merge_extra(None, dict(n=8, mhz=4000.0), 80.0, 10, 3600)
        self.assertEqual((r[0], r[1], r[2], r[3], r[4], r[5], r[6]), (1, 4000.0, 4000.0, 0, 1, 80.0, 80.0))
        r = hwhealth.merge_extra(r, dict(n=8, mhz=3200.0), 100.0, 10, 3600)
        self.assertEqual((r[0], r[1], r[2], r[3], r[4], r[5], r[6]), (2, 3600.0, 3200.0, 10, 2, 90.0, 100.0))
        r2 = hwhealth.merge_extra(r, None, None, 10, 3600)
        self.assertEqual(r2, r)
        self.assertEqual(hwhealth.merge_extra(None, None, None, 10, 3600), (0, None, None, 0, 0, None, None))


class Updates(unittest.TestCase):
    def test_parse_ref(self):
        from app.modules import updates
        self.assertEqual(updates.parse_ref("postgres:18.1"), ("registry-1.docker.io", "library/postgres", "18.1"))
        self.assertEqual(updates.parse_ref("redis"), ("registry-1.docker.io", "library/redis", "latest"))
        self.assertEqual(updates.parse_ref("cyfershepard/jellystat:latest"), ("registry-1.docker.io", "cyfershepard/jellystat", "latest"))
        self.assertEqual(updates.parse_ref("ghcr.io/seerr-team/seerr:latest"), ("ghcr.io", "seerr-team/seerr", "latest"))
        self.assertEqual(updates.parse_ref("localhost:5000/x/y"), ("localhost:5000", "x/y", "latest"))

    def test_version_compare(self):
        from app.modules import updates
        v = updates.vtuple
        self.assertTrue(v("v5.5.71-bukkit") > v("5.5.17"))
        self.assertTrue(v("2.17.1") > v("2.13.1"))
        self.assertEqual(v("1.7.3"), v("1.7.3-b131"))
        self.assertTrue(v("7.4.6") > v("7.3.16+cbf4bd5"))
        self.assertEqual(v("not a version string"), ())

    def test_java_requirement_blocks_plugin_and_dependents(self):
        from app.modules import mcupgrade
        rows = [dict(name="WorldEdit", status="update", default_action="update", url="u1", latest="7.4.6", deps=[]),
                dict(name="WorldGuard", status="update", default_action="update", url="u2", latest="7.0.17", deps=[dict(name="WorldEdit", state="ok")]),
                dict(name="Skript", status="update", default_action="update", url="u3", latest="2.17.1", deps=[])]
        needs = {"u1": 25, "u2": 21, "u3": 21}
        orig = mcupgrade._jar_java_need
        mcupgrade._jar_java_need = lambda r: needs[r["url"]]
        try:
            mcupgrade._annotate_java(rows, 21)
        finally:
            mcupgrade._jar_java_need = orig
        st = {r["name"]: (r["status"], r["default_action"]) for r in rows}
        self.assertEqual(st["WorldEdit"], ("needs_java", "keep"))
        self.assertEqual(st["WorldGuard"], ("needs_java", "keep"))
        self.assertEqual(st["Skript"], ("update", "update"))

    def test_paper_current_reads_both_locations(self):
        import json
        from app.config import CFG
        from app.modules import updates
        old = CFG["minecraft"]["dir"]
        with tempfile.TemporaryDirectory() as d:
            CFG["minecraft"]["dir"] = d
            try:
                os.makedirs(os.path.join(d, ".paper"))
                json.dump({"currentVersion": "26.3-253-63e41db (MC: 26.3)"}, open(os.path.join(d, ".paper", "version_history.json"), "w"))
                self.assertEqual(updates.paper_current(), ("26.3", 253))
                os.remove(os.path.join(d, ".paper", "version_history.json"))
                json.dump({"currentVersion": "1.21.11-132-c5eb079 (MC: 1.21.11)"}, open(os.path.join(d, "version_history.json"), "w"))
                self.assertEqual(updates.paper_current(), ("1.21.11", 132))
            finally:
                CFG["minecraft"]["dir"] = old

    def test_http_cache_falls_back_on_error(self):
        from app.modules import updates
        calls = []
        orig = updates.get_json
        def fake(url, data=None, timeout=20):
            calls.append(url)
            if len(calls) > 1:
                raise RuntimeError("HTTP 403 rate limit")
            return {"ok": True}
        updates.get_json = fake
        try:
            updates._json_cache.clear()
            self.assertEqual(updates.get_json_cached("https://x.example/a", ttl=0), {"ok": True})
            self.assertEqual(updates.get_json_cached("https://x.example/a", ttl=0), {"ok": True})
            with self.assertRaises(RuntimeError):
                updates.get_json_cached("https://x.example/never-seen", ttl=0)
        finally:
            updates.get_json = orig
            updates._json_cache.clear()

    def test_jenkins_helpers(self):
        from app.modules import updates
        v = updates.vkey
        self.assertTrue(v("2.22.1-dev+28-f8724e2") > v("2.22.0"))
        self.assertTrue(v("2.22.1-dev+29-abc") > v("2.22.1-dev+28-f8724e2"))
        self.assertTrue(v("2.22.0") < v("2.22.1-dev+1"))
        arts = [dict(fileName="EssentialsXChat-2.22.1-dev+28-f8724e2.jar", relativePath="a/chat.jar"),
                dict(fileName="EssentialsX-2.22.1-dev+28-f8724e2.jar", relativePath="b/main.jar"),
                dict(fileName="EssentialsX-2.22.1-dev+28-f8724e2-sources.jar", relativePath="c/s.jar")]
        self.assertEqual(updates.pick_artifact(arts, r"^EssentialsX-\d")["relativePath"], "b/main.jar")
        self.assertEqual(updates.pick_artifact(arts, r"^EssentialsXChat-\d")["relativePath"], "a/chat.jar")
        self.assertIsNone(updates.pick_artifact(arts, r"^Nope"))
        self.assertIn("ci.ender.zone", updates.DL_HOSTS)

    def test_world_list_new_and_old_layout(self):
        from app.config import CFG
        from app.modules import minecraft
        old = CFG["minecraft"]["dir"]
        with tempfile.TemporaryDirectory() as d:
            CFG["minecraft"]["dir"] = d
            try:
                for rel in ("world", "world/dimensions/minecraft/overworld", "world/dimensions/minecraft/the_nether", "world/dimensions/minecraft/farmwelt", "alt"):
                    os.makedirs(os.path.join(d, rel), exist_ok=True)
                for w in ("world", "alt"):
                    open(os.path.join(d, w, "level.dat"), "w").write("x")
                open(os.path.join(d, "world/dimensions/minecraft/farmwelt/f.bin"), "w").write("y" * 100)
                minecraft._du.clear()
                minecraft.world_sizes.clear()
                rows = minecraft.world_list()
                names = [(r["name"], r["sub"]) for r in rows]
                self.assertIn(("world (total)", False), names)
                self.assertIn(("Farmwelt", True), names)
                self.assertIn(("Nether", True), names)
                self.assertIn(("alt", False), names)
                self.assertEqual(sorted(minecraft.world_dirs()), ["alt", "world"])
            finally:
                CFG["minecraft"]["dir"] = old
                minecraft._du.clear()
                minecraft.world_sizes.clear()

    def test_newest_release(self):
        from app.modules import updates
        rels = [dict(tag_name="0.8.1", prerelease=True), dict(tag_name="0.7.0", prerelease=False), dict(tag_name="0.9.0", prerelease=True, draft=True)]
        self.assertEqual(updates.newest_release(rels, True)["tag_name"], "0.8.1")
        self.assertEqual(updates.newest_release(rels, False)["tag_name"], "0.7.0")
        self.assertIsNone(updates.newest_release([], True))

    def test_asset_pick(self):
        from app.modules import updates
        a = [dict(name="blocklocker-1.15-sources.jar"), dict(name="blocklocker-1.15.jar"), dict(name="readme.txt")]
        self.assertEqual(updates._pick_asset(a, "BlockLocker")["name"], "blocklocker-1.15.jar")
        self.assertIsNone(updates._pick_asset([dict(name="x.zip")], "x"))

    def test_download_host_whitelist(self):
        from app.modules import updates
        with self.assertRaises(ValueError):
            updates._download("https://evil.example.com/a.jar")
        with self.assertRaises(ValueError):
            updates._download("http://cdn.modrinth.com/a.jar")


class McUpgrade(unittest.TestCase):
    def test_github_version_range(self):
        from app.modules import mcupgrade
        g = mcupgrade._gh_supports
        self.assertTrue(g("BlockLocker 1.15 (for Minecraft 1.20 - 26.3)", "1.21.8"))
        self.assertTrue(g("BlockLocker 1.15 (for Minecraft 1.20 - 26.3)", "26.3"))
        self.assertFalse(g("for Minecraft 1.16 - 1.19.4", "1.21.8"))
        self.assertTrue(g("Support for 1.21.8 added", "1.21.8"))
        self.assertIsNone(g("Bugfixes", "1.21.8"))
        self.assertTrue(g("1.8 - 26.3", "1.21.11"))
        self.assertTrue(g("1.8 - 26.3", "26.3"))
        self.assertFalse(g("1.8 - 26.3", "26.4"))
        self.assertIsNone(g("Release for 1.21.80 only", "1.21.8"))

    def test_upgrade_tool_helpers(self):
        import importlib.util
        spec = importlib.util.spec_from_file_location("mc_upgrade", os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "tools", "mc_upgrade.py"))
        m = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(m)
        self.assertTrue(m.WORLD_RE.match("world_nether"))
        self.assertFalse(m.WORLD_RE.match("../etc"))
        self.assertFalse(m.WORLD_RE.match("a/b"))
        with tempfile.TemporaryDirectory() as d:
            f = os.path.join(d, "server.properties")
            open(f, "w", encoding="utf-8").write("a=1\nmotd=§5Welcome§r\\n§7§oVersion 1.21.8 - Powered by Example\nview-distance=10\nnote=1.21.8\n")
            ok, msg = m.update_motd(f, "1.21.8", "1.21.11")
            txt = open(f, encoding="utf-8").read()
            self.assertTrue(ok)
            self.assertIn("motd=§5Welcome§r\\n§7§oVersion 1.21.11 - Powered by Example\n", txt)
            self.assertIn("note=1.21.8", txt)
            os.chmod(f, 0o664)
            m.update_motd(f, "1.21.11", "1.21.12")
            self.assertEqual(os.stat(f).st_mode & 0o777, 0o664)
            m.update_motd(f, "1.21.12", "1.21.11")
            ok2, _ = m.update_motd(f, "1.21.1", "1.21.2")
            self.assertFalse(ok2)
            ok3, _ = m.update_motd(f, "9.9", "10.0")
            self.assertFalse(ok3)
        with self.assertRaises(m.Fail):
            m.download("https://evil.example.com/a.jar", "/tmp/never")
        with self.assertRaises(m.Fail):
            m.download("http://cdn.modrinth.com/a.jar", "/tmp/never")


class McUpgradeBackupDelete(unittest.TestCase):
    def setUp(self):
        from app.modules import mcupgrade
        self.m = mcupgrade
        self.tmp = tempfile.mkdtemp()
        self.root = os.path.join(self.tmp, "root")
        os.makedirs(self.root)

    def _backup(self, name="20261117-190259", full=True):
        d = os.path.join(self.root, name)
        os.makedirs(d)
        open(os.path.join(d, "config.tar.gz"), "wb").write(b"x" * 1000)
        if full:
            open(os.path.join(d, "meta.json"), "w").write("{}")
            open(os.path.join(d, "worlds.tar.gz"), "wb").write(b"y" * 2000)
        return d

    def test_deletes_real_backup_and_reports_size(self):
        d = self._backup()
        self.assertEqual(self.m.delete_backup({"backup_dir": d}, self.root), 3002)
        self.assertFalse(os.path.exists(d))

    def test_refuses_path_outside_root(self):
        other = os.path.join(self.tmp, "other")
        os.makedirs(other)
        open(os.path.join(other, "config.tar.gz"), "w").write("x")
        open(os.path.join(other, "meta.json"), "w").write("{}")
        for bad in (other, self.root, os.path.join(self.root, ".."), "", "/", "/opt/minecraft"):
            with self.assertRaises(ValueError):
                self.m.delete_backup({"backup_dir": bad}, self.root)
        self.assertTrue(os.path.exists(other))

    def test_refuses_nested_dir_and_symlink(self):
        d = self._backup()
        nested = os.path.join(d, "sub")
        os.makedirs(nested)
        with self.assertRaises(ValueError):
            self.m.delete_backup({"backup_dir": nested}, self.root)
        link = os.path.join(self.root, "link")
        os.symlink(d, link)
        with self.assertRaises(ValueError):
            self.m.delete_backup({"backup_dir": link}, self.root)
        self.assertTrue(os.path.exists(os.path.join(d, "config.tar.gz")))

    def test_refuses_directory_that_is_no_upgrade_backup(self):
        d = self._backup("plugin-jars", full=False)
        with self.assertRaises(ValueError):
            self.m.delete_backup({"backup_dir": d}, self.root)
        self.assertTrue(os.path.exists(d))


class WebLogsTest(unittest.TestCase):
    A1 = '203.0.113.5 - - [14/Dec/2026:17:11:34 +0100] "GET /card/1?x=1 HTTP/1.1" 200 1000 "-" "Mozilla/5.0 (X11)"'
    A2 = '203.0.113.6 - - [14/Dec/2026:17:40:00 +0100] "GET /.env HTTP/1.1" 404 300 "-" "curl/8.0"'
    A3 = '203.0.113.5 - - [14/Dec/2026:18:02:00 +0100] "POST /api HTTP/1.1" 502 50 "-" "Googlebot/2.1"'
    PROBE = '127.0.0.1 - - [14/Dec/2026:17:11:04 +0100] "HEAD / HTTP/1.1" 200 4516 "-" "server-manager-probe"'
    E1 = "[Mon Dec 14 17:07:43.031142 2026] [authz_core:error] [pid 938544:tid 938571] [client 198.51.100.77:58882] AH01630: client denied by server configuration: /var/www/x/public/.env, referer: https://x/"
    E2 = "[Mon Dec 14 17:08:00.000000 2026] [php:warn] [pid 1] [client 203.0.113.9:0] AH01071: Got error 'PHP Warning: x in /a.php on line 5'"

    def setUp(self):
        from app.modules import weblogs
        self.w = weblogs
        self.tmp = tempfile.mkdtemp()
        self.old = (weblogs.CFG["paths"]["apache_log_dir"], weblogs.CACHE_FILE)
        weblogs.CFG["paths"]["apache_log_dir"] = self.tmp
        weblogs.CACHE_FILE = os.path.join(self.tmp, "cache.pkl")
        weblogs._cache.clear()
        weblogs._loaded = True
        weblogs.overview.clear()
        weblogs.detail.clear()

    def tearDown(self):
        self.w.CFG["paths"]["apache_log_dir"] = self.old[0]
        self.w.CACHE_FILE = self.old[1]
        self.w._cache.clear()
        self.w.overview.clear()
        self.w.detail.clear()

    def _write(self, name, lines, mode="w"):
        with open(os.path.join(self.tmp, name), mode) as f:
            f.write("\n".join(lines) + "\n")

    def test_access_parse_counts_and_hides_internal(self):
        r = self.w.parse_access([self.A1, self.A2, self.A3, self.PROBE, "broken line"])
        self.assertEqual(r["internal"], 1)
        self.assertEqual(sum(d["n"] for d in r["hours"].values()), 3)
        tot = {k: sum(d[k] for d in r["hours"].values()) for k in ("s2", "s4", "s5", "b")}
        self.assertEqual(tot, {"s2": 1, "s4": 1, "s5": 1, "b": 1350})
        h = r["hours"][1797264000]
        self.assertEqual(h["n"], 2)
        self.assertEqual(h["paths"]["/card/1"], 1)
        self.assertEqual(h["p404"]["/.env"], 1)
        self.assertEqual(h["ua"]["Script/tool"], 1)
        self.assertEqual(r["hours"][1797267600]["ua"]["Bot/Crawler"], 1)

    def test_duration_histogram_percentiles_and_old_lines(self):
        base = '203.0.113.5 - - [14/Dec/2026:17:11:34 +0100] "GET /{p} HTTP/1.1" 200 10 "-" "Mozilla/5.0"'
        lines = [base.format(p="fast") + " 5000"] * 8 + [base.format(p="slow") + " 3500000"] * 2 + [base.format(p="alt")]
        r = self.w.parse_access(lines)
        d = next(iter(r["hours"].values()))
        self.assertEqual((d["n"], d["dn"], d["dsum"]), (11, 10, 7040))
        self.assertEqual(d["pcnt"]["/slow"], 2)
        a = self.w._empty_site()
        a["hist"] = d["hist"]
        a["dn"] = d["dn"]
        self.assertEqual(self.w.percentile(a["hist"], .5), 10)
        self.assertEqual(self.w.percentile(a["hist"], .95), 5000)
        self.assertEqual(self.w.percentile([0] * self.w.N_BUCKETS, .5), None)
        t = self.w._timing(a)
        self.assertEqual((t["slow_1s"], t["slow_5s"]), (2, 0))

    def test_geo_flags_and_country_aggregation(self):
        from app import geoip
        self.assertEqual(geoip.flag("de"), "\U0001F1E9\U0001F1EA")
        self.assertEqual((geoip.flag(""), geoip.flag("X"), geoip.flag("D1")), ("", "", ""))
        fake = {"1.1.1.1": ("AU", "Australia"), "2.2.2.2": ("DE", "Germany"), "3.3.3.3": ("DE", "Germany")}
        with unittest.mock.patch.object(self.w.geoip, "country", side_effect=lambda ip: fake.get(ip)):
            rows, unknown = self.w._countries(collections.Counter({"1.1.1.1": 5, "2.2.2.2": 3, "3.3.3.3": 4, "10.0.0.1": 2}))
            self.assertEqual(rows, [["DE", "Germany", 7, 2], ["AU", "Australia", 5, 1]])
            self.assertEqual(unknown, 2)
            self.assertEqual(self.w._tops_geo(collections.Counter({"1.1.1.1": 5, "10.0.0.1": 2})), [["1.1.1.1", 5, "AU", "Australia"], ["10.0.0.1", 2, "", ""]])

    def test_geo_lookup_without_database_returns_none(self):
        from app import geoip
        with unittest.mock.patch.object(geoip, "_reader", None):
            geoip._cache.clear()
            self.assertIsNone(geoip.country("8.8.8.8"))
            self.assertFalse(geoip.available())
        geoip._cache.clear()

    def test_access_timezone_offset(self):
        a = self.w._access_ts("14/Dec/2026:17:11:04 +0100")
        b = self.w._access_ts("14/Dec/2026:16:11:04 +0000")
        self.assertEqual(a, b)

    def test_malformed_request_line_counted(self):
        r = self.w.parse_access(['203.0.113.5 - - [14/Dec/2026:17:11:34 +0100] "\\x16\\x03" 400 150 "-" "-"'])
        d = next(iter(r["hours"].values()))
        self.assertEqual((d["n"], d["s4"], d["meth"]["?"]), (1, 1, 1))

    def test_error_parse_levels_and_normalization(self):
        r = self.w.parse_error([self.E1, self.E2, "Garbage"])
        d = next(iter(r["hours"].values()))
        self.assertEqual((d["n"], d["error"], d["warn"]), (2, 1, 1))
        self.assertEqual(d["ips"]["198.51.100.77"], 1)
        msgs = [m for (_lv, m) in d["msg"]]
        self.assertIn("AH01630: client denied by server configuration: /var/www/x/public/.env", msgs)
        self.assertEqual(len(r["recent"]), 2)

    def test_norm_msg_masks_ips_and_long_numbers(self):
        self.assertEqual(self.w.norm_msg("conn from 10.1.2.3:4455 pid 123456, referer: x"), "conn from <ip> pid N")

    def test_window_has_requested_hours(self):
        s, e = self.w.window("24h", now=1797264875)
        self.assertEqual((e - s) // 3600 + 1, 24)
        self.assertEqual(e % 3600, 0)

    def test_overview_and_detail_from_files(self):
        now = time.time()
        stamp = time.strftime("%d/%b/%Y:%H:%M:%S %z", time.localtime(now - 1800))
        line = f'203.0.113.5 - - [{stamp}] "GET /a HTTP/1.1" 200 100 "-" "Mozilla/5.0"'
        self._write("access_site.example.log", [line, line.replace("203.0.113.5", "203.0.113.7")])
        self._write("access_default.log", [line.replace("200 100", "404 10")])
        self._write("error_site.example.log", [time.strftime("[%a %b %d %H:%M:%S.000000 %Y]", time.localtime(now - 600)) + " [core:error] [pid 1] [client 1.2.3.4:0] AH1: boom"])
        o = self.w.overview("24h")
        by = {v["name"]: v for v in o["vhosts"]}
        self.assertEqual(by["site.example"]["requests"], 2)
        self.assertEqual(by["site.example"]["unique_ips"], 2)
        self.assertEqual(by["site.example"]["err_error"], 1)
        self.assertEqual(by["default"]["s4"], 1)
        self.assertEqual(o["totals"]["requests"], 3)
        self.assertEqual(sum(x["n"] for x in o["hourly"]), 3)
        d = self.w.detail("site.example", "24h")
        self.assertEqual(d["top_paths"], [["/a", 2]])
        self.assertEqual(d["errors"]["top"][0][1:], ["AH1: boom", 1])
        self.assertIsNone(self.w.detail("does.not.exist", "24h"))

    def test_active_log_is_read_incrementally_without_double_counting(self):
        now = time.time()
        stamp = time.strftime("%d/%b/%Y:%H:%M:%S %z", time.localtime(now - 60))
        line = f'203.0.113.5 - - [{stamp}] "GET /a HTTP/1.1" 200 100 "-" "Mozilla/5.0"'
        path = os.path.join(self.tmp, "access_inc.log")
        self._write("access_inc.log", [line])
        n = lambda: sum(d["n"] for d in self.w._file_summary("access", path)["hours"].values())
        self.assertEqual(n(), 1)
        self.assertEqual(n(), 1)
        self._write("access_inc.log", [line, line], mode="a")
        self.assertEqual(n(), 3)
        with open(path, "a") as f:
            f.write(line)
        self.assertEqual(n(), 3)
        with open(path, "a") as f:
            f.write("\n")
        self.assertEqual(n(), 4)

    def test_rotated_gz_is_cached_on_disk(self):
        import gzip
        now = time.time()
        stamp = time.strftime("%d/%b/%Y:%H:%M:%S %z", time.localtime(now - 60))
        line = f'203.0.113.5 - - [{stamp}] "GET /a HTTP/1.1" 200 100 "-" "Mozilla/5.0"'
        with gzip.open(os.path.join(self.tmp, "access_old.log.2.gz"), "wt") as f:
            f.write(line + "\n")
        path = os.path.join(self.tmp, "access_old.log.2.gz")
        self.w._file_summary("access", path)
        self.w.save_cache()
        self.assertTrue(os.path.isfile(self.w.CACHE_FILE))
        self.w._cache.clear()
        self.w._loaded = False
        with unittest.mock.patch.object(self.w, "_open", side_effect=AssertionError("must not be read again")):
            s = self.w._file_summary("access", path)
        self.assertEqual(sum(d["n"] for d in s["hours"].values()), 1)

    def test_vhost_api_rejects_bad_names(self):
        from app import create_app
        app = create_app()
        c = app.test_client()
        for bad in ("..%2Fetc", "a b", "x" * 200):
            r = c.get(f"/api/weblogs/vhost/{bad}")
            self.assertIn(r.status_code, (400, 401, 403, 404))


class ConfigKeys(unittest.TestCase):
    def test_dotted_and_unknown(self):
        from app import config
        d = config._expand_dotted({"jellyfin.api_key": "abc", "jellyfin": {"url": "http://x"}, "secure_cookies": True})
        self.assertEqual(d["jellyfin"], {"api_key": "abc", "url": "http://x"})
        self.assertEqual(config.unknown_keys(d), [])
        self.assertEqual(config.unknown_keys({"jellyfin": {"api_kee": 1}, "foo": 1, "services": {"x": {}}}), ["jellyfin.api_kee", "foo"])


class ProcessOverviewTest(unittest.TestCase):
    def setUp(self):
        from app.modules import system
        self.s = system

    def _cg(self, path):
        orig = self.s._cgroup_path
        self.s._cgroup_path = lambda pid: path
        self.addCleanup(lambda: setattr(self.s, "_cgroup_path", orig))
        return self.s._origin(1, {"a" * 64: "my-container"}, False)

    def test_origin_docker_service_session(self):
        self.assertEqual(self._cg("/system.slice/docker-" + "a" * 64 + ".scope"), ("docker", "my-container"))
        self.assertEqual(self._cg("/system.slice/jellyfin.service"), ("service", "jellyfin.service"))
        self.assertEqual(self._cg("/user.slice/user-1001.slice/session-2.scope"), ("session", "Session (UID 1001)"))
        self.assertEqual(self._cg("/init.scope"), ("system", "systemd / init"))

    def test_kernel_thread(self):
        self.assertEqual(self.s._origin(2, {}, True), ("kernel", "Kernel"))

    def test_top_processes_shape(self):
        self.s.top_processes.clear()
        d = self.s.top_processes(window=0.1)
        self.assertGreater(d["totals"]["procs"], 5)
        self.assertTrue(d["groups"] and d["procs"] and d["by_cpu"] and d["by_mem"])
        me = [r for r in d["procs"] + d["by_mem"] if r["pid"] == os.getpid()]
        for r in d["procs"]:
            for k in ("pid", "name", "user", "cmd", "cpu", "cpu_total", "mem", "pss", "threads", "age", "kind", "origin", "status"):
                self.assertIn(k, r)
            self.assertGreaterEqual(r["cpu"], 0)
        self.assertEqual(sum(g["procs"] for g in d["groups"]), d["totals"]["procs"])
        self.assertEqual(d["groups"], sorted(d["groups"], key=lambda g: -g["cpu"]))


class RaidStatusTest(unittest.TestCase):
    BASE = ("Personalities : [raid1]\nmd3 : active raid1 sda4[0] sdb4[1]\n      5667457344 blocks super 1.2 [2/2] %s\n%s\n\nunused devices: <none>\n")

    def _raid(self, health, extra):
        from app.modules import system
        with unittest.mock.patch.object(system, "read_text", return_value=self.BASE % (health, extra)):
            return system.raid()[0]

    def test_check_is_info(self):
        a = self._raid("[UU]", "      [================>....]  check = 81.8% (4640545024/5667457344) finish=159.8min speed=107076K/sec")
        self.assertEqual((a["status"], a["sync"]["action"]), ("info", "check"))

    def test_resync_stays_warn_and_degraded_is_crit(self):
        self.assertEqual(self._raid("[UU]", "      [==>...]  resync = 12.0% (1/2) finish=10.0min speed=1K/sec")["status"], "warn")
        self.assertEqual(self._raid("[U_]", "      [==>...]  check = 12.0% (1/2) finish=10.0min speed=1K/sec")["status"], "crit")
        self.assertEqual(self._raid("[UU]", "")["status"], "ok")


class UncleanBootCheckTest(unittest.TestCase):
    def _boots_check(self, rows_by_days):
        from app.modules import hwhealth
        now = time.time()
        rows = lambda d: [dict(boot_id="x", first=now - 9e5, last=now - h * 3600) for h in rows_by_days if h <= d * 24]
        with unittest.mock.patch.object(hwhealth, "scan_boots"), unittest.mock.patch.object(hwhealth, "unclean_since", side_effect=rows), \
                unittest.mock.patch.object(hwhealth, "throttle_counters", return_value=None), \
                unittest.mock.patch.object(hwhealth, "heat_status", return_value=("ok", "")), \
                unittest.mock.patch.object(hwhealth, "kernel_messages", return_value=dict(hardware=[], other=[])):
            return [c for c in hwhealth.checks() if c["id"] == "hw.boots"][0]

    def test_recent_crash_warns(self):
        self.assertEqual(self._boots_check([20, 200])["status"], "warn")

    def test_old_crash_only_hint(self):
        c = self._boots_check([80, 200])
        self.assertEqual(c["status"], "ok")
        self.assertIn("2 in 30 days", c["message"])

    def test_no_crash(self):
        c = self._boots_check([])
        self.assertEqual((c["status"], "30 days" in c["message"]), ("ok", False))


class VulnTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        from app.modules import vulns
        cls.v = vulns

    def test_vercmp_matches_dpkg(self):
        import shutil
        import subprocess
        pairs = [("1.22.1-9+deb12u11", "1.22.1-9+deb12u8"), ("6.1.190-1", "6.1.192-1"), ("1:2.3.19.1+dfsg1-2.1+deb12u7", "1:2.3.19.1+dfsg1-2.1+deb12u10"),
                 ("8.4.28-2+0~deb.sury.org.1+debian12", "8.4.29-1~deb12u1"), ("1.0~rc1-1", "1.0-1"), ("2:1.0-1", "9.9-1"), ("1.0-1", "1.0-1"),
                 ("3.0.22-1~deb12u2", "3.0.22-1~deb12u10"), ("1.0a-1", "1.0-1"), ("0.9.10-1", "0.9.9-1"), ("5.10.0+really5.9-1", "5.10.0-1")]
        for a, b in pairs:
            mine = self.v.vercmp(a, b)
            self.assertEqual(mine, -self.v.vercmp(b, a), (a, b))
            if shutil.which("dpkg"):
                lt = subprocess.run(["dpkg", "--compare-versions", a, "lt", b]).returncode == 0
                eq = subprocess.run(["dpkg", "--compare-versions", a, "eq", b]).returncode == 0
                self.assertEqual(mine, -1 if lt else 0 if eq else 1, (a, b))

    def test_inventory_and_kernel_mapping(self):
        txt = ("ii \tnginx\t1.22.1-9+deb12u11\tnginx\t1.22.1-9+deb12u11\n"
               "rc \tlinux-image-6.1.0-38-amd64\t6.1.147-1\tlinux-signed-amd64\t6.1.147+1\n"
               "ii \tlinux-image-6.1.0-54-amd64\t6.1.190-1\tlinux-signed-amd64\t6.1.190+1\n"
               "ii \tlinux-image-6.1.0-56-amd64\t6.1.192-2\tlinux-signed-amd64\t6.1.192+2\n"
               "ii \tlibssl3\t3.0.22-1~deb12u2\topenssl\t3.0.22-1~deb12u2\n")
        inv = self.v.parse_inventory(txt)
        self.assertEqual(len(inv), 4)
        pk = self.v.package_versions(inv, "6.1.190-1")
        self.assertEqual(pk["linux"]["version"], "6.1.190-1")
        self.assertEqual(pk["linux"]["installed_newest"], "6.1.192-2")
        self.assertNotIn("linux-signed-amd64", pk)

    TRACKER = {
        "nginx": {
            "CVE-2026-1": {"description": "fixed in repo", "releases": {"bookworm": {"status": "resolved", "fixed_version": "1.22.1-9+deb12u12", "urgency": "not yet assigned",
                                                                                    "repositories": {"bookworm-security": "1.22.1-9+deb12u12"}}}},
            "CVE-2026-2": {"description": "already installed", "releases": {"bookworm": {"status": "resolved", "fixed_version": "1.22.1-9+deb12u8", "urgency": "high"}}},
            "CVE-2026-3": {"description": "open", "releases": {"bookworm": {"status": "open", "urgency": "medium"}}},
            "CVE-2026-4": {"description": "unimportant", "releases": {"bookworm": {"status": "open", "urgency": "unimportant"}}},
            "CVE-2026-5": {"description": "not affected", "releases": {"bookworm": {"status": "resolved", "fixed_version": "0", "urgency": "low"}}},
            "CVE-2026-6": {"description": "fixed, not yet in repo", "releases": {"bookworm": {"status": "resolved", "fixed_version": "1.22.1-9+deb12u13",
                                                                                           "repositories": {"bookworm": "1.22.1-9+deb12u11"}}}},
            "CVE-2026-7": {"description": "other release only", "releases": {"trixie": {"status": "open", "urgency": "high"}}},
            "TEMP-0000-ABC": {"description": "no CVE", "releases": {"bookworm": {"status": "open", "urgency": "high"}}},
        },
        "linux": {
            "CVE-2026-10": {"description": "kernel fixed in installed newer kernel", "releases": {"bookworm": {"status": "resolved", "fixed_version": "6.1.192-1",
                                                                                                             "repositories": {"bookworm-security": "6.1.192-2"}}}},
            "CVE-2026-11": {"description": "kernel old", "releases": {"bookworm": {"status": "resolved", "fixed_version": "6.1.150-1"}}},
        },
    }
    PKGS = {"nginx": dict(version="1.22.1-9+deb12u11", binaries=["nginx", "nginx-common"]),
            "linux": dict(version="6.1.190-1", binaries=["linux-image"], installed_newest="6.1.192-2")}

    def test_analyze_kinds(self):
        f = {x["cve"]: x["kind"] for x in self.v.analyze(self.PKGS, self.TRACKER, "bookworm")}
        self.assertEqual(f, {"CVE-2026-1": "fixable", "CVE-2026-3": "open", "CVE-2026-6": "nofix_yet", "CVE-2026-10": "reboot"})

    def test_risk_and_enrich(self):
        th = dict(epss_high=0.5, epss_medium=0.1)
        fs = self.v.analyze(self.PKGS, self.TRACKER, "bookworm")
        self.v.enrich(fs, {"CVE-2026-1"}, {"CVE-2026-3": 0.6, "CVE-2026-10": 0.12}, {}, th)
        r = {x["cve"]: x["risk"] for x in fs}
        self.assertEqual((r["CVE-2026-1"], r["CVE-2026-3"], r["CVE-2026-10"], r["CVE-2026-6"]), (3, 2, 1, 0))

    def test_php_status(self):
        active = {"8": {"8.4": {"version": "8.4.29", "tags": ["security"]}, "8.5": {"version": "8.5.13", "tags": []}}}
        pk = {"php8.4": dict(version="8.4.28-2+0~deb.sury.org.1+debian12", binaries=[]), "php8.5": dict(version="8.5.13-2+0~deb.sury.org.1+debian12", binaries=[]),
              "php7.4": dict(version="7.4.33-1+0~deb.sury.org.1+debian12", binaries=[]), "php8.2": dict(version="8.2.20-1~deb12u1", binaries=[])}
        r = {x["branch"]: x for x in self.v.php_status(pk, active, {"8.4": "8.4.29"})}
        self.assertEqual((r["8.4"]["status"], r["8.4"]["security"]), ("update", True))
        self.assertEqual(r["8.5"]["status"], "ok")
        self.assertEqual(r["7.4"]["status"], "eol")
        self.assertNotIn("8.2", r)
        self.assertEqual({x["branch"]: x["status"] for x in self.v.php_status(pk, active, {})}["8.4"], "update_pending")

    def _checks(self, findings, services=None, **extra):
        st = dict(checked=time.time(), kernel=dict(running="6.1.190-1", newest="6.1.192-2"), tracker=dict(fetched=time.time()), errors=[], php=[],
                  services=services or {}, findings=findings, totals={}, packages=10)
        st.update(extra)
        with unittest.mock.patch.object(self.v, "state", return_value=st):
            return {c["id"]: c for c in self.v.checks()}

    def _f(self, kind, risk=0, age_days=0, src="nginx", cve="CVE-2026-1", kev=False):
        return dict(source=src, cve=cve, kind=kind, risk=risk, kev=kev, installed="1", fixed="2", first_seen=time.time() - age_days * 86400, urgency="", binaries=[])

    def test_check_levels(self):
        self.assertEqual(self._checks([])["sec.fix"]["status"], "ok")
        self.assertEqual(self._checks([self._f("fixable")], totals=dict(fixable=1))["sec.fix"]["status"], "warn")
        self.assertEqual(self._checks([self._f("fixable", risk=2)])["sec.fix"]["status"], "crit")
        self.assertEqual(self._checks([self._f("fixable", age_days=15)])["sec.fix"]["status"], "crit")
        c = self._checks([self._f("fixable", risk=3, kev=True)])
        self.assertEqual((c["sec.kev"]["status"], c["sec.fix"]["status"]), ("crit", "crit"))
        c = self._checks([self._f("open", risk=3, kev=True)], totals=dict(open=1))
        self.assertEqual((c["sec.kev"]["status"], c["sec.open"]["status"]), ("warn", "info"))

    def test_inactive_service_downgrades(self):
        c = self._checks([self._f("fixable", risk=2)], services={"nginx": dict(units=["nginx.service"], active=False)})
        self.assertEqual(c["sec.fix"]["status"], "info")
        c = self._checks([self._f("fixable", risk=2)], services={"nginx": dict(units=["nginx.service"], active=True)})
        self.assertEqual(c["sec.fix"]["status"], "crit")

    def test_reboot_check(self):
        c = self._checks([self._f("reboot", src="linux", risk=2)], totals=dict(reboot=1271))
        self.assertEqual(c["sec.reboot"]["status"], "warn")
        self.assertIn("1271", c["sec.reboot"]["message"])
        c = self._checks([self._f("reboot", src="linux", age_days=20)], totals=dict(reboot=5))
        self.assertEqual(c["sec.reboot"]["status"], "crit")


class ScanBlockTest(unittest.TestCase):
    def _s(self, n=10, bad=0, hot=(), hotn=None, ua="Mozilla/5.0", hosts=("a",), ok=None):
        return {"n": n, "bad": bad, "hot": set(hot), "hotn": hotn if hotn is not None else len(hot), "ua": collections.Counter({ua: n}),
                "hosts": set(hosts), "ok": n - bad if ok is None else ok, "paths": collections.Counter()}

    def test_hot_paths_never_match_legit_files(self):
        from app import scanblock as sb
        for p in ("/.well-known/mta-sts.txt", "/.well-known/security.txt", "/twitch/jchat/v2/credentials.js", "/config.json", "/index.php",
                  "/wp-login.php", "/robots.txt"):
            self.assertFalse(sb.HOT_ALWAYS.search(p) or sb.HOT_FAIL.search(p), p)
        for p in ("/.env", "/.env.backup", "/.git/config", "/vendor/phpunit/src/x.php", "/boaform/admin/login.asp"):
            self.assertTrue(sb.HOT_ALWAYS.search(p), p)
        self.assertTrue(sb.HOT_FAIL.search("/wp-content/plugins/x/shell.php"))

    def test_classify_rules(self):
        from app import scanblock as sb
        stats = {
            "203.0.113.5": self._s(hot=("/.env", "/.git/config")),
            "203.0.113.6": self._s(ua="Mozilla/5.0 (compatible; Censys)"),
            "203.0.113.7": self._s(n=40, bad=39, hosts=("a", "b")),
            "203.0.113.8": self._s(n=500, hot=("/.env",), hotn=1),
            "203.0.113.9": self._s(n=50, bad=2),
            "104.28.1.1": self._s(hot=("/.env", "/.git/config")),
            "104.16.1.1": self._s(hot=("/.env", "/.git/config")),
            "10.9.8.7": self._s(hot=("/.env", "/.git/config")),
            "203.0.113.20": self._s(ua="Mozilla/5.0 (compatible; GPTBot/1.0)"),
        }
        blocked, skipped = sb.classify(stats, verify=False)
        self.assertEqual(set(blocked), {"203.0.113.5", "203.0.113.6", "203.0.113.7"})
        self.assertTrue(skipped["known service or bot"] >= 1)

    def test_fake_search_engine_is_blocked(self):
        from unittest import mock
        from app import scanblock as sb
        stats = {"203.0.113.30": self._s(ua="Mozilla/5.0 (compatible; Googlebot/2.1)"), "203.0.113.31": self._s(ua="Mozilla/5.0 (compatible; Googlebot/2.1)"),
                 "203.0.113.32": self._s(ua="Mozilla/5.0 (compatible; Googlebot/2.1)")}
        res = {"203.0.113.30": (True, "crawl-1.googlebot.com"), "203.0.113.31": (False, "evil.example.net"), "203.0.113.32": (None, "DNS error")}
        with mock.patch.object(sb, "rdns_verified", side_effect=lambda ip, suf: res[ip]):
            blocked, skipped = sb.classify(stats)
        self.assertEqual(set(blocked), {"203.0.113.31"})
        self.assertEqual(skipped["verified search engine"], 1)

    def test_plan_collapses_only_fully_suspicious_networks(self):
        from app import scanblock as sb
        stats = {f"198.51.100.{i}": self._s() for i in (1, 2, 3)}
        stats.update({f"192.0.2.{i}": self._s() for i in (1, 2, 3)})
        blocked = {"198.51.100.1": ["x"], "198.51.100.2": ["x"], "198.51.100.3": ["x"], "192.0.2.1": ["y"], "192.0.2.2": ["y"]}
        nets = {e["net"] for e in sb.plan(stats, blocked)}
        self.assertEqual(nets, {"198.51.100.0/24", "192.0.2.1", "192.0.2.2"})

    def test_merge_drops_ips_covered_by_network_and_keeps_added_date(self):
        from app import scanblock as sb
        old = [{"net": "198.51.100.7", "why": "a", "added": "2026-01-01"}, {"net": "192.0.2.1", "why": "b", "added": "2026-01-01"}]
        merged = sb.merge(old, [{"net": "198.51.100.0/24", "why": "c"}, {"net": "192.0.2.1", "why": "new"}])
        got = {e["net"]: e for e in merged}
        self.assertEqual(set(got), {"198.51.100.0/24", "192.0.2.1"})
        self.assertEqual(got["192.0.2.1"]["added"], "2026-01-01")


class ScanBlockScheduleTest(unittest.TestCase):
    def setUp(self):
        import tempfile
        from app import scanblock as core
        from app.modules import scanblock as m
        self.core, self.m = core, m
        self.tmp = tempfile.mkdtemp()
        self.sent = []
        self.ok = True

        def send(subj, body):
            self.sent.append((subj, body))
            return self.ok
        from app import health
        self.patches = [unittest.mock.patch.object(core, "_cfg_path", lambda: os.path.join(self.tmp, "scanblock.json")),
                        unittest.mock.patch.object(health, "send_notification", send)]
        for p in self.patches:
            p.start()

    def tearDown(self):
        for p in self.patches:
            p.stop()

    def test_scan_due(self):
        import datetime
        cfg = dict(self.core.load_cfg(), auto_scan=True, auto_hour=4, auto_days=7, last_auto="2026-12-07")
        at = lambda d, h: datetime.datetime.fromisoformat(f"{d}T{h:02d}:30:00")
        self.assertFalse(self.m.scan_due(cfg, at("2026-12-13", 5)))
        self.assertFalse(self.m.scan_due(cfg, at("2026-12-14", 3)))
        self.assertTrue(self.m.scan_due(cfg, at("2026-12-14", 4)))
        self.assertTrue(self.m.scan_due(dict(cfg, last_auto=""), at("2026-12-14", 5)))
        self.assertFalse(self.m.scan_due(dict(cfg, auto_scan=False), at("2026-12-20", 5)))
        self.assertTrue(self.m.scan_due(dict(cfg, auto_days=1, last_auto="2026-12-13"), at("2026-12-14", 5)))

    def test_notify_only_new_candidates_once(self):
        cands = [dict(net="203.0.113.5", ips=1, n=40, kind="path", why="/.env"), dict(net="198.51.100.0/24", ips=3, n=9, kind="ua", why="Scanner")]
        self.assertTrue(self.m.notify_scan(dict(candidates=cands)))
        subj, body = self.sent[0]
        self.assertIn("2 new candidates", subj)
        self.assertIn("203.0.113.5", body)
        self.assertLess(body.index("203.0.113.5"), body.index("198.51.100.0/24"))
        self.assertFalse(self.m.notify_scan(dict(candidates=cands)))
        self.assertTrue(self.m.notify_scan(dict(candidates=cands + [dict(net="192.0.2.9", ips=1, n=5, kind="path", why="x")])))
        self.assertIn("1 new candidates", self.sent[1][0])
        self.assertTrue(self.m.notify_scan(dict(candidates=[]), applied=(2, 5)))
        self.assertIn("banned automatically", self.sent[2][0])

    def test_notify_respects_failure_and_switch(self):
        cands = [dict(net="203.0.113.5", ips=1, n=4, kind="path", why="x")]
        self.ok = False
        self.assertFalse(self.m.notify_scan(dict(candidates=cands)))
        self.assertEqual(self.core.load_cfg()["notified"], [])
        self.ok = True
        cfg = self.core.load_cfg()
        cfg["notify"] = False
        self.core.save_cfg(cfg)
        self.sent.clear()
        self.assertFalse(self.m.notify_scan(dict(candidates=cands)))
        self.assertEqual(self.sent, [])

    def test_geo_due(self):
        import datetime
        now = datetime.datetime(2026, 12, 14, 5, 0)
        cfg = dict(self.core.load_cfg(), geo_auto=True, last_geo="")
        with unittest.mock.patch.object(self.m.geoip, "info", return_value=dict(available=True, build=1, age_days=30)):
            self.assertTrue(self.m.geo_due(cfg, now))
            self.assertFalse(self.m.geo_due(dict(cfg, last_geo="2026-12-14"), now))
            self.assertFalse(self.m.geo_due(dict(cfg, geo_auto=False), now))
        with unittest.mock.patch.object(self.m.geoip, "info", return_value=dict(available=True, build=1, age_days=10)):
            self.assertFalse(self.m.geo_due(cfg, now))
        with unittest.mock.patch.object(self.m.geoip, "info", return_value=dict(available=False, build=None, age_days=None)):
            self.assertTrue(self.m.geo_due(cfg, now))

    def test_geoip_update_keeps_old_db_on_failure(self):
        from app import geoip
        import urllib.error
        db = os.path.join(self.tmp, "g", "dbip.mmdb")
        os.makedirs(os.path.dirname(db))
        open(db, "wb").write(b"alt")
        err = urllib.error.HTTPError("u", 404, "nf", {}, None)
        with unittest.mock.patch.object(geoip, "DB_PATH", db), unittest.mock.patch("urllib.request.urlopen", side_effect=err) as uo:
            r = geoip.update(now=1798000000)
        self.assertFalse(r["ok"])
        self.assertEqual(open(db, "rb").read(), b"alt")
        urls = [c.args[0].full_url for c in uo.call_args_list]
        self.assertEqual([u.rsplit("-", 2)[-2] + "-" + u.rsplit("-", 2)[-1][:2] for u in urls], ["2026-12", "2026-11"])
        self.assertFalse(os.path.exists(db + ".new"))


class StaticAssetsTest(unittest.TestCase):
    ROOT = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "app", "static")

    def test_all_scripts_parse_with_node(self):
        import shutil
        import subprocess
        node = shutil.which("node")
        if not node:
            self.skipTest("node not installed")
        files = sorted(f for f in os.listdir(self.ROOT) if f.endswith(".js"))
        self.assertGreaterEqual(len(files), 10)
        for f in files:
            r = subprocess.run([node, "--check", os.path.join(self.ROOT, f)], capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, f"{f}: {r.stderr[:300]}")

    def test_index_references_every_page_script_once(self):
        html = open(os.path.join(self.ROOT, "index.html")).read()
        for f in os.listdir(self.ROOT):
            if f.endswith(".js"):
                self.assertEqual(html.count(f'/static/{f}"'), 1, f"{f} must be included exactly once in index.html")


class DockerNotifyTest(unittest.TestCase):
    def setUp(self):
        from app.modules import updates
        from app import health
        self.u, self.h = updates, health
        self.kv = {}
        self.sent = []
        self.ok = True

        def send(subj, body):
            self.sent.append((subj, body))
            return self.ok
        self.patches = [
            unittest.mock.patch.object(updates.store, "kv_get", lambda k, d=None: self.kv.get(k, d)),
            unittest.mock.patch.object(updates.store, "kv_set", lambda k, v: self.kv.__setitem__(k, v)),
            unittest.mock.patch.object(health, "send_notification", send),
            unittest.mock.patch.dict(updates.CFG["alerts"], {"enabled": True, "docker_updates": True}),
        ]
        for p in self.patches:
            p.start()

    def tearDown(self):
        for p in self.patches:
            p.stop()

    @staticmethod
    def img(remote="sha256:1", guard=None, status="update"):
        return {"node:alpine": dict(ref="node:alpine", containers=["a", "b"], status=status, remote=remote, **({"guard": guard} if guard else {}))}

    def test_notifies_once_per_digest(self):
        g = dict(kind="node", local="25.4.0", remote="26.15.0", major_jump=True)
        self.assertTrue(self.u.notify_docker(self.img(guard=g)))
        subj, body = self.sent[0]
        self.assertIn("(major version)", subj)
        self.assertIn("Node 25.4.0 → 26.15.0 (MAJOR VERSION)", body)
        self.assertIn("a, b", body)
        self.assertFalse(self.u.notify_docker(self.img(guard=g)))
        self.assertEqual(len(self.sent), 1)
        self.assertTrue(self.u.notify_docker(self.img(remote="sha256:2")))
        self.assertEqual(len(self.sent), 2)
        self.u.notify_docker(self.img(status="ok"))
        self.assertEqual(self.kv["upd:docker:notified"], {})

    def test_failed_send_is_retried_and_disabled_is_silent(self):
        self.ok = False
        self.assertFalse(self.u.notify_docker(self.img()))
        self.assertNotIn("upd:docker:notified", self.kv)
        self.ok = True
        self.assertTrue(self.u.notify_docker(self.img()))
        self.sent.clear()
        self.kv.clear()
        with unittest.mock.patch.dict(self.u.CFG["alerts"], {"docker_updates": False}):
            self.assertFalse(self.u.notify_docker(self.img()))
        with unittest.mock.patch.dict(self.u.CFG["alerts"], {"enabled": False}):
            self.assertFalse(self.u.notify_docker(self.img()))
        self.assertEqual(self.sent, [])

    def test_send_notification_respects_settings(self):
        p = [x for x in self.patches if getattr(x, "attribute", "") == "send_notification"][0]
        p.stop()
        try:
            with unittest.mock.patch.dict(self.h.CFG["alerts"], {"enabled": True, "email_to": "x@example.org", "webhook_url": "", "email_from": "m@example.org"}), \
                 unittest.mock.patch.object(self.h, "run", return_value=unittest.mock.Mock(ok=True, text="")) as r:
                self.assertTrue(self.h.send_notification("Test subject", "Text"))
                self.assertIn("Subject: Test subject", r.call_args.kwargs["input"])
            with unittest.mock.patch.dict(self.h.CFG["alerts"], {"enabled": True, "email_to": "x@example.org"}), \
                 unittest.mock.patch.object(self.h, "run", return_value=unittest.mock.Mock(ok=False, text="fail")):
                self.assertFalse(self.h.send_notification("B", "T"))
            with unittest.mock.patch.dict(self.h.CFG["alerts"], {"enabled": False, "email_to": "x@example.org"}):
                self.assertFalse(self.h.send_notification("B", "T"))
        finally:
            p.start()


class ServiceRestartGraceTest(unittest.TestCase):
    def test_short_restart_is_not_critical(self):
        from app.modules import services
        row = lambda active, sub="": dict(unit="u1", label="U", group="x", load="loaded", active=active, sub=sub, enabled="enabled",
                                          autostart="always", wanted=None, restarts=0, oneshot=False, result="")
        clock = [1000.0]
        services._up_seen.clear()
        services._down_since.clear()
        with unittest.mock.patch.object(services.time, "time", lambda: clock[0]):
            def status(active, sub=""):
                with unittest.mock.patch.object(services, "status_all", lambda *a: [row(active, sub)]):
                    return services.checks()[0]
            self.assertEqual(status("active", "running")["status"], "ok")
            clock[0] += 5
            c = status("deactivating", "stop-sigterm")
            self.assertEqual(c["status"], "warn")
            self.assertIn("restarting", c["message"])
            clock[0] += 60
            self.assertEqual(status("inactive", "dead")["status"], "warn")
            clock[0] += 40
            self.assertEqual(status("inactive", "dead")["status"], "crit")
            self.assertEqual(status("failed", "failed")["status"], "crit")
            self.assertEqual(status("active", "running")["status"], "ok")

    def test_never_seen_running_stays_critical(self):
        from app.modules import services
        services._up_seen.clear()
        services._down_since.clear()
        row = dict(unit="u2", label="U", group="x", load="loaded", active="inactive", sub="dead", enabled="enabled",
                   autostart="always", wanted=None, restarts=0, oneshot=False, result="")
        with unittest.mock.patch.object(services, "status_all", lambda *a: [row]):
            self.assertEqual(services.checks()[0]["status"], "crit")


class ServiceAutostartTest(unittest.TestCase):
    def setUp(self):
        import tempfile
        from app.modules import services
        self.m = services
        self.tmp = tempfile.mkdtemp()
        self.sd, self.st = os.path.join(self.tmp, "systemd"), os.path.join(self.tmp, "state")
        os.makedirs(self.sd)
        self.calls, self.active = [], set()

        def fake_run(argv, **k):
            self.calls.append(list(argv))
            if argv[:2] == ["systemctl", "is-active"]:
                return unittest.mock.Mock(ok=True, out="active\n" if argv[2] in self.active else "inactive\n", text="")
            return unittest.mock.Mock(ok=True, out="", text="")
        self.patches = [
            unittest.mock.patch.object(services, "SYSTEMD_DIR", self.sd), unittest.mock.patch.object(services, "STATE_DIR", self.st),
            unittest.mock.patch.object(services, "HELPER", os.path.join(self.tmp, "svc-state")),
            unittest.mock.patch.object(services, "run", fake_run),
            unittest.mock.patch.dict(services.CFG["services"], {"obs-headless": {"label": "OBS"}, "ssh": {"label": "ssh", "protected": True},
                                                               "x@-": {"label": "inst"}, "certbot.timer": {"label": "t", "timer": True}}),
            unittest.mock.patch.object(auth, "load_users", return_value={"a": {"role": "admin"}}), unittest.mock.patch.object(auth, "audit"),
        ]
        for p in self.patches:
            p.start()

    def tearDown(self):
        for p in self.patches:
            p.stop()

    def test_remember_enable_and_disable(self):
        self.active.add("obs-headless.service")
        ok, _ = self.m.set_autostart("obs-headless", "remember")
        self.assertTrue(ok)
        di = os.path.join(self.sd, "obs-headless.service.d", "remember-state.conf")
        txt = open(di).read()
        self.assertIn("ExecStopPost=-+", txt)
        self.assertIn("obs-headless.service started", txt)
        self.assertTrue(os.path.isfile(os.path.join(self.sd, "svc-autostart@.service")))
        self.assertTrue(os.access(self.m.HELPER, os.X_OK))
        self.assertTrue(self.m.remember_enabled("obs-headless"))
        self.assertTrue(self.m.remember_wanted("obs-headless"))
        self.assertIn(["systemctl", "enable", "svc-autostart@obs-headless.service.service"], self.calls)
        self.assertIn(["systemctl", "disable", "obs-headless.service"], self.calls)
        self.calls.clear()
        ok, _ = self.m.set_autostart("obs-headless", "always")
        self.assertTrue(ok)
        self.assertFalse(os.path.exists(di))
        self.assertFalse(os.path.exists(os.path.join(self.sd, "obs-headless.service.d")))
        self.assertFalse(self.m.remember_wanted("obs-headless"))
        self.assertIn(["systemctl", "enable", "obs-headless.service"], self.calls)
        self.assertIn(["systemctl", "disable", "svc-autostart@obs-headless.service.service"], self.calls)
        self.m.set_autostart("obs-headless", "never")
        self.assertIn(["systemctl", "disable", "obs-headless.service"], self.calls[-3:])

    def test_remember_marker_follows_current_state(self):
        self.m.set_autostart("obs-headless", "remember")
        self.assertFalse(self.m.remember_wanted("obs-headless"))

    def test_refusals(self):
        self.assertFalse(self.m.set_autostart("ssh", "never")[0])
        self.assertFalse(self.m.set_autostart("ssh", "remember")[0])
        self.assertFalse(self.m.set_autostart("x@-", "remember")[0])
        self.assertFalse(self.m.set_autostart("certbot.timer", "remember")[0])
        self.assertFalse(self.m.set_autostart("obs-headless", "bogus")[0])
        self.assertTrue(self.m.set_autostart("ssh", "always")[0])

    def test_endpoint(self):
        c = __import__("app").create_app().test_client()
        with c.session_transaction() as s:
            s["u"], s["csrf"] = "a", "t"
        H = {"X-CSRF-Token": "t"}
        self.assertEqual(c.post("/api/services/unknown/autostart", json={"mode": "never"}, headers=H).status_code, 404)
        self.assertEqual(c.post("/api/services/ssh/autostart", json={"mode": "never"}, headers=H).status_code, 400)
        with unittest.mock.patch.object(self.m, "status_all", return_value=[{"unit": "obs-headless"}]):
            r = c.post("/api/services/obs-headless/autostart", json={"mode": "remember"}, headers=H)
        self.assertEqual(r.status_code, 200)

    def test_helper_script(self):
        import subprocess
        script = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "tools", "svc-state")
        env = dict(os.environ, SVC_STATE_DIR=self.st)
        marker = os.path.join(self.st, "demo.service.wanted")
        run = lambda what, **e: subprocess.run([script, "demo.service", what], env=dict(env, **e), capture_output=True)
        run("started")
        self.assertTrue(os.path.exists(marker))
        run("stopped", SERVICE_RESULT="exit-code")
        self.assertTrue(os.path.exists(marker))
        run("stopped", SERVICE_RESULT="success")
        self.assertFalse(os.path.exists(marker))
        self.assertEqual(subprocess.run([script, "../x", "started"], env=env, capture_output=True).returncode, 2)


class DockerRollbackApiTest(unittest.TestCase):
    def setUp(self):
        import tempfile
        from app.modules import docker
        self.d = docker
        self.tmp = tempfile.mkdtemp()
        for name, img in (("web", "sha256:" + "a" * 64), ("gone", "sha256:" + "b" * 64)):
            os.makedirs(os.path.join(self.tmp, name))
            json.dump(dict(image_id=img, ref="node:alpine"), open(os.path.join(self.tmp, name, "20260101-000000.json"), "w"))
        self.cs = [dict(name="web", image="node:alpine", image_id="sha256:" + "c" * 64, compose=None, running=True),
                   dict(name="gone", image="node:alpine", image_id="sha256:" + "d" * 64, compose=None, running=True),
                   dict(name="comp", image="x", image_id="sha256:" + "e" * 64, compose="p", running=True)]
        self.patches = [
            unittest.mock.patch.object(docker, "UPDATE_BACKUPS", self.tmp),
            unittest.mock.patch.object(docker, "_local_image_ids", lambda: {"sha256:" + "a" * 64}),
            unittest.mock.patch.object(docker, "inspect_all", lambda: self.cs),
            unittest.mock.patch.object(auth, "load_users", return_value={"a": {"role": "admin"}}),
            unittest.mock.patch.object(auth, "audit"),
        ]
        for p in self.patches:
            p.start()
        self.c = __import__("app").create_app().test_client()
        with self.c.session_transaction() as s:
            s["u"], s["csrf"] = "a", "t"
        self.H = {"X-CSRF-Token": "t"}

    def tearDown(self):
        for p in self.patches:
            p.stop()

    def test_rollback_info_availability(self):
        info = self.d.rollback_info()
        self.assertTrue(info["web"]["available"])
        self.assertFalse(info["gone"]["available"])
        old = os.path.join(self.tmp, "web", "20260101-000000.json")
        os.utime(old, (1, 1))
        self.assertFalse(self.d.rollback_info()["web"]["available"])

    def test_rollback_endpoint_rules(self):
        with unittest.mock.patch.object(self.d.jobs, "start", return_value="j1") as st:
            r = self.c.post("/api/docker/containers/web/rollback", headers=self.H)
            self.assertEqual((r.status_code, r.get_json()["job"]), (200, "j1"))
            self.assertIn("rollback", st.call_args[0][1])
        for name, code in (("gone", 400), ("comp", 400), ("nope", 404)):
            self.assertEqual(self.c.post(f"/api/docker/containers/{name}/rollback", headers=self.H).status_code, code, name)
        self.cs[0]["image_id"] = "sha256:" + "a" * 64
        self.assertEqual(self.c.post("/api/docker/containers/web/rollback", headers=self.H).status_code, 400)

    def test_prune_protects_rollback_images(self):
        dangling = json.dumps(dict(ID="aaaaaaaaaaaa", Repository="<none>", Tag="<none>")) + "\n"
        fake = unittest.mock.Mock(ok=True, out=dangling)
        with unittest.mock.patch.object(self.d, "run", return_value=fake), unittest.mock.patch.object(self.d.jobs, "start", return_value="j2") as st:
            r = self.c.post("/api/docker/prune", json={"what": "images"}, headers=self.H)
            self.assertEqual(r.status_code, 409)
            self.assertEqual(r.get_json()["rollback_for"], ["web"])
            st.assert_not_called()
            r = self.c.post("/api/docker/prune", json={"what": "images", "force_rollback": True}, headers=self.H)
            self.assertEqual((r.status_code, r.get_json()["job"]), (200, "j2"))
            self.cs[0]["image_id"] = "sha256:" + "a" * 64
            self.assertEqual(self.c.post("/api/docker/prune", json={"what": "images"}, headers=self.H).status_code, 200)


class ScanBlockApiTest(unittest.TestCase):
    def setUp(self):
        import tempfile
        from app import scanblock as core
        from app.modules import scanblock as m
        self.core, self.m = core, m
        self.tmp = tempfile.mkdtemp()
        self.patches = [
            unittest.mock.patch.object(core, "PERM_FILE", os.path.join(self.tmp, "permanent.json")),
            unittest.mock.patch.object(core, "_cfg_path", lambda: os.path.join(self.tmp, "scanblock.json")),
            unittest.mock.patch.object(core, "rebuild", lambda: unittest.mock.Mock(returncode=0, stderr="", stdout="")),
            unittest.mock.patch.object(core, "_admin_nets", lambda: []),
            unittest.mock.patch.object(m, "LAST_FILE", os.path.join(self.tmp, "last.json")),
            unittest.mock.patch.object(m, "CF_FILE", os.path.join(self.tmp, "cf.json")),
            unittest.mock.patch.object(m, "CF_HIST", os.path.join(self.tmp, "cf-hist.json")),
            unittest.mock.patch.object(m, "client_ip", lambda: "198.51.100.77"),
            unittest.mock.patch.object(auth, "load_users", return_value={"a": {"role": "admin"}}),
            unittest.mock.patch.object(auth, "audit"),
        ]
        for p in self.patches:
            p.start()
        self.c = __import__("app").create_app().test_client()
        with self.c.session_transaction() as s:
            s["u"], s["csrf"] = "a", "t"
        self.H = {"X-CSRF-Token": "t"}
        json.dump({"time": 1, "duration": 1, "ips": 2, "requests": 9, "since": 1, "suspicious_ips": 2, "suspicious_requests": 5, "skipped": {},
                   "activity": {}, "candidates": [
                       {"net": "203.0.113.5", "ips": 1, "n": 4, "kind": "path", "why": "x", "hosts": ["a"], "last": 1, "ua": "", "paths": []},
                       {"net": "198.51.100.77", "ips": 1, "n": 1, "kind": "path", "why": "x", "hosts": ["a"], "last": 1, "ua": "", "paths": []},
                       {"net": "10.9.8.7", "ips": 1, "n": 1, "kind": "path", "why": "x", "hosts": ["a"], "last": 1, "ua": "", "paths": []}]},
                  open(m.LAST_FILE, "w"))

    def tearDown(self):
        for p in self.patches:
            p.stop()

    def test_state_and_apply_flow(self):
        st = self.c.get("/api/scanblock/state").get_json()
        self.assertEqual(len(st["result"]["candidates"]), 3)
        r = self.c.post("/api/scanblock/apply", json={"nets": ["203.0.113.5"]}, headers=self.H)
        self.assertEqual(r.status_code, 200)
        self.assertEqual([e["net"] for e in self.core.load_perm()], ["203.0.113.5"])
        st = self.c.get("/api/scanblock/state").get_json()
        self.assertEqual(len(st["result"]["candidates"]), 2)
        self.assertEqual(len(st["permanent"]), 1)

    def test_apply_refuses_unknown_operator_and_protected(self):
        post = lambda nets: self.c.post("/api/scanblock/apply", json={"nets": nets}, headers=self.H)
        self.assertEqual(post(["8.8.8.8"]).status_code, 400)
        self.assertEqual(post(["198.51.100.77"]).status_code, 400)
        self.assertEqual(post(["10.9.8.7"]).status_code, 400)
        self.assertEqual(self.core.load_perm(), [])

    def test_manual_add_unblock_and_allow(self):
        post = lambda u, b: self.c.post("/api/scanblock/" + u, json=b, headers=self.H)
        self.assertEqual(post("add", {"net": "104.16.1.1"}).status_code, 400)
        self.assertEqual(post("add", {"net": "10.0.0.0/8"}).status_code, 400)
        self.assertEqual(post("add", {"net": "garbage"}).status_code, 400)
        self.assertEqual(post("add", {"net": "192.0.2.0/24", "why": "Test"}).status_code, 200)
        self.assertEqual([e["net"] for e in self.core.load_perm()], ["192.0.2.0/24"])
        self.assertEqual(post("unblock", {"net": "192.0.2.0/24"}).status_code, 200)
        self.assertEqual(self.core.load_perm(), [])
        self.assertEqual([a["net"] for a in self.core.load_cfg()["allow"]], ["192.0.2.0/24"])
        self.assertEqual(post("unblock", {"net": "192.0.2.0/24"}).status_code, 404)
        post("allow/remove", {"net": "192.0.2.0/24"})
        self.assertEqual(self.core.load_cfg()["allow"], [])

    def test_settings_validation_and_auth(self):
        post = lambda b: self.c.post("/api/scanblock/settings", json=b, headers=self.H)
        self.assertEqual(post({"auto_apply": True}).status_code, 200)
        self.assertFalse(self.core.load_cfg()["auto_apply"])
        post({"auto_scan": True, "auto_apply": True, "auto_hour": 99})
        c = self.core.load_cfg()
        self.assertEqual((c["auto_scan"], c["auto_apply"], c["auto_hour"]), (True, True, 23))
        anon = __import__("app").create_app().test_client()
        self.assertIn(anon.post("/api/scanblock/apply", json={"nets": ["1.2.3.4"]}).status_code, (401, 403))

    def test_cloudflare_sync_creates_missing_and_deletes_stale(self):
        from app import cloudflare as cf
        self.core.save_perm([{"net": "203.0.113.5", "why": "a", "added": "x"}, {"net": "198.51.100.0/24", "why": "b", "added": "x"},
                             {"net": "2001:db8:1::/64", "why": "c", "added": "x"}, {"net": "10.9.8.7", "why": "protected", "added": "x"}])
        made, gone = [], []
        with unittest.mock.patch.object(cf, "list_owned", return_value={"203.0.113.5": "r1", "192.0.2.9": "r2"}), \
                unittest.mock.patch.object(cf, "create", side_effect=lambda n, w="": (_ for _ in ()).throw(cf.Duplicate("dup")) if n == "2001:db8:1::/64" else made.append(n)), \
                unittest.mock.patch.object(cf, "delete", side_effect=lambda i: gone.append(i)), \
                unittest.mock.patch.object(self.m.time, "sleep"):
            res = self.m.cf_sync()
        self.assertEqual(made, ["198.51.100.0/24"])
        self.assertEqual(gone, ["r2"])
        self.assertEqual((res["added"], res["removed"], res["failed"], res["wanted"]), (1, 1, 0, 3))
        self.assertEqual(sorted(res["nets"]), ["198.51.100.0/24", "2001:db8:1::/64", "203.0.113.5"])
        h = self.m.cf_history()
        self.assertEqual((len(h), h[0]["added"], h[0]["removed"], h[0]["failed"]), (1, 1, 1, 0))
        with unittest.mock.patch.object(cf, "list_owned", return_value={"203.0.113.5": "r1", "198.51.100.0/24": "r3", "2001:db8:1::/64": "r4"}), \
                unittest.mock.patch.object(self.m.time, "sleep"):
            self.m.cf_sync()
        self.assertEqual(len(self.m.cf_history()), 1)
        for i in range(40):
            self.m._cf_record(dict(time=i, added=0, removed=0, failed=1, wanted=0, error="x"))
        self.assertEqual(len(self.m.cf_history()), self.m.CF_HIST_MAX)
        self.assertEqual(self.c.get("/api/scanblock/state").get_json()["cloudflare"]["history"][0]["time"], 39)

    def test_cloudflare_rule_mapping(self):
        from app import cloudflare as cf
        self.assertEqual(cf.rule_for("1.2.3.4"), {"target": "ip", "value": "1.2.3.4"})
        self.assertEqual(cf.rule_for("1.2.3.0/24"), {"target": "ip_range", "value": "1.2.3.0/24"})
        self.assertEqual(cf.rule_for("2001:db8::1")["target"], "ip6")
        with self.assertRaises(cf.CloudflareError):
            cf.rule_for("1.2.3.0/25")

    def test_allow_list_is_skipped_by_classify_and_known_net_is_not_reproposed(self):
        stats = {"203.0.113.5": {"n": 5, "bad": 5, "hot": {"/.env", "/.git/config"}, "hotn": 2, "ua": collections.Counter({"x": 5}), "hosts": {"a"}, "ok": 0, "paths": collections.Counter()}}
        blocked, _ = self.core.classify(stats, False)
        self.assertIn("203.0.113.5", blocked)
        blocked, sk = self.core.classify(stats, False, allow=[{"net": "203.0.113.0/24"}])
        self.assertEqual((blocked, sk["exempt list"]), ({}, 1))
        blocked, sk = self.core.classify(stats, False, blocked_nets=[{"net": "203.0.113.5"}])
        self.assertEqual((blocked, sk["already banned"]), ({}, 1))


if __name__ == "__main__":
    unittest.main(verbosity=2)


class CertCacheTest(unittest.TestCase):
    def test_cert_details_cached_and_days_recomputed(self):
        from app.modules import certs
        calls = []
        orig = certs._cert_details
        exp = time.time() + 40 * 86400 + 100
        def fake(path=None, der=None):
            calls.append(1)
            return dict(expires=exp, days_left=999, not_before=None, domains=["a.de"], issuer="X")
        certs._cert_details = fake
        certs._cert_cache.clear()
        try:
            a = certs.cert_details(der=b"abc")
            b = certs.cert_details(der=b"abc")
            c = certs.cert_details(der=b"other")
        finally:
            certs._cert_details = orig
            certs._cert_cache.clear()
        self.assertEqual(len(calls), 2)
        self.assertEqual(a["days_left"], 40)
        self.assertEqual(b["days_left"], 40)
        self.assertEqual(c["domains"], ["a.de"])


class HeatTest(unittest.TestCase):
    def _fill(self, temp, thr_ms=0, minutes=6, step=10):
        from app.modules import hwhealth
        now = time.time()
        with hwhealth._heat_lock:
            hwhealth._heat.clear()
            for i in range(int(minutes * 60 / step)):
                hwhealth._heat.append((now - minutes * 60 + i * step, temp, thr_ms))
        return hwhealth

    def test_heat_levels(self):
        hw = self._fill(70)
        self.assertEqual(hw.heat_status()[0], "ok")
        hw = self._fill(92)
        self.assertEqual(hw.heat_status()[0], "warn")
        hw = self._fill(97)
        st, msg = hw.heat_status()
        self.assertEqual(st, "crit")
        self.assertIn("97", msg)

    def test_heat_throttle_share_triggers(self):
        hw = self._fill(80, thr_ms=2000)
        self.assertEqual(hw.heat_status()[0], "crit")

    def test_short_peak_does_not_alert(self):
        hw = self._fill(70)
        with hw._heat_lock:
            for i in range(3):
                hw._heat.append((time.time() - i, 100, 0))
        self.assertEqual(hw.heat_status()[0], "ok")

    def test_too_few_samples_ok(self):
        hw = self._fill(99, minutes=1)
        self.assertEqual(hw.heat_status()[0], "ok")

    def test_new_day_insert_with_extended_table(self):
        import datetime as dt
        from app import store
        from app.modules import hwhealth
        day = "2099-01-01"
        store.conn().execute("DELETE FROM hw_daily WHERE day=?", (day,)); store.conn().commit()
        real = dt.date
        class D(real):
            @classmethod
            def fromtimestamp(cls, ts):
                return real.fromisoformat(day)
        orig = hwhealth.dt.date
        hwhealth.dt.date = D
        try:
            hwhealth.sample()
        finally:
            hwhealth.dt.date = orig
        self.assertTrue(store.conn().execute("SELECT 1 FROM hw_daily WHERE day=?", (day,)).fetchone())
        store.conn().execute("DELETE FROM hw_daily WHERE day=?", (day,)); store.conn().commit()


class TempHysteresisTest(unittest.TestCase):
    def test_spikes_do_not_flap(self):
        from app.modules import system
        hist, state = system.collections.deque(), {"warn": False}
        seq = [50, 88, 53, 77, 55, 85, 52, 79, 54, 80]
        out = [system.temp_status(v, 75, now=1000 + 30 * i, hist=hist, state=state)[0] for i, v in enumerate(seq)]
        self.assertEqual(set(out), {"ok"})

    def test_sustained_heat_warns_and_clears_with_margin(self):
        from app.modules import system
        hist, state = system.collections.deque(), {"warn": False}
        t = 1000
        for _ in range(12):
            r = system.temp_status(80, 75, now=t, hist=hist, state=state); t += 30
        self.assertEqual(r[0], "warn")
        for v in (72, 72, 72, 72, 72, 72, 72, 72, 72, 72):
            r = system.temp_status(v, 75, now=t, hist=hist, state=state); t += 30
        self.assertEqual(r[0], "warn")
        for _ in range(12):
            r = system.temp_status(60, 75, now=t, hist=hist, state=state); t += 30
        self.assertEqual(r[0], "ok")
        self.assertIn("Ø 5 Min.", r[1])


class ProbeDebounceTest(unittest.TestCase):
    def test_single_timeout_is_warn_second_is_crit(self):
        from app.modules import apache
        s = dict(enabled=True, https=True)
        base = dict(status=None, error="TimeoutError: _ssl.c:975: The handshake operation timed out", tls_error=None, ms=None)
        self.assertEqual(apache.site_state(s, dict(base, timeout_streak=1))[0], "warn")
        self.assertEqual(apache.site_state(s, dict(base, timeout_streak=2))[0], "crit")
        refused = dict(base, error="ConnectionRefusedError: refused")
        self.assertEqual(apache.site_state(s, refused)[0], "crit")
        self.assertEqual(apache.site_state(s, dict(base, timeout_streak=2, timeout_for=6))[0], "warn")
        self.assertEqual(apache.site_state(s, dict(base, timeout_streak=2, timeout_for=60))[0], "crit")

    def test_concurrent_runs_count_once(self):
        from app.modules import apache
        to = lambda: dict(error="TimeoutError: x timed out")
        ok = lambda: dict(error=None)
        apache._streak.clear()
        r1 = [("a.example", to())]; apache._count_timeouts(r1, now=1000)
        r2 = [("a.example", to())]; apache._count_timeouts(r2, now=1006)
        self.assertEqual((r2[0][1]["timeout_streak"], r2[0][1]["timeout_for"]), (1, 6))
        r3 = [("a.example", to())]; apache._count_timeouts(r3, now=1060)
        self.assertEqual((r3[0][1]["timeout_streak"], r3[0][1]["timeout_for"]), (2, 60))
        s = dict(enabled=True, https=True)
        self.assertEqual(apache.site_state(s, dict(r3[0][1], status=None, tls_error=None, ms=None))[0], "crit")
        r4 = [("a.example", ok())]; apache._count_timeouts(r4, now=1090)
        self.assertEqual((r4[0][1]["timeout_streak"], r4[0][1]["timeout_for"]), (0, 0))
        apache._streak.clear()


class DockerRecreateTest(unittest.TestCase):
    @staticmethod
    def _tool():
        import importlib.util
        spec = importlib.util.spec_from_file_location(
            "docker_recreate", os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "tools", "docker_recreate.py"))
        m = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(m)
        return m

    def _fixture(self):
        cid = "a" * 64
        ci = dict(Id=cid, Name="/redis", Image="sha256:old", State=dict(Running=True),
                  Config=dict(Image="redis", Hostname=cid[:12], Env=["PATH=/bin", "REDIS_VERSION=7", "MINE=value", "ALT_DEFAULT=1"],
                              Entrypoint=["docker-entrypoint.sh"], Cmd=["sh", "-c", "redis-server /x.conf"], User="",
                              Labels={"img.label": "alt", "own": "1"}, Healthcheck=None, Volumes={"/data": {}}),
                  HostConfig=dict(NetworkMode="mynet", Binds=["/root/redis:/usr/local/etc/redis", "redis:/data"],
                                  PortBindings={"6379/tcp": [{"HostIp": "127.0.0.1", "HostPort": "6379"}]},
                                  RestartPolicy=dict(Name="always"), Mounts=None),
                  Mounts=[dict(Type="volume", Name="b" * 64, Destination="/anon", RW=True),
                          dict(Type="volume", Name="redis", Destination="/data", RW=True)],
                  NetworkSettings=dict(Networks={"mynet": dict(Aliases=["cache", cid[:12]], IPAMConfig=None),
                                                 "other": dict(Aliases=["second"], IPAMConfig=dict(IPv4Address="10.1.0.5"))}))
        img = dict(Config=dict(Env=["PATH=/bin", "REDIS_VERSION=7", "ALT_DEFAULT=1"], Entrypoint=["docker-entrypoint.sh"], Cmd=["redis-server"],
                               Labels={"img.label": "alt"}))
        return ci, img

    def test_image_defaults_not_carried_over(self):
        t = self._tool()
        ci, img = self._fixture()
        body, primary, extra = t.build_create(ci, img, "redis")
        self.assertEqual(body["Env"], ["MINE=value"])
        self.assertNotIn("Entrypoint", body)
        self.assertEqual(body["Cmd"], ["sh", "-c", "redis-server /x.conf"])
        self.assertEqual(body["Labels"], {"own": "1"})
        self.assertNotIn("Hostname", body)
        self.assertNotIn("Volumes", body)

    def test_volumes_ports_networks_preserved(self):
        t = self._tool()
        ci, img = self._fixture()
        body, primary, extra = t.build_create(ci, img, "redis")
        self.assertIn(f"{'b' * 64}:/anon", body["HostConfig"]["Binds"])
        self.assertEqual(sum(1 for b in body["HostConfig"]["Binds"] if b.endswith(":/data")), 1)
        self.assertEqual(body["HostConfig"]["PortBindings"], ci["HostConfig"]["PortBindings"])
        self.assertEqual(body["HostConfig"]["RestartPolicy"], dict(Name="always"))
        self.assertEqual(primary, "mynet")
        self.assertEqual(body["NetworkingConfig"]["EndpointsConfig"]["mynet"], {"Aliases": ["cache"]})
        self.assertEqual(extra["other"]["IPAMConfig"], dict(IPv4Address="10.1.0.5"))

    def test_host_network_and_default_bridge(self):
        t = self._tool()
        ci, img = self._fixture()
        ci["HostConfig"]["NetworkMode"] = "host"
        ci["NetworkSettings"]["Networks"] = {"host": {}}
        body, primary, extra = t.build_create(ci, img, "redis")
        self.assertIsNone(primary)
        self.assertNotIn("NetworkingConfig", body)
        ci["HostConfig"]["NetworkMode"] = "bridge"
        ci["NetworkSettings"]["Networks"] = {"bridge": {"Aliases": None}}
        body, primary, extra = t.build_create(ci, img, "redis")
        self.assertNotIn("NetworkingConfig", body)

    def test_node_checks_major_jump_and_dependency_regressions(self):
        t = self._tool()
        ci = dict(Image="sha256:old", Config=dict(WorkingDir="/app"), Mounts=[dict(Type="bind", Source="/x", Destination="/app")])
        img = lambda v: dict(Id="sha256:" + v, Config=dict(Env=["PATH=/bin", f"NODE_VERSION={v}"]))
        args = lambda **k: type("A", (), {"allow_major": False, "skip_smoke": False, **k})()
        said = []
        with unittest.mock.patch.object(t, "say", said.append):
            with self.assertRaises(SystemExit):
                t.node_checks(args(), ci, img("25.4.0"), img("26.1.0"), "x")
            with unittest.mock.patch.object(t, "smoke_test", side_effect=[{"a": "ok", "b": "ok"}, {"a": "ok", "b": "ok"}]):
                t.node_checks(args(allow_major=True), ci, img("25.4.0"), img("26.1.0"), "x")
            with unittest.mock.patch.object(t, "smoke_test", side_effect=[{"a": "ok", "b": "ok"}, {"a": "ok", "b": "ERR_DLOPEN_FAILED"}]):
                with self.assertRaises(SystemExit):
                    t.node_checks(args(), ci, img("25.4.0"), img("25.9.0"), "x")
            with unittest.mock.patch.object(t, "smoke_test", side_effect=[{"a": "ok", "b": "broken"}, {"a": "ok", "b": "broken"}]):
                t.node_checks(args(), ci, img("25.4.0"), img("25.9.0"), "x")
            with unittest.mock.patch.object(t, "smoke_test") as sm:
                t.node_checks(args(), ci, dict(Config=dict(Env=[])), dict(Config=dict(Env=[])), "x")
                sm.assert_not_called()
        self.assertTrue(any("confirmed explicitly" in m for m in said))
        self.assertTrue(any("Note: not loadable with the old image either" in m for m in said))

    def test_node_guard_versions(self):
        from app.modules import updates
        with unittest.mock.patch.object(updates, "remote_env", return_value=["NODE_VERSION=26.0.1"]):
            g = updates.node_guard("node:alpine", ["NODE_VERSION=25.4.0"], "h", "library/node", "alpine")
        self.assertEqual((g["local"], g["remote"], g["major_jump"]), ("25.4.0", "26.0.1", True))
        with unittest.mock.patch.object(updates, "remote_env", return_value=["NODE_VERSION=25.9.2"]):
            self.assertFalse(updates.node_guard("node:alpine", ["NODE_VERSION=25.4.0"], "h", "library/node", "alpine")["major_jump"])
        with unittest.mock.patch.object(updates, "remote_env", side_effect=RuntimeError("x")):
            g = updates.node_guard("node:alpine", ["NODE_VERSION=25.4.0"], "h", "library/node", "alpine")
        self.assertIsNone(g["remote"])
        self.assertIn("error", g)

    def test_update_mode_rules(self):
        from app.modules import docker
        base = dict(image="redis", compose=None, compose_dir=None)
        self.assertEqual(docker.update_mode(base)[0], "recreate")
        self.assertEqual(docker.update_mode(dict(base, image="node:alpine"))[0], "recreate")
        with unittest.mock.patch.dict(docker.CFG["updates"], {"docker_no_update": ["node"]}):
            self.assertEqual(docker.update_mode(dict(base, image="node:alpine"))[0], None)
            self.assertEqual(docker.update_mode(dict(base, image="docker.io/library/node:22-alpine"))[0], None)
        self.assertEqual(docker.update_mode(base, dict(status="local"))[0], None)
        self.assertEqual(docker.update_mode(dict(base, image="sha256:abcd"))[0], None)
        self.assertEqual(docker.update_mode(dict(base, compose="p", compose_dir="/nonexistent"))[0], None)
        self.assertEqual(docker.update_mode(dict(base, compose="p", compose_dir="/tmp"))[0], "compose")
        self.assertEqual(docker.repo_of("ghcr.io/seerr-team/seerr:latest"), "ghcr.io/seerr-team/seerr")


class DockerOverviewTest(unittest.TestCase):
    def test_overview_twice_does_not_mutate_cache(self):
        from app import create_app
        from app.modules import docker, firewall
        shared = [dict(id="a", name="x", image="redis", image_id="sha256:1", running=True, health=None, compose=None, compose_dir=None,
                       env=["A=1"], ports=[dict(proto="tcp", host_port=80, host_ip=None, container_port=80)])]
        o_inspect, o_stats, o_expo = docker.inspect_all, docker.stats, firewall.docker_exposure
        docker.inspect_all = lambda: shared
        docker.stats = lambda: {}
        firewall.docker_exposure = lambda: {}
        try:
            app = create_app()
            with app.test_request_context("/api/docker/containers"):
                r1 = docker.api_containers()
                r2 = docker.api_containers()
        finally:
            docker.inspect_all, docker.stats, firewall.docker_exposure = o_inspect, o_stats, o_expo
        self.assertEqual(r1.get_json()["containers"][0]["env_count"], 1)
        self.assertEqual(r2.get_json()["containers"][0]["env_count"], 1)
        self.assertIn("env", shared[0])

    def test_docker_info_pending_after_recreate(self):
        from app import store
        from app.modules import updates
        store.kv_set("upd:docker", dict(checked=1, images={"redis": dict(status="update", local_id="sha256:1", containers=["x"])},
                                       cimg={"x": "sha256:1"}))
        self.assertEqual(updates.docker_info(dict(name="x", image="redis", image_id="sha256:1"))["status"], "update")
        self.assertEqual(updates.docker_info(dict(name="x", image="redis", image_id="sha256:2"))["status"], "pending")

    def test_docker_info_stale_container_can_be_updated(self):
        from app import store
        from app.config import CFG
        from app.modules import docker, updates
        store.kv_set("upd:docker", dict(checked=1, images={"redis": dict(status="ok", local_id="sha256:2", containers=["x"])},
                                       cimg={"x": "sha256:1"}))
        c = dict(name="x", image="redis", image_id="sha256:1", compose=None, compose_dir=None)
        info = updates.docker_info(c)
        self.assertEqual(info["status"], "ok")
        self.assertTrue(info["stale_container"])
        self.assertEqual(docker.update_mode(c, info)[0], "recreate")
        dk = store.kv_get("upd:docker")
        self.assertEqual([n for i in dk["images"].values() for n in i["containers"] if dk["cimg"][n] != i["local_id"]], ["x"])
        old = CFG["updates"].get("docker_guarded")
        CFG["updates"]["docker_guarded"] = ["redis"]
        calls = []
        o_run = updates.run
        updates.run = lambda cmd, **kw: (calls.append(cmd[-1]), type("R", (), dict(ok=True, out=json.dumps(["NODE_VERSION=22.1.0" if cmd[-1] == "sha256:1" else "NODE_VERSION=24.0.0"])))())[1]
        updates._stale_guard.clear()
        try:
            g = updates.docker_info(c)["guard"]
        finally:
            updates.run = o_run
            CFG["updates"]["docker_guarded"] = old
        self.assertEqual((g["local"], g["remote"], g["major_jump"]), ("22.1.0", "24.0.0", True))


class DockerRemapBindTest(unittest.TestCase):
    def test_remap_binds(self):
        import importlib.util
        spec = importlib.util.spec_from_file_location(
            "docker_recreate", os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "tools", "docker_recreate.py"))
        t = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(t)
        body = dict(HostConfig=dict(Binds=["app_data:/app", "/etc/x:/x:ro", "app_data2:/y"]))
        t.remap_binds(body, ["app_data=/srv/docker/app/data"])
        self.assertEqual(body["HostConfig"]["Binds"], ["/srv/docker/app/data:/app", "/etc/x:/x:ro", "app_data2:/y"])
        with self.assertRaises(SystemExit):
            t.remap_binds(body, ["missing=/x"])


class DockerEnvFileTest(unittest.TestCase):
    def test_add_env_file(self):
        import importlib.util, tempfile
        spec = importlib.util.spec_from_file_location(
            "docker_recreate", os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "tools", "docker_recreate.py"))
        t = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(t)
        with tempfile.NamedTemporaryFile("w", suffix=".env", delete=False) as f:
            f.write('# Comment\n\nDISCORD_TOKEN="abc.def"\nLOG=1\n')
        body = dict(Env=["PATH=/bin", "LOG=0"])
        names = t.add_env_file(body, f.name)
        os.unlink(f.name)
        self.assertEqual(names, ["DISCORD_TOKEN", "LOG"])
        self.assertEqual(sorted(body["Env"]), ["DISCORD_TOKEN=abc.def", "LOG=1", "PATH=/bin"])


class Fail2banTest(unittest.TestCase):
    LOG = "\n".join([
        "2026-11-20 13:42:41,100 fail2ban.filter         [1092]: INFO    [sshd] Found 2.57.121.25 - 2026-11-20 13:42:41",
        "2026-11-20 13:42:41,200 fail2ban.observer       [1092]: INFO    [sshd] Found 2.57.121.25, bad - 2026-11-20 13:42:41, 5 # -> 3, Ban",
        "2026-11-20 13:43:00,000 fail2ban.filter         [1092]: INFO    [apache-auth] Found 34.1.2.3 - 2026-11-20 13:43:00",
        "2026-11-20 13:53:17,736 fail2ban.actions        [1092]: NOTICE  [apache-auth] Ban 35.233.98.80",
        "2026-11-20 13:53:17,737 fail2ban.observer       [1092]: NOTICE  [apache-auth] Increase Ban 35.233.98.80 (2 # 2h -> 2026-11-20 15:53:17)",
        "2026-11-20 14:28:24,165 fail2ban.actions        [1092]: NOTICE  [apache-auth] Unban 20.214.228.16",
        "2026-11-20 14:29:00,000 fail2ban.actions        [1092]: NOTICE  [sshd] Restore Ban 80.94.92.179",
        "2026-11-20 14:30:00,000 fail2ban.server         [1092]: INFO    Jail 'sshd' started",
    ])

    def setUp(self):
        from app.modules import fail2ban as f
        self.f = f
        f._log_events.clear()

    def test_log_parsing_ignores_observer_duplicates(self):
        with unittest.mock.patch.object(self.f, "_tail", return_value=self.LOG.splitlines()):
            found, bans = self.f._log_events()
        self.assertEqual([(x["jail"], x["ip"]) for x in found], [("sshd", "2.57.121.25"), ("apache-auth", "34.1.2.3")])
        self.assertEqual([(b["kind"], b["ip"]) for b in bans],
                         [("ban", "35.233.98.80"), ("increase", "35.233.98.80"), ("unban", "20.214.228.16"), ("restore", "80.94.92.179")])
        self.assertIn("2 # 2h", bans[1]["extra"])
        self.f._log_events.clear()

    def test_ban_time_line(self):
        m = self.f.RE_BANTIME.match("62.60.130.219 \t2026-11-20 02:38:13 + 115200 = 2026-11-21 10:38:13")
        self.assertEqual((m.group(1), int(m.group(3))), ("62.60.130.219", 115200))
        self.assertEqual(self.f._ts(m.group(4)) - self.f._ts(m.group(2)), 115200 + 0)

    def test_ignored_ip(self):
        ign = ["127.0.0.0/8", "10.0.0.0/8", "203.0.113.7/32", "192.168.1.5-192.168.1.9", "not-valid"]
        self.assertTrue(self.f._ignored("203.0.113.7", ign))
        self.assertTrue(self.f._ignored("10.1.2.3", ign))
        self.assertTrue(self.f._ignored("192.168.1.7", ign))
        self.assertFalse(self.f._ignored("192.168.1.10", ign))
        self.assertFalse(self.f._ignored("8.8.8.8", ign))
        self.assertFalse(self.f._ignored("2001:db8::1", ign))

    def test_ssh_user_regex(self):
        for line, user, ip in [("Invalid user admin from 2.57.121.25 port 15202", "admin", "2.57.121.25"),
                               ("Failed publickey for invalid user bob from 1.2.3.4 port 5 ssh2", "bob", "1.2.3.4"),
                               ("Connection closed by invalid user root 80.94.95.116 port 37712 [preauth]", None, None)]:
            m = self.f.RE_SSH_USER.search(line)
            if user:
                self.assertEqual((m.group(1) or m.group(2), m.group(4)), (user, ip))

    def test_unban_validates_and_audits(self):
        app = __import__("app").create_app()
        c = app.test_client()
        with unittest.mock.patch.object(auth, "load_users", return_value={"a": {"role": "admin"}}), \
                unittest.mock.patch.object(self.f, "_jail_names", return_value=["sshd"]), \
                unittest.mock.patch.object(self.f, "run", return_value=util.CmdResult(0, "1", "")) as run, \
                unittest.mock.patch.object(auth, "audit"):
            with c.session_transaction() as s:
                s["u"], s["csrf"] = "a", "t"
            H = {"X-CSRF-Token": "t"}
            self.assertEqual(c.post("/api/f2b/unban", json={"ip": "x"}, headers=H).status_code, 400)
            self.assertEqual(c.post("/api/f2b/unban", json={"ip": "1.2.3.4", "jail": "nope"}, headers=H).status_code, 400)
            self.assertEqual(c.post("/api/f2b/ban", json={"ip": "127.0.0.1", "jail": "sshd"}, headers=H).status_code, 400)
            r = c.post("/api/f2b/unban", json={"ip": "1.2.3.4", "jail": "sshd"}, headers=H)
            self.assertEqual(r.status_code, 200)
            self.assertEqual(run.call_args[0][0], ["fail2ban-client", "set", "sshd", "unbanip", "1.2.3.4"])
            c.post("/api/f2b/unban", json={"ip": "1.2.3.4"}, headers=H)
            self.assertEqual(run.call_args[0][0], ["fail2ban-client", "unban", "1.2.3.4"])
        with c.session_transaction() as s:
            s.clear()
        self.assertEqual(c.post("/api/f2b/unban", json={"ip": "1.2.3.4"}).status_code, 403)


class SettingsApiTest(unittest.TestCase):
    def setUp(self):
        import tempfile
        from app import config as cfgmod, scanblock as sbcore, secrets_store
        self.cfgmod, self.secrets = cfgmod, secrets_store
        self.tmp = tempfile.mkdtemp()
        self.audit = unittest.mock.patch.object(auth, "audit").start()
        self.patches = [
            unittest.mock.patch.object(cfgmod, "CONFIG_PATH", os.path.join(self.tmp, "config.json")),
            unittest.mock.patch.object(cfgmod, "DATA_DIR", self.tmp),
            unittest.mock.patch.object(secrets_store, "PATH", os.path.join(self.tmp, "secrets.json")),
            unittest.mock.patch.object(secrets_store, "DATA_DIR", self.tmp),
            unittest.mock.patch.object(sbcore, "ADMIN_FILE", os.path.join(self.tmp, "admin-ips.list")),
            unittest.mock.patch.object(auth, "load_users", return_value={"a": {"role": "admin"}, "v": {"role": "viewer"}}),
        ]
        for p in self.patches:
            p.start()
        cfgmod.reload()
        self.c = __import__("app").create_app().test_client()
        self.H = {"X-CSRF-Token": "t"}
        self.login("a")

    def login(self, who):
        with self.c.session_transaction() as s:
            s["u"], s["csrf"] = who, "t"

    def tearDown(self):
        unittest.mock.patch.stopall()
        self.cfgmod.refresh()

    def test_secret_roundtrip_never_leaks(self):
        r = self.c.post("/api/settings/secret", json=dict(name="jellyfin_api_key", value="secret-value-123"), headers=self.H)
        self.assertEqual(r.status_code, 200)
        self.assertNotIn(b"secret-value-123", r.data)
        self.assertEqual(oct(os.stat(self.secrets.PATH).st_mode & 0o777), "0o600")
        o = self.c.get("/api/settings/")
        self.assertNotIn(b"secret-value-123", o.data)
        st = {s["name"]: s["set"] for s in o.get_json()["secrets"]}
        self.assertTrue(st["jellyfin_api_key"])
        self.assertFalse(st["cloudflare_token"])
        for call in self.audit.call_args_list:
            self.assertNotIn("secret-value-123", repr(call))
        self.assertNotIn("secret-value-123", open(self.cfgmod.CONFIG_PATH).read() if os.path.exists(self.cfgmod.CONFIG_PATH) else "")
        self.assertEqual(self.secrets.get("jellyfin_api_key"), "secret-value-123")
        self.c.post("/api/settings/secret", json=dict(name="jellyfin_api_key", delete=True), headers=self.H)
        self.assertEqual(self.secrets.get("jellyfin_api_key"), "")

    def test_secret_validation(self):
        for body in (dict(name="nope", value="x"), dict(name="jellyfin_api_key", value=""), dict(name="jellyfin_api_key", value="a\nb")):
            self.assertEqual(self.c.post("/api/settings/secret", json=body, headers=self.H).status_code, 400)

    def test_viewer_gets_only_features(self):
        self.login("v")
        j = self.c.get("/api/settings/").get_json()
        self.assertIn("features", j)
        self.assertNotIn("groups", j)
        self.assertNotIn("secrets", j)
        self.assertEqual(self.c.post("/api/settings/secret", json=dict(name="jellyfin_api_key", value="x"), headers=self.H).status_code, 403)

    def test_save_config_validates_and_applies(self):
        post = lambda v: self.c.post("/api/settings/config", json=dict(values=v), headers=self.H)
        self.assertEqual(post({"paths.media": "relative/path"}).status_code, 400)
        self.assertEqual(post({"paths.media": "/srv/../etc"}).status_code, 400)
        self.assertEqual(post({"unknown.key": "x"}).status_code, 400)
        self.assertEqual(post({"minecraft.port": "abc"}).status_code, 400)
        self.assertEqual(post({"public_iface": "missing0"}).status_code, 400)
        r = post({"paths.media": "/srv/media", "minecraft.port": "25570", "alerts.enabled": True, "media_dirs": "Movies\n\nSeries\n"})
        self.assertEqual(r.status_code, 200, r.data)
        self.assertEqual(self.cfgmod.CFG["paths"]["media"], "/srv/media")
        self.assertEqual(self.cfgmod.CFG["minecraft"]["port"], 25570)
        self.assertEqual(self.cfgmod.CFG["media_dirs"], ["Movies", "Series"])
        self.assertEqual(oct(os.stat(self.cfgmod.CONFIG_PATH).st_mode & 0o777), "0o600")
        self.assertEqual(self.cfgmod.CFG["paths"]["apache_log_dir"], self.cfgmod.DEFAULTS["paths"]["apache_log_dir"])
        self.assertEqual(self.cfgmod.STATUS["unknown"], [])

    def test_features_hide_pages_and_providers(self):
        from app import features
        self.assertTrue(features.provider_on("docker"))
        r = self.c.post("/api/settings/features", json=dict(features=dict(docker=False, media=False)), headers=self.H)
        self.assertEqual(r.status_code, 200)
        self.assertFalse(features.provider_on("docker"))
        self.assertFalse(features.provider_on("mediaconvert"))
        self.assertTrue(features.provider_on("system"))
        self.assertEqual(set(self.c.get("/api/settings/").get_json()["hidden_pages"]), {"docker", "media", "nginx"})
        self.assertEqual(self.c.post("/api/settings/features", json=dict(features=dict(bogus=True)), headers=self.H).status_code, 400)

    def test_admin_ips_file(self):
        post = lambda ips: self.c.post("/api/settings/admin-ips", json=dict(ips=ips), headers=self.H)
        self.assertEqual(post(["not-an-ip"]).status_code, 400)
        self.assertEqual(post(["10.0.0.0/8"]).status_code, 400)
        r = post(["203.0.113.7", "203.0.113.0/24  # office", ""])
        self.assertEqual(r.status_code, 200, r.data)
        from app import scanblock as sb
        self.assertEqual(sb.admin_ips(), ["203.0.113.7", "203.0.113.0/24"])

    def test_detect_preview_changes_nothing(self):
        r = self.c.post("/api/settings/detect", json={}, headers=self.H)
        self.assertEqual(r.status_code, 200)
        j = r.get_json()
        self.assertIn("report", j)
        self.assertNotIn("config", j)
        self.assertFalse(os.path.exists(self.cfgmod.CONFIG_PATH))


class DetectTest(unittest.TestCase):
    def setUp(self):
        from app import detect
        self.d = detect

    def test_unit_name(self):
        self.assertEqual(self.d._unit_name("apache2"), "apache2.service")
        self.assertEqual(self.d._unit_name("postfix@-"), "postfix.service")
        self.assertEqual(self.d._unit_name("certbot.timer"), "certbot.timer")

    def test_default_iface_from_route_table(self):
        table = ("Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT\n"
                 "eth9\t00000000\t0101A8C0\t0003\t0\t0\t100\t00000000\t0\t0\t0\n"
                 "wlan0\t00000000\t0101A8C0\t0003\t0\t0\t600\t00000000\t0\t0\t0\n"
                 "docker0\t000011AC\t00000000\t0001\t0\t0\t0\t0000FFFF\t0\t0\t0\n")
        with unittest.mock.patch("builtins.open", unittest.mock.mock_open(read_data=table)):
            self.assertEqual(self.d.default_iface(), "eth9")

    def test_detect_without_software_disables_features(self):
        with unittest.mock.patch.object(self.d, "_have", return_value=False), \
                unittest.mock.patch.object(self.d, "unit_files", return_value=set()), \
                unittest.mock.patch.object(self.d, "_isfile", return_value=False), \
                unittest.mock.patch.object(self.d, "_isdir", return_value=False), \
                unittest.mock.patch.object(self.d, "_docker_containers", return_value=[]):
            res = self.d.detect()
        self.assertFalse(any(res["features"].values()))
        self.assertEqual(res["config"]["services"], {})
        self.assertNotIn("minecraft", res["config"])

    def test_detect_finds_installed_software(self):
        isdir = lambda p: p in ("/etc/apache2/sites-available", "/etc/apache2/sites-enabled", "/var/log/apache2", "/srv/media")
        isfile = lambda p: p in ("/etc/postfix/main.cf", "/opt/minecraft/server.properties")
        with unittest.mock.patch.object(self.d, "_have", side_effect=lambda c: c in ("apache2ctl", "docker")), \
                unittest.mock.patch.object(self.d, "unit_files", return_value={"apache2.service", "postfix.service", "ssh.service", "jellyfin.service"}), \
                unittest.mock.patch.object(self.d, "_isfile", isfile), unittest.mock.patch.object(self.d, "_isdir", isdir), \
                unittest.mock.patch.object(self.d, "_docker_containers", return_value=[]), \
                unittest.mock.patch.object(self.d, "_read_props", return_value={"server-port": "25599"}):
            res = self.d.detect()
        f = res["features"]
        self.assertTrue(f["apache"] and f["mail"] and f["docker"] and f["minecraft"] and f["media"])
        self.assertFalse(f["fail2ban"] or f["firewall"])
        self.assertEqual(res["config"]["minecraft"]["port"], 25599)
        self.assertEqual(res["config"]["paths"]["media"], "/srv/media")
        self.assertEqual(set(res["config"]["services"]), {"apache2", "postfix@-", "ssh", "jellyfin"})
        self.assertEqual(res["config"]["jellyfin"], dict(service="jellyfin", container=""))

    def test_merge_keeps_manual_values_unless_forced(self):
        res = dict(config={"paths": {"media": "/srv/media", "jdownloader": "/opt/jd"}, "features": {"docker": False}}, at=123)
        existing = {"paths": {"media": "/mnt/own"}}
        data, changed = self.d.merge_result(existing, res)
        self.assertEqual(data["paths"]["media"], "/mnt/own")
        self.assertEqual(data["paths"]["jdownloader"], "/opt/jd")
        self.assertEqual(data["setup"]["detected_at"], 123)
        self.assertIn("paths.jdownloader", changed)
        data, _ = self.d.merge_result(existing, res, force=True)
        self.assertEqual(data["paths"]["media"], "/srv/media")


class SecretsStoreTest(unittest.TestCase):
    def test_cloudflare_prefers_secret_store(self):
        from app import cloudflare, secrets_store
        with unittest.mock.patch.object(secrets_store, "get", side_effect=lambda n, d="": {"cloudflare_token": "T", "cloudflare_account_id": "A"}.get(n, d)):
            self.assertEqual(cloudflare._setting("cftoken"), "T")
            self.assertEqual(cloudflare._setting("cfaccount"), "A")
            self.assertTrue(cloudflare.configured())

    def test_repo_has_no_host_specific_or_tool_names(self):
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        bad = ["ep" + "yx", "ne" + "xus.", "pixel" + "sync", "kai" + "zo", "neon" + "-it", "46.223." + "187", "78.46." + "104", "cla" + "ude", "anthr" + "opic", "mor" + "tis"]
        hits = []
        for dp, dns, fns in os.walk(root):
            dns[:] = [d for d in dns if d not in (".git", ".venv", "__pycache__", "data")]
            for fn in fns:
                p = os.path.join(dp, fn)
                if fn == "LICENSE" or fn.endswith((".pyc", ".woff", ".woff2", ".ttf", ".png", ".ico")):
                    continue
                try:
                    txt = open(p, encoding="utf-8").read().lower()
                except (UnicodeDecodeError, OSError):
                    continue
                hits += [f"{os.path.relpath(p, root)}: {b}" for b in bad if b in txt]
        self.assertEqual(hits, [])


class PluginTest(unittest.TestCase):
    MODULE = (
        "from flask import Blueprint, jsonify\n"
        "from ..config import CFG\n"
        "bp = Blueprint('demo', __name__, url_prefix='/api/demo')\n"
        "@bp.get('/')\n"
        "def index():\n    return jsonify(wert=CFG['demo_plugin']['wert'])\n"
        "def checks():\n    return [dict(id='demo.ok', group='Demo', name='Demo', status='ok', message='running')]\n"
        "def log_sources():\n    return [dict(id='demo:x', label='Demo', group='Demo')]\n"
        "def read_log(kind, name, lines, grep):\n    return None if kind != 'demo' else (['zeile'], 'demo:' + name)\n")

    def setUp(self):
        import tempfile
        from app import config as cfgmod, plugins
        self.p, self.cfgmod = plugins, cfgmod
        self.root = tempfile.mkdtemp()
        os.chmod(self.root, 0o755)
        self.make("demo", self.MODULE, {"title": "Demo", "module": "demo.py", "scripts": ["page.js"], "provides": ["thing"],
                                        "config_defaults": {"demo_plugin": {"wert": 7}}}, js="registerPage({id:'demo'});")
        self.patches = [unittest.mock.patch.dict(os.environ, {"SM_PLUGINS_DIR": self.root}),
                        unittest.mock.patch.object(plugins, "LOADED", {}), unittest.mock.patch.dict(plugins._state, {"done": False})]
        for x in self.patches:
            x.start()

    def tearDown(self):
        unittest.mock.patch.stopall()
        sys.modules.pop("app.modules.demo", None)
        sys.modules.pop("app.modules.bad", None)
        self.cfgmod.DEFAULTS.pop("demo_plugin", None)
        self.cfgmod.refresh()

    def make(self, name, module, manifest, js=None, mode=0o755):
        d = os.path.join(self.root, name)
        os.makedirs(d, exist_ok=True)
        os.chmod(d, mode)
        json.dump(manifest, open(os.path.join(d, "plugin.json"), "w"))
        os.chmod(os.path.join(d, "plugin.json"), 0o644)
        if module is not None:
            open(os.path.join(d, manifest.get("module", "m.py")), "w").write(module)
            os.chmod(os.path.join(d, manifest.get("module", "m.py")), 0o644)
        if js is not None:
            open(os.path.join(d, "page.js"), "w").write(js)
            os.chmod(os.path.join(d, "page.js"), 0o644)

    def test_loads_module_defaults_hooks_and_scripts(self):
        self.p.load_all()
        self.assertIsNone(self.p.LOADED["demo"]["error"], self.p.LOADED["demo"]["error"])
        self.assertEqual(self.cfgmod.CFG["demo_plugin"]["wert"], 7)
        self.assertEqual(self.p.providers(), ["demo"])
        self.assertTrue(self.p.provides("thing"))
        self.assertEqual(self.p.log_sources()[0]["id"], "demo:x")
        self.assertEqual(self.p.read_log("demo", "a", 10, None), (["zeile"], "demo:a"))
        self.assertIsNone(self.p.read_log("other", "a", 10, None))
        self.assertIn("registerPage({id:'demo'})", self.p.scripts_js())
        app = __import__("app").create_app()
        with app.test_client() as c:
            self.assertIn(b"registerPage", c.get("/plugins.js").data)
            with c.session_transaction() as s:
                s["u"] = "a"
            with unittest.mock.patch.object(auth, "load_users", return_value={"a": {"role": "admin"}}):
                self.assertEqual(c.get("/api/demo/").get_json(), {"wert": 7})

    def test_example_plugin_loads_and_serves(self):
        import shutil
        src = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "examples", "hello-plugin")
        dst = os.path.join(self.root, "hello")
        shutil.copytree(src, dst)
        os.chmod(dst, 0o755)
        for f in os.listdir(dst):
            os.chmod(os.path.join(dst, f), 0o644)
        self.p.load_all()
        self.assertIsNone(self.p.LOADED["hello"]["error"], self.p.LOADED["hello"]["error"])
        self.assertEqual(self.cfgmod.CFG["hello"]["greeting"], "Hello world")
        self.assertIn("registerPage", self.p.scripts_js())
        app = __import__("app").create_app()
        with app.test_client() as c:
            with c.session_transaction() as s:
                s["u"] = "a"
            with unittest.mock.patch.object(auth, "load_users", return_value={"a": {"role": "admin"}}):
                self.assertEqual(c.get("/api/hello/").get_json()["greeting"], "Hello world")
        self.assertEqual(self.p.LOADED["hello"]["module"].checks()[0]["id"], "hello.load")
        sys.modules.pop("app.modules.hello", None)
        self.cfgmod.DEFAULTS.pop("hello", None)

    def test_health_runs_plugin_checks(self):
        from app import health
        with unittest.mock.patch.object(health, "PROVIDERS", []):
            r = health.collect(force=True)
        self.assertIn("demo.ok", [c["id"] for c in r["checks"]])

    def test_unsafe_or_broken_plugins_are_skipped(self):
        self.make("open", "x = 1\n", {"module": "open.py"}, mode=0o777)
        self.make("system", "x = 1\n", {"module": "system.py"})
        self.make("bad", "raise RuntimeError('kaputt')\n", {"module": "bad.py"})
        self.make("evil", "x = 1\n", {"module": "../evil.py"})
        self.make("redef", "x = 1\n", {"module": "redef.py", "config_defaults": {"thresholds": {}}})
        self.p.load_all()
        for n in ("open", "system", "bad", "evil", "redef"):
            self.assertTrue(self.p.LOADED[n]["error"], n)
            self.assertIsNone(self.p.LOADED[n]["module"], n)
        self.assertIsNone(self.p.LOADED["demo"]["error"])
        self.assertNotIn("app.modules.bad", sys.modules)

    def test_world_writable_plugin_root_loads_nothing(self):
        os.chmod(self.root, 0o777)
        self.p.load_all()
        self.assertEqual(self.p.LOADED, {})


NFT = {"nftables": [
    {"chain": {"family": "inet", "table": "filter", "name": "input", "type": "filter", "hook": "input", "prio": 0, "policy": "drop"}},
    {"chain": {"family": "inet", "table": "filter", "name": "ssh", "handle": 4}},
    {"rule": {"family": "inet", "table": "filter", "chain": "input", "expr": [
        {"match": {"op": "in", "left": {"ct": {"key": "state"}}, "right": ["established", "related"]}}, {"accept": None}]}},
    {"rule": {"family": "inet", "table": "filter", "chain": "input", "expr": [
        {"match": {"op": "==", "left": {"meta": {"key": "iifname"}}, "right": "lo"}}, {"accept": None}]}},
    {"rule": {"family": "inet", "table": "filter", "chain": "input", "expr": [{"jump": {"target": "ssh"}}]}},
    {"rule": {"family": "inet", "table": "filter", "chain": "ssh", "expr": [
        {"match": {"op": "==", "left": {"payload": {"protocol": "tcp", "field": "dport"}}, "right": 22}}, {"counter": {"packets": 3, "bytes": 180}}, {"accept": None}]}},
    {"rule": {"family": "inet", "table": "filter", "chain": "input", "expr": [
        {"match": {"op": "==", "left": {"payload": {"protocol": "tcp", "field": "dport"}}, "right": {"set": [80, 443]}}}, {"accept": None}]}},
    {"rule": {"family": "inet", "table": "filter", "chain": "input", "expr": [
        {"match": {"op": "==", "left": {"payload": {"protocol": "tcp", "field": "dport"}}, "right": 3306}},
        {"match": {"op": "==", "left": {"payload": {"protocol": "ip", "field": "saddr"}}, "right": {"prefix": {"addr": "10.0.0.0", "len": 8}}}}, {"accept": None}]}},
]}


class FirewallBackendTest(unittest.TestCase):
    def setUp(self):
        from app import fwback
        self.fb = fwback

    def test_nft_ruleset_is_classified_like_iptables(self):
        ch = self.fb.parse_nft(NFT, 4)["filter"]
        self.assertEqual(ch["INPUT"]["policy"], "DROP")
        self.assertEqual(firewall.classify_input(ch, "tcp", 22, "eth0", 4)[0], "open")
        self.assertEqual(firewall.classify_input(ch, "tcp", 443, "eth0", 4)[0], "open")
        self.assertEqual(firewall.classify_input(ch, "tcp", 25, "eth0", 4)[0], "blocked")
        v, d = firewall.classify_input(ch, "tcp", 3306, "eth0", 4)
        self.assertEqual(v, "restricted")
        self.assertIn("10.0.0.0/8", d)
        self.assertEqual(ch["ssh"]["rules"][0]["pkts"], 3)

    def test_nft_strictest_of_several_input_chains(self):
        data = {"nftables": NFT["nftables"] + [
            {"chain": {"family": "ip", "table": "extra", "name": "in2", "type": "filter", "hook": "input", "prio": 10, "policy": "drop"}}]}
        ch = self.fb.parse_nft(data, 4)["filter"]
        self.assertIn("INPUT#2", ch)
        self.assertEqual(firewall.classify_input(ch, "tcp", 22, "eth0", 4)[0], "blocked")

    def test_nft_ipv6_only_uses_inet_and_ip6(self):
        data = {"nftables": NFT["nftables"] + [
            {"chain": {"family": "ip", "table": "t4", "name": "input", "type": "filter", "hook": "input", "prio": 0, "policy": "drop"}}]}
        self.assertNotIn("INPUT#2", self.fb.parse_nft(data, 6)["filter"])

    def test_backend_detection(self):
        self.fb.backend.clear()
        ok = lambda out: type("R", (), dict(ok=True, out=out, text=out, err=""))()
        with unittest.mock.patch.object(self.fb, "run", side_effect=lambda a, **k: ok("Status: active") if a[0] == "ufw" else ok("*filter\n-A INPUT -j ACCEPT\nCOMMIT")), \
                unittest.mock.patch("shutil.which", return_value="/usr/sbin/x"):
            self.assertEqual(self.fb.backend(), "ufw")
        self.fb.backend.clear()
        with unittest.mock.patch.dict(CFG["firewall"], {"backend": "nftables"}):
            self.assertEqual(self.fb.backend(), "nftables")
        self.fb.backend.clear()

    def test_nft_add_and_remove_commands(self):
        calls = []

        def fake(argv, **k):
            calls.append(argv)
            out = ""
            if argv[:4] == ["nft", "-a", "-j", "list"]:
                out = json.dumps({"nftables": [{"rule": {"handle": 7, "comment": "sm:abcd1234:test", "expr": []}}, {"rule": {"handle": 9, "comment": "x", "expr": []}}]})
            return type("R", (), dict(ok=True, out=out, text=out, err=""))()
        with unittest.mock.patch.object(self.fb, "run", side_effect=fake), \
                unittest.mock.patch.object(self.fb, "nft_ruleset", return_value=self.fb.parse_nft(NFT, 4)), \
                unittest.mock.patch.object(self.fb.nft_ruleset, "clear", create=True):
            ok, undo, _ = self.fb.nft_add("ACCEPT", "tcp", 8080, "203.0.113.0/24", "eth0", "abcd1234", "test")
            self.assertTrue(ok)
            self.assertEqual(calls[0][:5], ["nft", "insert", "rule", "inet", "filter"])
            self.assertIn("203.0.113.0/24", calls[0])
            self.assertIn('"sm:abcd1234:test"', calls[0])
            self.assertEqual(calls[0][calls[0].index("dport") + 1], "8080")
            ok, _ = self.fb.nft_remove(undo)
            self.assertTrue(ok)
            self.assertEqual(calls[-1][-2:], ["handle", "7"])

    def test_ufw_spec_and_fallback_without_position(self):
        self.assertEqual(self.fb.ufw_spec("DROP", "tcp", 23, "198.51.100.5", "eth0"),
                         ["deny", "in", "on", "eth0", "proto", "tcp", "from", "198.51.100.5", "to", "any", "port", "23"])
        self.assertEqual(self.fb.ufw_spec("ACCEPT", "tcp", None, "198.51.100.5", ""), ["allow", "in", "from", "198.51.100.5"])
        calls = []

        def fake(argv, **k):
            calls.append(argv)
            bad = argv[:3] == ["ufw", "insert", "1"]
            return type("R", (), dict(ok=not bad, out="", text="ERROR: Invalid position '1'" if bad else "Rule added", err=""))()
        with unittest.mock.patch.object(self.fb, "run", side_effect=fake):
            ok, undo, _ = self.fb.ufw_add("ACCEPT", "tcp", 8080, None, "eth0", "abcd1234", "t")
        self.assertTrue(ok)
        self.assertEqual(calls[-1][0:2], ["ufw", "allow"])
        self.assertEqual(undo["kind"], "ufw")


NGINX_CONF = """
# Beispiel
server {
    listen 80;
    server_name example.org www.example.org;   # Comment
    return 301 https://example.org$request_uri;
}
server {
    listen 443 ssl http2;
    listen [::]:443 ssl http2;
    server_name example.org www.example.org;
    ssl_certificate /etc/letsencrypt/live/example.org/fullchain.pem;
    access_log /var/log/nginx/example.access.log;
    error_log /var/log/nginx/example.error.log;
    root /var/www/example;
    location / { try_files $uri =404; }
    location /api { proxy_pass http://127.0.0.1:3000; }
    location ~ \\.php$ { fastcgi_pass unix:/run/php/php-fpm.sock; }
}
"""


class NginxTest(unittest.TestCase):
    def setUp(self):
        import tempfile
        from app.modules import nginx
        self.nx = nginx
        self.tmp = tempfile.mkdtemp()
        for d in ("sites-available", "sites-enabled", "conf.d"):
            os.makedirs(os.path.join(self.tmp, d))
        open(os.path.join(self.tmp, "sites-available", "example.org"), "w").write(NGINX_CONF)
        open(os.path.join(self.tmp, "sites-available", "off.test"), "w").write("server { listen 80; server_name off.example.net; root /srv/off; }")
        os.symlink(os.path.join(self.tmp, "sites-available", "example.org"), os.path.join(self.tmp, "sites-enabled", "example.org"))
        open(os.path.join(self.tmp, "conf.d", "proxy.conf"), "w").write("server { listen 8080; server_name app.example.net; location / { proxy_pass http://127.0.0.1:9000; } }")
        self.p = unittest.mock.patch.dict(CFG["paths"], {"nginx_sites_available": self.tmp + "/sites-available", "nginx_sites_enabled": self.tmp + "/sites-enabled",
                                                        "nginx_conf_d": self.tmp + "/conf.d"})
        self.p.start()
        nginx.sites.clear()

    def tearDown(self):
        self.p.stop()
        self.nx.sites.clear()

    def test_parse_and_sites(self):
        ss = {s["name"]: s for s in self.nx.sites()}
        e = ss["example.org"]
        self.assertTrue(e["enabled"] and e["https"] and e["http"])
        self.assertEqual(e["aliases"], ["www.example.org"])
        self.assertEqual(e["docroot"], "/var/www/example")
        self.assertEqual(e["proxies"][0]["target"], "http://127.0.0.1:3000")
        self.assertTrue(e["php"])
        self.assertEqual(e["certs"], ["/etc/letsencrypt/live/example.org/fullchain.pem"])
        self.assertEqual(e["error_log"], "/var/log/nginx/example.error.log")
        self.assertFalse(ss["off.example.net"]["enabled"])
        self.assertEqual(ss["app.example.net"]["kind"], "proxy")
        self.assertTrue(ss["app.example.net"]["unmanaged"])

    def test_enable_disable_roundtrip_with_rollback_on_failed_test(self):
        cmds = []

        def fake(argv, **k):
            cmds.append(argv)
            if argv[0] == "ln":
                os.symlink(argv[2], argv[3])
            elif argv[0] == "rm":
                os.remove(argv[2])
            out = "syntax is ok\ntest is successful" if argv[0] == "nginx" and not self.fail_test else "bad"
            return type("R", (), dict(ok=True, out=out, text=out, err=""))()
        c = __import__("app").create_app().test_client()
        with c.session_transaction() as s:
            s["u"], s["csrf"] = "a", "t"
        H = {"X-CSRF-Token": "t"}
        with unittest.mock.patch.object(auth, "load_users", return_value={"a": {"role": "admin"}}), unittest.mock.patch.object(auth, "audit"), \
                unittest.mock.patch.object(self.nx, "run", side_effect=fake):
            self.fail_test = False
            self.assertEqual(c.post("/api/nginx/sites/off.example.net/enable", headers=H).status_code, 200)
            self.assertTrue(os.path.islink(self.tmp + "/sites-enabled/off.test"))
            self.nx.sites.clear()
            self.fail_test = True
            r = c.post("/api/nginx/sites/off.example.net/disable", headers=H)
            self.assertEqual(r.status_code, 400)
            self.assertTrue(os.path.islink(self.tmp + "/sites-enabled/off.test"))
            self.assertEqual(c.post("/api/nginx/sites/app.example.net/disable", headers=H).status_code, 400)


class BackupTest(unittest.TestCase):
    def setUp(self):
        import tempfile
        from app import backup
        self.b = backup
        unittest.mock.patch.object(backup, "ITER", 2000).start()
        self.addCleanup(unittest.mock.patch.stopall)
        self.src = tempfile.mkdtemp()
        os.makedirs(self.src + "/plugins/p")
        os.makedirs(self.src + "/geoip")
        open(self.src + "/config.json", "w").write('{"a": 1}')
        open(self.src + "/secrets.json", "w").write('{"jellyfin_api_key": "geheim"}')
        open(self.src + "/geoip/db.mmdb", "w").write("large")
        open(self.src + "/weblogs-cache.pkl", "w").write("cache")
        open(self.src + "/plugins/p/plugin.json", "w").write("{}")
        os.chmod(self.src + "/plugins/p/plugin.json", 0o644)

    def test_roundtrip_and_exclusions(self):
        blob = self.b.create("a-good-passphrase", self.src)
        self.assertNotIn(b"geheim", blob)
        dst = __import__("tempfile").mkdtemp()
        done = self.b.restore(blob, "a-good-passphrase", dst)
        self.assertEqual(sorted(done), ["config.json", "plugins/p/plugin.json", "secrets.json"])
        self.assertEqual(oct(os.stat(dst + "/secrets.json").st_mode & 0o777), "0o600")
        self.assertEqual(oct(os.stat(dst + "/plugins/p/plugin.json").st_mode & 0o777), "0o644")
        self.b.restore(blob, "a-good-passphrase", dst)
        self.assertTrue([f for f in os.listdir(dst) if f.startswith("config.json.pre-restore-")])

    def test_wrong_password_tamper_short_and_garbage(self):
        blob = self.b.create("a-good-passphrase", self.src)
        dst = __import__("tempfile").mkdtemp()
        with self.assertRaises(self.b.BackupError):
            self.b.restore(blob, "wrong-passphrase-x", dst)
        bad = bytearray(blob)
        bad[-5] ^= 1
        with self.assertRaises(self.b.BackupError):
            self.b.restore(bytes(bad), "a-good-passphrase", dst)
        with self.assertRaises(self.b.BackupError):
            self.b.create("short", self.src)
        with self.assertRaises(self.b.BackupError):
            self.b.restore(b"not a backup", "a-good-passphrase", dst)
        self.assertEqual(os.listdir(dst), [])

    def test_path_traversal_in_archive_is_refused(self):
        import io
        import tarfile
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w:gz") as t:
            ti = tarfile.TarInfo("../evil.txt")
            ti.size = 1
            t.addfile(ti, io.BytesIO(b"x"))
        salt = os.urandom(16)
        body = self.b._openssl("-e", buf.getvalue(), "a-good-passphrase")
        blob = self.b.MAGIC + salt + self.b._mac("a-good-passphrase", salt, body) + body
        dst = __import__("tempfile").mkdtemp()
        with self.assertRaises(self.b.BackupError):
            self.b.restore(blob, "a-good-passphrase", dst)
        self.assertFalse(os.path.exists(os.path.join(os.path.dirname(dst), "evil.txt")))


class SettingsExtraTest(unittest.TestCase):
    setUp, tearDown, login = SettingsApiTest.setUp, SettingsApiTest.tearDown, SettingsApiTest.login

    def test_services_roundtrip_and_validation(self):
        r = self.c.post("/api/settings/services", headers=self.H, json=dict(services=[
            dict(unit="nginx", label="Nginx", group="web", flags=["protected"]), dict(unit="backup.timer", label="Backup", group="system", flags=["timer"])]))
        self.assertEqual(r.status_code, 200)
        self.assertEqual(list(CFG["services"]), ["nginx", "backup.timer"])
        self.assertTrue(CFG["services"]["nginx"]["protected"])
        for bad in (dict(unit="a b"), dict(unit="x", group="Bad Group"), dict(unit="x", flags=["broken"]), dict(unit="")):
            self.assertEqual(self.c.post("/api/settings/services", headers=self.H, json=dict(services=[bad])).status_code, 400)
        self.assertEqual(self.c.post("/api/settings/services", headers=self.H, json=dict(services=[dict(unit="x"), dict(unit="x")])).status_code, 400)
        self.login("v")
        self.assertEqual(self.c.post("/api/settings/services", headers=self.H, json=dict(services=[])).status_code, 403)

    def test_adopt_cloudflare_from_fail2ban_file(self):
        from app import cloudflare
        os.makedirs(self.tmp + "/action.d")
        open(self.tmp + "/action.d/cloudflare-account.local", "w").write("[Init]\ncftoken = TOKEN-GEHEIM-999\ncfaccount = ACC-GEHEIM-111\n")
        with unittest.mock.patch.object(cloudflare, "ACTION_DIR", self.tmp + "/action.d/"):
            o = self.c.get("/api/settings/")
            sec = {s["name"]: s for s in o.get_json()["secrets"]}
            self.assertTrue(sec["cloudflare_token"]["adoptable"] and not sec["cloudflare_token"]["set"])
            self.assertNotIn(b"GEHEIM", o.data)
            r = self.c.post("/api/settings/adopt-cloudflare", headers=self.H)
            self.assertEqual(r.status_code, 200)
            self.assertNotIn(b"GEHEIM", r.data)
            self.assertEqual(sorted(r.get_json()["taken"]), ["cloudflare_account_id", "cloudflare_token"])
        self.assertEqual(self.secrets.get("cloudflare_token"), "TOKEN-GEHEIM-999")
        self.assertEqual(oct(os.stat(self.secrets.PATH).st_mode & 0o777), "0o600")
        with unittest.mock.patch.object(cloudflare, "ACTION_DIR", self.tmp + "/nothing/"):
            self.assertEqual(self.c.post("/api/settings/adopt-cloudflare", headers=self.H).status_code, 404)

    def test_backup_download_via_api(self):
        from app import backup
        unittest.mock.patch.object(backup, "ITER", 2000).start()
        r = self.c.post("/api/settings/backup", headers=self.H, json=dict(passphrase="a-good-passphrase"))
        self.assertEqual(r.status_code, 200)
        self.assertIn("attachment", r.headers["Content-Disposition"])
        self.assertTrue(r.data.startswith(b"SMBK1\n"))
        self.assertEqual(self.c.post("/api/settings/backup", headers=self.H, json=dict(passphrase="short")).status_code, 400)
        self.login("v")
        self.assertEqual(self.c.post("/api/settings/backup", headers=self.H, json=dict(passphrase="a-good-passphrase")).status_code, 403)

    def test_version_info_and_update_states(self):
        from app import version
        self.assertEqual(version.repo.__name__, "repo")
        with unittest.mock.patch.object(version, "_git", side_effect=lambda *a: "git@github-x:Owner/my-repo.git" if a[0] == "remote" else ""):
            self.assertEqual(version.repo(), ("Owner", "my-repo"))
        with unittest.mock.patch.dict(CFG["selfupdate"], {"repo": "a-b/c.d"}):
            self.assertEqual(version.repo(), ("a-b", "c.d"))
        loc = dict(sha="a" * 40, short="aaaaaaa", date="2026-12-14", dirty=False, git=True, version="aaaaaaa")
        with unittest.mock.patch.object(version, "local", return_value=loc), unittest.mock.patch.object(version, "repo", return_value=("o", "r")), \
                unittest.mock.patch.object(version.store, "kv_get", return_value=None), unittest.mock.patch.object(version.store, "kv_set"):
            for status, ahead, state in (("identical", 0, "current"), ("ahead", 3, "new"), ("behind", 0, "ahead"), ("diverged", 1, "diverged")):
                with unittest.mock.patch.object(version, "_get", return_value=dict(status=status, ahead_by=ahead)):
                    self.assertEqual(version.update_info(force=True)["state"], state)
            with unittest.mock.patch.object(version, "_get", side_effect=OSError("offline")):
                self.assertEqual(version.update_info(force=True)["state"], "unknown")
            with unittest.mock.patch.dict(CFG["selfupdate"], {"check": False}):
                self.assertEqual(version.update_info()["state"], "off")
        o = self.c.get("/api/settings/").get_json()
        self.assertIn("version", o)
        self.login("v")
        self.assertNotIn("update", self.c.get("/api/settings/").get_json()["version"])


class FeatureDefaultsTest(unittest.TestCase):
    def test_new_areas_are_off_until_detected(self):
        from app import features
        with unittest.mock.patch.dict(CFG, {"features": {}}):
            self.assertFalse(features.enabled("nginx"))
            self.assertTrue(features.enabled("apache"))
            self.assertIn("nginx", features.hidden_pages())
        with unittest.mock.patch.dict(CFG, {"features": {"nginx": True}}):
            self.assertTrue(features.enabled("nginx"))



class I18nTest(unittest.TestCase):
    ROOT = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "app", "static")

    def test_login_shows_code_field_by_flag_not_by_message_text(self):
        core = open(os.path.join(self.ROOT, "core.js"), encoding="utf-8").read()
        self.assertIn("err.data.totp_required", core)
        self.assertNotIn("Zwei-Faktor", core)
        self.assertIn("{ data: j }", core)
        self.assertIn("totp_required=True", open(os.path.join(os.path.dirname(self.ROOT), "auth.py"), encoding="utf-8").read())

    def _node(self, code):
        import shutil
        import subprocess
        node = shutil.which("node")
        if not node:
            self.skipTest("node not installed")
        pre = ("global.window={};global.localStorage={getItem(){return null}};"
               "global.document={querySelectorAll:()=>[],documentElement:{},title:''};"
               "global.navigator={languages:['en']};")
        src = open(os.path.join(self.ROOT, "i18n.js"), encoding="utf-8").read()
        for f in sorted(os.listdir(os.path.join(self.ROOT, "locales"))):
            src += "\n" + open(os.path.join(self.ROOT, "locales", f), encoding="utf-8").read()
        src += "\nLANG='de';I18N_ON=true;i18n.compile(LOCALES.de.dict);\n" + code
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "t.js")
            with open(path, "w", encoding="utf-8") as f:
                f.write(pre + "eval(require('fs').readFileSync(0, 'utf8'));")
            r = subprocess.run([node, path], input=src, capture_output=True, text=True, encoding="utf-8")
        self.assertEqual(r.returncode, 0, r.stderr[:400])
        return r.stdout.strip()

    def test_exact_pattern_and_fragment_lookup(self):
        out = self._node("console.log(JSON.stringify([t('Sign in'), t('Show 4 more'), "
                         "t('Delete the alias <b>x</b>?'), t('Disk 45% used')]))")
        self.assertEqual(json.loads(out), ["Anmelden", "4 weitere anzeigen", "Alias <b>x</b> löschen?", "Festplatte 45% belegt"])

    def test_unknown_text_stays_unchanged(self):
        self.assertEqual(self._node("console.log(t('Zzzz qqqq wwww'))"), "Zzzz qqqq wwww")

    def test_locales_endpoint_serves_every_locale_file(self):
        from app import create_app
        c = create_app().test_client()
        r = c.get("/locales.js")
        self.assertEqual(r.status_code, 200)
        self.assertIn(b"registerLocale('de'", r.data)

    def test_index_loads_i18n_before_core(self):
        html = open(os.path.join(self.ROOT, "index.html")).read()
        self.assertLess(html.index("/static/i18n.js"), html.index("/locales.js"))
        self.assertLess(html.index("/locales.js"), html.index("/static/core.js"))
