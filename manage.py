#!/usr/bin/env python3
"""Command line for the Server Manager.

  ./manage.py run                     start the server (waitress)
  ./manage.py adduser NAME [--viewer] [--password-stdin]
                                      create a user or change a password
  ./manage.py detect [--write] [--force]
                                      detect installed software and paths (--write saves them to config.json)
  ./manage.py totp NAME               turn on two-factor login for a user
  ./manage.py totp-off NAME           turn it off again
  ./manage.py users                   list users
  ./manage.py check                   run the health check once and print JSON
  ./manage.py backup FILE [--passphrase-file F]
                                      encrypted backup of the data folder
  ./manage.py restore FILE [--passphrase-file F] [--yes]
                                      restore a backup (stop the service first, existing files are kept as *.pre-restore-*)
"""
import getpass
import json
import os
import sys

sys.path.insert(0, __file__.rsplit("/", 1)[0])


def main():
    cmd = sys.argv[1] if len(sys.argv) > 1 else "run"
    from app import auth
    from app.config import CFG
    from app import config as cfgmod
    if cmd == "run":
        from waitress import serve
        from app import create_app
        from app import detect
        if detect.first_run_needed() and os.environ.get("SM_NO_DETECT") != "1":
            try:
                res = detect.write_config()
                print(f"First setup: detected {len(res['changed'])} values and saved them to config.json.", flush=True)
            except Exception as e:
                print(f"Automatic detection failed: {type(e).__name__}: {e}", flush=True)
        app = create_app()
        print(f"Server Manager running on http://{CFG['listen_host']}:{CFG['listen_port']}", flush=True)
        serve(app, host=CFG["listen_host"], port=CFG["listen_port"], threads=8, ident="server-manager",
              trusted_proxy="127.0.0.1", trusted_proxy_headers={"x-forwarded-for"}, clear_untrusted_proxy_headers=True)
    elif cmd == "adduser":
        name = sys.argv[2]
        role = "viewer" if "--viewer" in sys.argv else "admin"
        if "--password-stdin" in sys.argv:
            pw = sys.stdin.readline().rstrip("\r\n")
        else:
            pw = getpass.getpass("Password (at least 10 characters): ")
            if pw != getpass.getpass("Wiederholen: "):
                sys.exit("Passwords do not match")
        auth.set_user(name, pw, role)
        print(f"User {name} ({role}) saved.")
    elif cmd == "totp":
        name = sys.argv[2]
        if name not in auth.load_users():
            sys.exit("User does not exist")
        secret = auth.totp_new_secret()
        u = auth.load_users()[name]
        auth.set_user(name, role=u.get("role", "admin"), totp_secret=secret)
        print(f"TOTP secret: {secret}\notpauth://totp/Server-Manager:{name}?secret={secret}&issuer=Server-Manager")
        print("Add it in your authenticator app (enter the key manually or turn the URI into a QR code).")
    elif cmd == "totp-off":
        auth.set_user(sys.argv[2], role=auth.load_users()[sys.argv[2]].get("role", "admin"), totp_secret="")
        print("TOTP turned off.")
    elif cmd == "users":
        for n, u in auth.load_users().items():
            print(f"{n}\t{u.get('role')}\t2FA={'yes' if u.get('totp') else 'no'}")
    elif cmd == "detect":
        from app import detect
        res = detect.write_config(force="--force" in sys.argv) if "--write" in sys.argv else detect.detect()
        for r in res["report"]:
            print(f"[{r['status']:<4}] {r['area']}: {r['text']}")
        if "--write" in sys.argv:
            print(f"\nWrote {len(res.get('changed', []))} values to {cfgmod.CONFIG_PATH}.")
        else:
            print("\n(Display only, use --write to save to config.json.)")
    elif cmd == "check":
        from app import health
        print(json.dumps(health.collect(force=True), indent=2, ensure_ascii=False))
    elif cmd in ("backup", "restore"):
        from app import backup
        args = [a for a in sys.argv[2:] if not a.startswith("--")]
        if "--passphrase-file" in sys.argv:
            pf = sys.argv[sys.argv.index("--passphrase-file") + 1]
            args = [a for a in args if a != pf]
            pw = open(pf, encoding="utf-8").read().rstrip("\r\n")
        else:
            pw = getpass.getpass("Backup passphrase: ")
            if cmd == "backup" and pw != getpass.getpass("Wiederholen: "):
                sys.exit("Passwords do not match")
        if not args:
            sys.exit("File name missing")
        try:
            if cmd == "backup":
                blob = backup.create(pw)
                fd = os.open(args[0], os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
                with os.fdopen(fd, "wb") as fh:
                    fh.write(blob)
                print(f"Backup written:  {args[0]} ({len(blob)} bytes)")
            else:
                blob = open(args[0], "rb").read()
                files = backup.restore(blob, pw, dry_run=True)
                print(f"Contains {len(files)} files:\n  " + "\n  ".join(files[:40]))
                if "--yes" not in sys.argv and input(f"Restore into {cfgmod.DATA_DIR}? Stop the service first. [yes/NO] ").strip().lower() != "yes":
                    sys.exit("Abgebrochen.")
                backup.restore(blob, pw)
                print("Restored. Then run: systemctl start servermanager")
        except (backup.BackupError, FileExistsError, OSError) as e:
            sys.exit(f"Error: {e}")
    else:
        print(__doc__)


if __name__ == "__main__":
    main()
