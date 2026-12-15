# Server Manager

A web interface for running and watching a Debian/Ubuntu server. You get a dashboard with one overall health status, plus pages for
hardware, services, Apache vhosts and Let's Encrypt certificates, mail (Postfix/Dovecot), Docker, the firewall, Fail2ban, Minecraft,
Jellyfin/jDownloader/media library, logs, config files and known vulnerabilities (CVE).

* Backend: Python 3 (Flask + Waitress, SQLite). Only `Flask`, `psutil`, `PyYAML` and `waitress` are needed.
* Frontend: a single-page app in plain HTML/CSS/JS. No build step, no external CDNs. English is the source language; a language picker (login screen and sidebar) switches to the installed translations, German is included, and the browser language is used by default. See [docs/LANGUAGES.md](docs/LANGUAGES.md) for adding more.
* System calls never go through a shell (`subprocess` with argument lists).
* **It adapts to your server.** Paths, services and installed software are detected on the first start. Areas for software you
  don't have (mail, Docker, Minecraft...) simply don't show up.

## Quick install

```bash
git clone <this-repository> /opt/server-manager
cd /opt/server-manager
sudo ./setup.sh
```

The script installs the Python dependencies into `.venv`, creates the data folder and the first administrator, runs the detection
and sets up the `servermanager` systemd service. The manager listens **only on `127.0.0.1:8437`**. To reach it from outside, use an
SSH tunnel or an Apache reverse proxy with TLS (`--apache-vhost`, see [docs/INSTALL.md](docs/INSTALL.md)).

Options, reverse proxy, two-factor login, updating and uninstalling are covered in **[docs/INSTALL.md](docs/INSTALL.md)**.

## Settings and secrets

Most things can be changed in the UI under **Settings**:

| Tab | What it holds |
|---|---|
| Paths & values | Paths (Apache, mail, media...), Minecraft, Jellyfin, alerts, thresholds, stored in `config.json` |
| Credentials | Jellyfin API key, Cloudflare token/account ID, webhook URL, stored in `secrets.json` (mode 0600) |
| Services | The systemd units that are monitored |
| Areas | Show or hide feature areas |
| Detection | Inspect the server again and apply the result |
| Own addresses | Admin addresses that are never banned |
| Backup & version | Version check and encrypted backup of the data folder |

**Secrets stay secret.** They live only in `secrets.json` (folder 700, file 600, root only). The UI can set or delete them and shows
"set / not set", never the value. They don't end up in `config.json`, the audit log or API responses. More in
[data/CONFIG.md](data/CONFIG.md).

## Security model

| Measure | Details |
|---|---|
| Login | Passwords hashed with scrypt, optional TOTP (RFC 6238), rate limit (5 failures / 15 min per IP and user) |
| Sessions | Signed cookies, `HttpOnly`, `SameSite=Strict`, optional `Secure`, 12 h lifetime |
| CSRF | Every write request needs the `X-CSRF-Token` header |
| Roles | `admin` (everything) and `viewer` (read the dashboard and status only, no logs, no config, no actions) |
| Audit | Every action and login goes into the audit log (page "Logs") |
| Input | Fixed allowlists for services, containers, log sources and config files; paths are checked against escapes; domains, IPs and names are validated |
| Config changes | Backup, write, validate (`apache2ctl configtest`, `postfix check`, `doveconf`, YAML...), **automatic rollback** on failure, optional reload |
| Firewall | New rules are activated with a **90 s auto-rollback** (you have to confirm), self-lockout is prevented, only rules created by the manager can be deleted |
| Headers | CSP (`default-src 'self'`), `X-Frame-Options: DENY`, `nosniff` |

The manager runs as **root** (it needs to manage services, `/etc`, the firewall and Docker). Only run it behind TLS, with two-factor
login, and preferably restricted to your own IP addresses (`--allow-ip`).

## Pages

| Page | What it does |
|---|---|
| Dashboard | Overall status (OK/warning/critical), individual checks in groups, CPU/RAM/network history, status change log, muting, alerts by mail/webhook |
| System | CPU/RAM/swap, load, history, disks, RAID, SMART, temperatures, network, hardware inventory, top processes, updates |
| Stability & heat | Detects crashes (unclean reboots), temperature and throttling history, kernel hardware messages |
| Security (CVE) | Debian Security Tracker + CISA KEV + EPSS: open vulnerabilities of the installed packages |
| Services | systemd services: status, memory, start/stop/restart, autostart ("remember state") |
| Web server & certificates | Apache vhosts with live probe, Let's Encrypt, traffic statistics, log analysis, scanner detection with a permanent ban list |
| Nginx | Server blocks with live probe, enable/disable with config test and rollback, reload (Nginx instead of or next to Apache) |
| Mail server | Ports, TLS, mailboxes, aliases, queue, statistics, DNS (MX/SPF/DKIM/DMARC) |
| Docker | Containers with CPU/RAM/health/ports and firewall rating, updates with rollback, images/volumes/networks |
| Firewall | Port exposure (**iptables, nftables or ufw**, IPv4+IPv6, DOCKER-USER), rule editor with auto-rollback |
| Fail2ban | Jails, bans/unbans, failures, history |
| Minecraft | Status, console, backups, worlds, plugins, version upgrade wizard |
| Media & downloads | Library, statistics, conversion (x265), Jellyfin, jDownloader |
| Logs / Configs | Central log view, editor for config files with backups and automatic rollback |
| Settings | Paths/values, credentials, monitored services, areas, detection, backup & version |

## Version, backup, HTTP warning

* **Version:** The git revision is shown at the bottom of the sidebar. At most every 6 hours the manager asks the public GitHub API
  whether the repository has moved on and then shows "⬆ Update". It never installs anything by itself. You can turn the check off
  under Settings → General → "Check for a new version".
* **Backup:** Settings → *Backup & version* downloads the data folder (users, 2FA, settings, credentials, database, plugins) as a
  password-protected, AES-256 encrypted file. Restore it with `manage.py restore FILE` (see [docs/INSTALL.md](docs/INSTALL.md)).
* **HTTP warning:** If the UI is opened over plain HTTP (not via `localhost` or an SSH tunnel), a red notice appears at the top.

## Plugins

Server-specific pages and checks can be added as plugins in the data folder without touching the package. See
[docs/PLUGINS.md](docs/PLUGINS.md); a working example lives in `examples/hello-plugin/`.

## Command line

```bash
.venv/bin/python manage.py adduser NAME [--viewer]   # create a user / change a password
.venv/bin/python manage.py totp NAME                 # set up two-factor login (TOTP)
.venv/bin/python manage.py detect [--write]          # show detection / write it to config.json
.venv/bin/python manage.py check                     # one-off health check as JSON
.venv/bin/python manage.py backup FILE.smbk          # encrypted backup of the data folder
.venv/bin/python manage.py restore FILE.smbk         # restore a backup (stop the service first)
```

With the systemd service, run these as root and with the same data folder:
`sudo env SM_DATA_DIR=/var/lib/server-manager .venv/bin/python manage.py users`.

## Tools (`tools/`)

* `convert_720p.py` converts videos to x265/MKV (1080p → 720p or a codec change); try `--help`.
* `docker_recreate.py`, `mc_update.py`, `mc_upgrade.py` are helpers started from the UI (Docker update with rollback, Minecraft updates).
* `f2b-apache-banlist`, `f2b-apache-reload` maintain the Apache ban list (`setup.sh --with-banlist`).
* `svc-state` implements the autostart mode "remember state".
* `smoke_test.py` calls every read-only API endpoint.

## Development and tests

```bash
python3 -m venv .venv && .venv/bin/pip install -r requirements.txt
SM_NO_BG=1 SM_DATA_DIR=$(mktemp -d) .venv/bin/python -m unittest tests.test_core     # unit tests
SM_NO_BG=1 SM_DATA_DIR=<data folder> .venv/bin/python tools/smoke_test.py            # all read-only endpoints
# UI: run `await smokeTest()` in the browser console of a logged-in page
```

Layout: `app/modules/*.py` (one blueprint per area plus `checks()` for the dashboard), `app/detect.py` (detection),
`app/secrets_store.py` (secrets), `app/features.py` (feature areas), `app/health.py` (aggregation, monitor, alerts),
`app/static/*.js` (pages), `deploy/` (systemd unit, Apache examples).

## License

MIT, see [LICENSE](LICENSE). The manager runs as root and changes system configuration, so use it at your own risk.
