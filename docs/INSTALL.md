# Installation and operation

## Requirements

* Debian 11/12 or Ubuntu 22.04+ with systemd (other Debian derivatives usually work too)
* root access
* Python 3.9 or newer (`setup.sh` installs `python3-venv` if it is missing)
* Internet access for `pip` (packages from requirements.txt) and, depending on the area, for update checks
  (Docker registries, Debian Security Tracker, PaperMC/Modrinth)

Optional, depending on what you want to manage: Apache, Postfix/Dovecot, Docker, iptables, Fail2ban, Jellyfin, Minecraft (Paper).
Missing software is no problem, the matching area is just hidden.

## Setup

```bash
git clone <this-repository> /opt/server-manager      # any location works, the script runs from wherever it lives
cd /opt/server-manager
sudo ./setup.sh
```

`setup.sh` does the following:

1. installs missing packages (`python3`, `python3-venv`, `iproute2`, `curl`; skip with `--no-apt`)
2. creates the virtual environment `.venv` with the dependencies
3. creates the data folder `/var/lib/server-manager` (mode 700)
4. creates the first administrator (it asks for a password; without a terminal it generates a random one and shows it **once**)
5. runs the **automatic detection** (paths, services, installed software, written to `config.json`)
6. sets up, enables and starts the `servermanager` systemd service

You can run it again at any time. Users, settings and credentials are kept.

### Options

| Option | Effect |
|---|---|
| `--data-dir DIR` | use a different data folder |
| `--port N` | use a different local port (default 8437) |
| `--admin NAME` / `--password-file FILE` | name of the first administrator / read the password from a file (first line) |
| `--apache-vhost HOST` | set up an Apache vhost as a reverse proxy to the manager (modules `proxy`, `proxy_http`, `headers`) |
| `--allow-ip IP` | only allow this address in the vhost (can be repeated, **recommended**) |
| `--certbot --email ADDRESS` | get a Let's Encrypt certificate (accepts the Let's Encrypt terms of service, the email goes to Let's Encrypt) and turn on "cookies over HTTPS only" |
| `--with-banlist` | set up the Apache ban list for Fail2ban and the scanner detection |
| `--no-detect`, `--no-start`, `--no-apt` | skip individual steps |
| `--no-systemd` | only environment, data and user (e.g. for tests, no root needed) |
| `--dry-run` | only show what would be done |
| `--uninstall` | remove the service (data and program folder stay) |

An example with Apache and TLS, reachable from a single address only:

```bash
sudo ./setup.sh --apache-vhost manager.example.org --allow-ip 203.0.113.10 --certbot --email admin@example.org
```

## Access

The manager only listens on `127.0.0.1`. Without `--apache-vhost`, use an SSH tunnel:

```bash
ssh -L 8437:127.0.0.1:8437 user@server      # then open http://127.0.0.1:8437 in your browser
```

Behind your own reverse proxy (nginx, Caddy...): forward to `http://127.0.0.1:8437`, set `X-Forwarded-For` and
`X-Forwarded-Proto`, and turn on **"cookies over HTTPS only"** in the settings. A template for Apache is in
`deploy/apache-vhost.example.conf`.

## First steps after installing

1. Sign in and set up **two-factor login**: `sudo env SM_DATA_DIR=/var/lib/server-manager /opt/server-manager/.venv/bin/python /opt/server-manager/manage.py totp admin` (prints the key and an `otpauth://` address for your authenticator app).
2. Look at **Settings → Detection**: are the detected paths and areas right? Fix missing or wrong paths under *Paths & values*.
3. **Settings → Credentials**: enter the Jellyfin API key, the Cloudflare token/account ID (for scanner bans at Cloudflare) and the webhook URL, as far as you need them.
4. **Settings → Paths & values → Alerts**: enter a recipient address and turn on notifications (mail goes through `/usr/sbin/sendmail`, e.g. Postfix).
5. **Settings → Own addresses**: add your admin IP so it is never banned.

## Apache ban list (optional)

`setup.sh --with-banlist` installs `/usr/local/sbin/f2b-apache-banlist` and `-reload`, enables the Apache config `f2b-banlist` and
creates the Fail2ban action `apache-banlist`. Banned visitor IPs then get HTTP 403 (also behind Cloudflare, as long as `mod_remoteip`
provides the real visitor address). Use the action in a jail, for example in `/etc/fail2ban/jail.local`:

```ini
[apache-badbots]
action = %(action_)s
         apache-banlist
```

The scanner detection on the *Web server* page also writes its permanent bans there. With a Cloudflare token (Settings →
Credentials) they are additionally created as Cloudflare access rules.

## Updating

```bash
cd /opt/server-manager && git pull && sudo ./setup.sh
```

## Data and backup

Everything that changes lives in `/var/lib/server-manager` (`users.json`, `config.json`, `secrets.json`, `secret.key`, the database,
backups of config files, `plugins/`). The folder contains password hashes and credentials, so back it up **encrypted**:

```bash
# Back up (asks twice for a password, at least 10 characters) - or use the UI: Settings → Backup & version
sudo env SM_DATA_DIR=/var/lib/server-manager /opt/server-manager/.venv/bin/python /opt/server-manager/manage.py backup /root/sm-backup.smbk

# Restore (stop the service first; existing files are kept as *.pre-restore-...)
sudo systemctl stop servermanager
sudo env SM_DATA_DIR=/var/lib/server-manager /opt/server-manager/.venv/bin/python /opt/server-manager/manage.py restore /root/sm-backup.smbk
sudo systemctl start servermanager
```

The backup holds users, settings, credentials, the database, plugins and ban lists. Caches and the geo/CVE data are left out (they are
downloaded again). The password is not stored anywhere, so without it the file cannot be read. The `openssl` package is required.

## Firewall: iptables, nftables, ufw

The *Firewall* page detects the system itself (Settings → General → "Firewall system", default `auto`):

* **iptables** (also `iptables-nft`): full support; new rules can be saved permanently to `/etc/iptables/rules.v4`.
* **ufw**: analysed like iptables; the manager adds rules with `ufw insert 1 ...` (ufw saves them itself).
* **nftables** (an `nft` ruleset without iptables): ports are rated via `nft -j list ruleset`; rules can be added and reverted as runtime
  rules. To make them permanent, edit `/etc/nftables.conf` yourself.

Every new rule is only active for 90 seconds until you confirm it (protection against locking yourself out).

## Nginx

If Nginx is installed, the *Nginx* page appears (server blocks from `sites-available`, `sites-enabled` and `conf.d`, live probe,
enable/disable by symlink with a config test and automatic rollback). Apache and Nginx can run side by side. Get certificates with
`certbot --nginx`; the probe shows how long they are still valid.

## Troubleshooting

* Service status and messages: `systemctl status servermanager`, `journalctl -u servermanager -n 100`
* Understand the detection: `sudo env SM_DATA_DIR=/var/lib/server-manager .venv/bin/python manage.py detect`
* Broken `config.json`: the last valid values stay active, and the UI shows the error message (Settings).
* Forgot a password: `sudo env SM_DATA_DIR=/var/lib/server-manager .venv/bin/python manage.py adduser NAME` sets a new one.
