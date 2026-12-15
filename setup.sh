#!/usr/bin/env bash
# Server Manager setup for Debian/Ubuntu.
#
#   sudo ./setup.sh          default install (service on 127.0.0.1:8437, creates an admin user)
#   sudo ./setup.sh --help   all options
#
# Run it from the folder where the project lives (the .venv is created there), so move the folder to its final place
# first, for example /opt/server-manager. You can run it again: it updates the dependencies and the service file and
# keeps existing users, settings and credentials.
set -euo pipefail
export PATH="$PATH:/usr/local/sbin:/usr/sbin:/sbin"

INSTALL_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
DATA_DIR="/var/lib/server-manager"
PORT=8437
ADMIN_USER="admin"
PASSWORD_FILE=""
VHOST_HOST=""
ALLOW_IPS=()
CERTBOT=0
CERTBOT_EMAIL=""
WITH_BANLIST=0
NO_SYSTEMD=0
NO_START=0
NO_DETECT=0
NO_APT=0
DRY=0
ASSUME_YES=0
UNIT="servermanager"

usage() {
cat <<'EOF'
Set up Server Manager (Debian/Ubuntu, as root)

Options:
  --data-dir DIR        data folder (users, settings, credentials), default /var/lib/server-manager
  --port N              port on 127.0.0.1, default 8437
  --admin NAME          name of the first administrator, default "admin"
  --password-file FILE  read the password (at least 10 characters) from a file; otherwise you are asked, or without a terminal a
                        random password is generated and shown once
  --apache-vhost HOST   set up an Apache vhost for HOST (reverse proxy to the manager); needs Apache
  --allow-ip IP         only allow this address in the vhost (can be repeated; recommended)
  --certbot             then get a Let's Encrypt certificate with certbot (only with --apache-vhost and --email)
  --email ADDRESS       contact email for Let's Encrypt (it is sent to Let's Encrypt)
  --with-banlist        set up the Apache ban list for Fail2ban and the scanner detection (needs Apache and Fail2ban)
  --no-apt              do not install packages (Python 3, venv and pip must be present)
  --no-detect           do not run the automatic detection
  --no-start            set up the service but do not start it
  --no-systemd          only set up the environment, data and user (no service, root not needed)
  --dry-run             only show what would be done
  -y, --yes             no questions
  --uninstall           remove the service (data and program folder stay)
  -h, --help            this help
EOF
}

say()  { printf '\033[1;34m==>\033[0m %s\n' "$*"; }
warn() { printf '\033[1;33m!!\033[0m  %s\n' "$*" >&2; }
die()  { printf '\033[1;31mError:\033[0m %s\n' "$*" >&2; exit 1; }
run()  { if [ "$DRY" = 1 ]; then echo "    [dry-run] $*"; else "$@"; fi; }

UNINSTALL=0
while [ $# -gt 0 ]; do
  case "$1" in
    --data-dir) DATA_DIR="${2:?}"; shift 2 ;;
    --port) PORT="${2:?}"; shift 2 ;;
    --admin) ADMIN_USER="${2:?}"; shift 2 ;;
    --password-file) PASSWORD_FILE="${2:?}"; shift 2 ;;
    --apache-vhost) VHOST_HOST="${2:?}"; shift 2 ;;
    --allow-ip) ALLOW_IPS+=("${2:?}"); shift 2 ;;
    --certbot) CERTBOT=1; shift ;;
    --email) CERTBOT_EMAIL="${2:?}"; shift 2 ;;
    --with-banlist) WITH_BANLIST=1; shift ;;
    --no-apt) NO_APT=1; shift ;;
    --no-detect) NO_DETECT=1; shift ;;
    --no-start) NO_START=1; shift ;;
    --no-systemd) NO_SYSTEMD=1; shift ;;
    --dry-run) DRY=1; shift ;;
    -y|--yes) ASSUME_YES=1; shift ;;
    --uninstall) UNINSTALL=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) usage >&2; die "Unknown option: $1" ;;
  esac
done

[[ "$PORT" =~ ^[0-9]+$ ]] && [ "$PORT" -ge 1 ] && [ "$PORT" -le 65535 ] || die "Invalid port: $PORT"
[[ "$ADMIN_USER" =~ ^[A-Za-z0-9._-]{1,32}$ ]] || die "Invalid user name (allowed: letters, digits, . _ -)"
[[ "$DATA_DIR" = /* ]] || die "--data-dir must be an absolute path"
[ -z "$VHOST_HOST" ] || [[ "$VHOST_HOST" =~ ^[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?$ ]] || die "Invalid host name: $VHOST_HOST"
if [ "$CERTBOT" = 1 ] && { [ -z "$VHOST_HOST" ] || [ -z "$CERTBOT_EMAIL" ]; }; then die "--certbot needs --apache-vhost HOST and --email ADDRESS"; fi

if [ "$NO_SYSTEMD" = 0 ] && [ "$(id -u)" != 0 ] && [ "$DRY" = 0 ]; then
  die "Please run as root: sudo $0 $*   (or use --no-systemd to only set up the environment)"
fi

if [ "$UNINSTALL" = 1 ]; then
  say "Removing the service $UNIT (data in $DATA_DIR and the program folder are kept)"
  run systemctl disable --now "$UNIT" 2>/dev/null || true
  run rm -f "/etc/systemd/system/$UNIT.service"
  run systemctl daemon-reload
  say "Done."
  exit 0
fi

if [ -r /etc/os-release ]; then
  . /etc/os-release
  case "${ID:-}${ID_LIKE:-}" in
    *debian*|*ubuntu*) ;;
    *) warn "This script is meant for Debian/Ubuntu (detected: ${PRETTY_NAME:-unknown}). Continuing at your own risk." ;;
  esac
fi
[ -d /run/systemd/system ] || [ "$NO_SYSTEMD" = 1 ] || [ "$DRY" = 1 ] || die "systemd is not running, the service cannot be set up (use --no-systemd for the environment only)"

# --- 1. packages
if [ "$NO_APT" = 0 ]; then
  say "Checking packages (python3, python3-venv, iproute2, curl, openssl)"
  missing=()
  command -v python3 >/dev/null 2>&1 || missing+=(python3)
  python3 -c 'import venv, ensurepip' >/dev/null 2>&1 || missing+=(python3-venv)
  command -v ip >/dev/null 2>&1 || missing+=(iproute2)
  command -v curl >/dev/null 2>&1 || missing+=(curl)
  command -v openssl >/dev/null 2>&1 || missing+=(openssl)
  if [ "${#missing[@]}" -gt 0 ]; then
    command -v apt-get >/dev/null 2>&1 || die "Missing packages (${missing[*]}) and apt-get not found, please install them manually"
    echo "    installing: ${missing[*]}"
    run env DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends "${missing[@]}"
  fi
fi
command -v python3 >/dev/null 2>&1 || [ "$DRY" = 1 ] || die "python3 is missing"
if [ "$DRY" = 0 ]; then
  python3 - <<'PY' || die "Python 3.9 or newer is required"
import sys; sys.exit(0 if sys.version_info >= (3, 9) else 1)
PY
fi

# --- 2. virtual environment
say "Python environment in $INSTALL_DIR/.venv"
[ -f "$INSTALL_DIR/manage.py" ] && [ -f "$INSTALL_DIR/requirements.txt" ] || die "manage.py or requirements.txt not found in $INSTALL_DIR"
[ -x "$INSTALL_DIR/.venv/bin/python" ] || run python3 -m venv "$INSTALL_DIR/.venv"
run "$INSTALL_DIR/.venv/bin/python" -m pip install --quiet -r "$INSTALL_DIR/requirements.txt"
PY="$INSTALL_DIR/.venv/bin/python"

# --- 3. data folder
say "Data folder $DATA_DIR (mode 700)"
run install -d -m 700 "$DATA_DIR"
export SM_DATA_DIR="$DATA_DIR"

# --- 4. first administrator
user_exists() { SM_NO_BG=1 "$PY" "$INSTALL_DIR/manage.py" users 2>/dev/null | cut -f1 | grep -qx "$ADMIN_USER"; }
GENERATED_PW=""
if [ "$DRY" = 1 ]; then
  echo "    [dry-run] create user $ADMIN_USER if it does not exist"
elif user_exists; then
  say "User \"$ADMIN_USER\" already exists, left unchanged"
else
  say "Creating administrator \"$ADMIN_USER\""
  if [ -n "$PASSWORD_FILE" ]; then
    [ -r "$PASSWORD_FILE" ] || die "Password file not readable: $PASSWORD_FILE"
    pw="$(head -n1 "$PASSWORD_FILE")"
  elif [ -t 0 ] && [ "$ASSUME_YES" = 0 ]; then
    while :; do
      read -r -s -p "    Password for $ADMIN_USER (at least 10 characters): " pw; echo
      read -r -s -p "    Repeat: " pw2; echo
      [ "$pw" = "$pw2" ] && [ "${#pw}" -ge 10 ] && break
      warn "Passwords differ or are shorter than 10 characters, try again."
    done
  else
    pw="$("$PY" -c 'import secrets, string; a = string.ascii_letters + string.digits; print("".join(secrets.choice(a) for _ in range(20)))')"
    GENERATED_PW="$pw"
  fi
  [ "${#pw}" -ge 10 ] || die "The password needs at least 10 characters"
  printf '%s\n' "$pw" | SM_NO_BG=1 "$PY" "$INSTALL_DIR/manage.py" adduser "$ADMIN_USER" --password-stdin
  unset pw pw2
fi

# --- 5. detection
if [ "$NO_DETECT" = 0 ]; then
  say "Automatic detection (paths, services, installed software)"
  if [ "$DRY" = 1 ]; then echo "    [dry-run] manage.py detect --write"; else
    SM_NO_BG=1 "$PY" "$INSTALL_DIR/manage.py" detect --write || warn "Detection failed, repeat it later under Settings → Detection"
  fi
fi
if [ "$PORT" != 8437 ] && [ "$DRY" = 0 ]; then
  SM_NO_BG=1 "$PY" - <<PY
import json, os
p = os.path.join("$DATA_DIR", "config.json")
d = json.load(open(p)) if os.path.exists(p) else {}
d["listen_port"] = $PORT
json.dump(d, open(p, "w"), indent=2, ensure_ascii=False); os.chmod(p, 0o600)
PY
fi

# --- 6. Apache ban list helpers
if [ "$WITH_BANLIST" = 1 ]; then
  say "Setting up the Apache ban list"
  command -v apache2ctl >/dev/null 2>&1 || die "--with-banlist needs Apache (apache2ctl)"
  run install -m 755 "$INSTALL_DIR/tools/f2b-apache-banlist" /usr/local/sbin/f2b-apache-banlist
  run install -m 755 "$INSTALL_DIR/tools/f2b-apache-reload" /usr/local/sbin/f2b-apache-reload
  run install -m 644 "$INSTALL_DIR/deploy/f2b-apache-reload.service" /etc/systemd/system/f2b-apache-reload.service
  if [ -d /etc/fail2ban/action.d ]; then
    run install -m 644 "$INSTALL_DIR/deploy/apache-banlist.conf" /etc/fail2ban/action.d/apache-banlist.conf
  else
    warn "Fail2ban is not installed, so the ban list is only used by the manager's scanner detection"
  fi
  run systemctl daemon-reload
  if [ "$DRY" = 0 ]; then
    /usr/local/sbin/f2b-apache-banlist rebuild || true
    a2enconf f2b-banlist >/dev/null 2>&1 || warn "a2enconf f2b-banlist failed"
    if apache2ctl configtest >/dev/null 2>&1; then systemctl reload apache2; else warn "Apache config test failed, please check (a2disconf f2b-banlist)"; fi
  fi
  echo "    For Fail2ban: in a jail add  action = %(action_)s  followed by  apache-banlist  (see the README)."
fi

# --- 7. service
if [ "$NO_SYSTEMD" = 0 ]; then
  say "Setting up the systemd service $UNIT"
  UNIT_FILE="/etc/systemd/system/$UNIT.service"
  if [ "$DRY" = 1 ]; then echo "    [dry-run] create $UNIT_FILE from deploy/servermanager.service"; else
    sed -e "s#@INSTALL_DIR@#$INSTALL_DIR#g" -e "s#@DATA_DIR@#$DATA_DIR#g" "$INSTALL_DIR/deploy/servermanager.service" > "$UNIT_FILE"
    chmod 644 "$UNIT_FILE"
  fi
  run systemctl daemon-reload
  run systemctl enable "$UNIT" >/dev/null 2>&1
  if [ "$NO_START" = 0 ]; then
    run systemctl restart "$UNIT"
    if [ "$DRY" = 0 ]; then
      ok=0
      for _ in $(seq 1 30); do
        if curl -fsS -o /dev/null "http://127.0.0.1:$PORT/api/auth/me" 2>/dev/null; then ok=1; break; fi
        sleep 1
      done
      [ "$ok" = 1 ] && say "Server Manager is running on 127.0.0.1:$PORT" || warn "The service does not answer yet, check: journalctl -u $UNIT -n 50"
    fi
  fi
fi

# --- 8. Apache vhost (optional)
if [ -n "$VHOST_HOST" ]; then
  say "Apache vhost for $VHOST_HOST"
  command -v apache2ctl >/dev/null 2>&1 || die "Apache (apache2ctl) is not installed"
  SITE="/etc/apache2/sites-available/$VHOST_HOST.conf"
  [ ! -e "$SITE" ] || die "$SITE already exists, please adjust it by hand"
  access=""
  if [ "${#ALLOW_IPS[@]}" -gt 0 ]; then
    access=$'    <Location />\n        Require ip '"${ALLOW_IPS[*]}"$'\n    </Location>\n'
  else
    warn "No --allow-ip given: the manager is reachable for everyone who knows the host name (only the login and two-factor protect it)"
  fi
  if [ "$DRY" = 1 ]; then echo "    [dry-run] write $SITE, a2enmod proxy proxy_http headers, a2ensite, configtest, reload"; else
    cat > "$SITE" <<EOF
# Created by setup.sh: reverse proxy to the Server Manager (127.0.0.1:$PORT)
<VirtualHost *:80>
    ServerName $VHOST_HOST
    ErrorLog \${APACHE_LOG_DIR}/error_$VHOST_HOST.log
    CustomLog \${APACHE_LOG_DIR}/access_$VHOST_HOST.log combined
${access}
    ProxyPreserveHost On
    RequestHeader set X-Forwarded-Proto "https"
    ProxyPass / http://127.0.0.1:$PORT/ timeout=120
    ProxyPassReverse / http://127.0.0.1:$PORT/
</VirtualHost>
EOF
    a2enmod proxy proxy_http headers >/dev/null
    a2ensite "$VHOST_HOST" >/dev/null
    if apache2ctl configtest >/dev/null 2>&1; then
      systemctl reload apache2
    else
      a2dissite "$VHOST_HOST" >/dev/null; rm -f "$SITE"
      die "Apache config test failed, vhost removed again"
    fi
  fi
  if [ "$CERTBOT" = 1 ]; then
    command -v certbot >/dev/null 2>&1 || { [ "$NO_APT" = 1 ] && die "certbot is missing"; run env DEBIAN_FRONTEND=noninteractive apt-get install -y certbot python3-certbot-apache; }
    say "Requesting a certificate from Let's Encrypt (contact: $CERTBOT_EMAIL)"
    run certbot --apache -d "$VHOST_HOST" -m "$CERTBOT_EMAIL" --agree-tos --no-eff-email --redirect -n
    if [ "$DRY" = 0 ]; then
      SM_NO_BG=1 "$PY" - <<PY
import json, os
p = os.path.join("$DATA_DIR", "config.json")
d = json.load(open(p)) if os.path.exists(p) else {}
d["secure_cookies"] = True
json.dump(d, open(p, "w"), indent=2, ensure_ascii=False); os.chmod(p, 0o600)
PY
      [ "$NO_SYSTEMD" = 1 ] || systemctl restart "$UNIT"
    fi
  else
    warn "The vhost only speaks HTTP so far, so credentials would travel unencrypted. Set up TLS:"
    echo "      sudo certbot --apache -d $VHOST_HOST   and then turn on \"Cookies over HTTPS only\" in the settings."
  fi
fi

# --- summary
echo
say "Done."
if [ "$DRY" = 0 ]; then
  echo "    Program:   $INSTALL_DIR"
  echo "    Data:      $DATA_DIR   (config.json, secrets.json, users; readable by root only)"
  if [ -n "$VHOST_HOST" ]; then
    echo "    Address:   http$([ "$CERTBOT" = 1 ] && echo s)://$VHOST_HOST/"
  else
    echo "    Address:   local only on 127.0.0.1:$PORT, from your computer through an SSH tunnel:"
    echo "               ssh -L $PORT:127.0.0.1:$PORT <user>@<server>   then open http://127.0.0.1:$PORT"
  fi
  echo "    User:      $ADMIN_USER"
  if [ -n "$GENERATED_PW" ]; then
    echo
    echo "    Random password (shown only now, change it afterwards):  $GENERATED_PW"
  fi
  echo
  echo "    Next steps: sign in, turn on two-factor (manage.py totp $ADMIN_USER), and check the paths and"
  echo "    credentials (Jellyfin, Cloudflare, ...) under Settings."
fi
