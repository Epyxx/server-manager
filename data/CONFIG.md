# Configuring the Server Manager

**Most settings need no manual work.** On the first start (and in the setup script) the manager detects installed software, paths and
services itself (`manage.py detect`, page *Settings → Detection*) and writes the result to `config.json`. After that you can change
paths, values and feature areas on the **Settings** page.

## Two files, two purposes

| File (in `$SM_DATA_DIR`, default `/var/lib/server-manager`) | Contents | Shown in the UI |
|---|---|---|
| `config.json` | Paths, thresholds, services, areas. **No secrets.** | Values are visible and editable |
| `secrets.json` (mode 0600) | Jellyfin API key, Cloudflare token and account ID, webhook URL | **Only "set / not set"**. Values are never shown, logged or served |

Both files live in a folder with mode 700 and are readable by root only. Back them up like passwords (e.g. an encrypted backup).

## Feature areas (`features`)

`config.json["features"]` switches whole areas on or off: `apache`, `nginx`, `mail`, `docker`, `firewall`, `fail2ban`, `minecraft`, `media`.
An area that is not listed counts as active. Detection switches off areas whose software is missing; switched-off areas disappear
from the menu and from the health checks.

Everything is **optional**. Without a `config.json` the defaults from `app/config.py` apply. You only need to write the values that
differ from the default, the rest is merged underneath (deeply). A template with **all** options and their defaults is
`config.example.json`.

```bash
cp config.example.json config.json && chmod 600 config.json   # holds no secrets (those live in secrets.json)
```

* In production the file lives at `/var/lib/server-manager/config.json` (`SM_DATA_DIR` in the systemd service), **not** in this `data/` folder.
* **No restart needed.** The manager checks the file every 5 seconds and picks up changes (thresholds, Jellyfin key, alerts, paths, services, cookie/session settings...). Only `listen_host`/`listen_port` need a restart, and the "Configuration" check on the dashboard tells you so.
* One exception: `services` is **replaced completely**, not merged. If you set it, the whole list has to be in there.
* Invalid JSON while running: the previous values stay active, the dashboard shows a warning (check "Configuration") and the journal shows the error (`journalctl -u servermanager`). Invalid JSON at startup prevents the start.

## Key settings

| Key | Default | Meaning |
|---|---|---|
| `secure_cookies` | `false` | Cookies over HTTPS only. Set to `true` behind Apache/TLS (production: `true`). |
| `listen_host` / `listen_port` | `127.0.0.1` / `8437` | Address of the internal server (Apache forwards to it). |
| `trusted_proxies` | `["127.0.0.1","::1"]` | Proxies whose `X-Forwarded-For` is trusted. |
| `session_hours` | `12` | How long a login stays valid. |
| `public_iface` | `""` (automatic) | Public network interface (firewall simulation, network chart). Empty means the interface of the default route. |
| `hostname_probe_timeout` | `4` | Timeout (s) for the HTTP probe of the vhosts. |
| `netdata_url` | `http://127.0.0.1:19999` | Local Netdata API. "Stability & heat" uses it to import earlier temperature history. |
| `jellyfin.api_key` | `""` | **Deprecated.** Enter the key under Settings → Credentials (it is then stored in `secrets.json`). An entry here is only read as a fallback. |
| `jellyfin.url` / `service` / `container` | `http://127.0.0.1:8096` / `jellyfin` / `""` | Address, systemd service or Docker container name (leave one of the two empty). |
| `media_dirs` | `[]` | Subfolders of `paths.media` that are scanned for the library (empty means all). |
| `media_convert.backup_dir` | `""` | Where originals go during conversion (must be inside the media folder). Empty means `_Backup_Original` in the media folder. |
| `media_convert.crf` / `preset` | `23` / `medium` | x265 defaults (CRF 14–34, preset ultrafast ... slower). |
| `media_convert.cpu_limit` | `30` | Hard CPU cap for the conversion in % of the total CPU (systemd `CPUQuota`; 100 = unlimited). Low priority (nice) alone lowers neither load nor temperature. |
| `media_convert.threads` | `null` | x265 threads; `null` means a quarter of the CPU threads. |
| `alerts.enabled` | `false` | Notify when the status turns "critical" and when it recovers. |
| `alerts.email_to` / `email_from` | `""` / `server-manager@localhost` | Recipient/sender (sent through `/usr/sbin/sendmail`, i.e. Postfix). |
| `alerts.webhook_url` | `""` | Webhook (Discord/Mattermost compatible, JSON `{"content": ...}`). Better to store it under Settings → Credentials; this entry is only a fallback. |
| `alerts.min_minutes_between` | `30` | Minimum gap between identical messages. |
| `alerts.docker_updates` | `true` | One notification (same channel as above, only with `alerts.enabled`) for each new Docker image version found by the registry check (every 6 h), with a hint for Node major versions. A version is only stored as reported after a successful send. |
| `monitor.enabled` | `true` | Background monitoring (status changes, history). |
| `monitor.interval_seconds` / `metrics_interval_seconds` | `30` / `10` | Interval of the health check and of the metrics (charts). |
| `firewall.known_public_ports` | `null` | `null` adopts the current state as "known" on the first start; otherwise a list such as `["tcp/80","tcp/443"]`. |

## Thresholds (`thresholds`)

`disk_warn/crit` (% used, 85/95) · `mem_warn/crit` (90/97) · `swap_warn/crit` (60/90) ·
`load_warn_factor/crit_factor` (load per thread, 1.0/2.0) · `temp_warn/crit` (°C, 75/90; instantaneous value, reports "warning" at most) · **heat alarm** `heat_warn/heat_crit` (°C, 90/95), `heat_minutes` (5), `heat_throttle_crit_pct` (10): the average CPU temperature over `heat_minutes`, or the share of throttled time. "Critical" triggers the alert mail (requires `alerts.enabled`), short spikes don't ·
`cert_warn_days/crit_days` (remaining certificate lifetime, 21/7) · `mail_queue_warn/crit` (50/200 mails) · `unclean_boot_warn_days` (14: how long the dashboard warns after a crash) · `cpu_pressure_warn/crit` (25/60 %): the load average warning only appears when there is real CPU pressure (PSI) at the same time, so load from low-priority background jobs (e.g. a conversion) does not raise an alarm.

## Minecraft

* `minecraft`: `user`, `screen`, `dir`, `port`, `init_script`, `backup_max_age_hours` (warn when backups are older, 26).
* Certificate handling for the server: `le_cert_name` (Let's Encrypt certificate), `cert_copy`/`key_copy` (copy for the server).

## Paths (`paths`)

Apache (`apache_sites_available/enabled`, `apache_log_dir`), more log folders (`extra_log_dirs`: name → folder),
`letsencrypt`, `postfix_dir`, `dovecot_users`, `mail_vhosts`, `mail_log`, `fail2ban_log`, `auth_log`,
`letsencrypt_log`, `rules_v4`, plus the application folders `minecraft`, `jdownloader`, `media`.
Only change them if something is really somewhere else on your server.

## Services (`services`)

One entry per systemd unit: `label`, `group` (`web`, `mail`, `db`, `docker`, `security`, `media`, `system`), and optionally
`protected` (no "Stop" in the UI), `timer`, `oneshot`, `alias`. An example for one more service:
`"cups": {"label": "CUPS", "group": "system"}`. Since the list is replaced as a whole, copy the **entire** list from `config.example.json` first.
The Settings page has an editor for this.

## Update checks (`updates`)

Checks the Paper build, Minecraft plugins and Docker images for newer versions (pages "Minecraft server" and "Docker", group "Updates"
on the dashboard). Results are cached, and only the respective sources are queried (PaperMC, Modrinth, GitHub, Docker registries).

| Key | Default | Meaning |
|---|---|---|
| `updates.check_hours` | `6` | Cache time in hours; "Check now" forces a query. |
| `updates.plugin_channels` | `["release"]` | Allowed version types on Modrinth (`release`, `beta`, `alpha`). |
| `updates.plugin_sources` | Vault, BlockLocker (GitHub) | For plugins without a Modrinth entry: `"<name from plugin.yml>": {"github": "owner/repo", "asset": "optional name pattern", "prereleases": true, "mc": "1.8 - 26.3"}`. `prereleases` also accepts releases marked as pre-release (needed when a project only publishes those); `mc` is the list of supported Minecraft versions according to the project page, if the release doesn't say so itself. An entry also works without `github` for plugins that are on Modrinth but not tagged for a target version there (example: `"Essentials": {"mc": "1.8.8 - 26.3"}`). Such plugins show up in the wizard as "per project page" and are not disabled. |
| `updates.upgrade_backup_dir` | `/var/backups/minecraft-upgrades` | Where backups before upgrades go (deliberately outside of `/opt/minecraft`: the nightly backup script deletes things there after 2 days and would also back up this folder). |
| `updates.keep_upgrade_backups` | `2` | How many upgrade backups are kept (each about as big as all worlds). |
| `updates.rollback_days` | `14` | For this many days after a Docker update the container list offers "Roll back" (restore the saved image/settings), and "Delete unused images" warns if that would remove a rollback image. |
| `updates.docker_guarded` | `["node"]` | Images with a pre-check before the update: the Node major version (a jump only after explicit confirmation) and loading all `package.json` dependencies with the old and the new image in a throwaway container (no network, app directory read-only). It aborts without changes if something can no longer be loaded. |
| `updates.docker_no_update` | `[]` | Images (name without tag) that are never updated with the button. Containers without Compose that use a registry image (e.g. portainer, redis) are recreated with the same settings (`tools/docker_recreate.py`, automatic way back on errors, settings backup in `/var/backups/docker-updates`). Self-built images are never updated automatically. |
| `updates.countdown_seconds` | `60` | Warning time in the game before the restart, only if players are online. |
| `updates.start_timeout` | `900` | How long (s) an upgrade waits for "Done" in the server log before it rolls back automatically. |

**CI server (Jenkins) as a source for dev builds:** `"<plugin>": {"jenkins": "https://ci.ender.zone/job/EssentialsX", "artifact": "^EssentialsX-\\d", "mc": "1.8.8 - 26.3"}`.
The manager reads the last successful build (build number, file name) and downloads the jar by its **fixed build number** (not "lastSuccessful").
Dev builds aren't stable and have no vendor checksum: the plugin list marks them as "Dev build", and in the wizard their default action
is "leave unchanged" (never in the plan automatically). When downloading, the checksum of the verified file is recorded, and the upgrade job checks against that value. Only
the host `ci.ender.zone` is allowed; another Jenkins host needs an entry in `DL_HOSTS` (`app/modules/updates.py`, `tools/mc_upgrade.py`).

Plugin updates are only **queued** (`plugins/update/`, Bukkit installs them at the next server start, the previous file is saved in
`backup/plugin-jars/`). Updates with a different major version (e.g. 4.x → 5.x) are only shown, not offered as a click.
The Paper update (only a newer build of the same Minecraft version) stops the server, puts the new `paper.jar` in place (the old one stays
as `paper.jar.1`) and restarts; if it doesn't come up, it is rolled back automatically. Docker containers can only be updated with a click
if they belong to a Compose project (`docker compose pull` + `up -d`) or have a registry image that can be recreated; everything else is only checked.

### Version upgrade and plugin major versions (wizard)

On the Minecraft page ("Plan upgrade...", or "Check & update..." for plugin major versions) a wizard checks a target **without changing anything**:
Paper build and support status, the required Java version (present / installable via apt), per plugin the compatibility with the target version
(Modrinth version data, GitHub release notes), required dependencies, disk space and players online. Plugins without a compatible version are
disabled by default; major versions that belong together (e.g. Multiverse-Core 5 + SignPortals 5) can only be installed together.

The upgrade runs as a job (`tools/mc_upgrade.py`): downloads with checksum → warn players → stop the server → **verified backup** (worlds, configuration including
plugin data, `paper.jar`, init script) to `updates.upgrade_backup_dir` → swap (Java via apt if needed, the init script then starts with the new Java)
→ start and log analysis (errors while loading/enabling plugins are reported). If the server doesn't reach "Done", **everything is restored
from the backup automatically**. Afterwards "Roll back" stays available in the history; game progress since the upgrade is lost then (you confirm by typing a word).
Downgrading the Minecraft version is not offered (worlds can't be converted back).
If the MOTD (`server.properties`) contains the old version number, the upgrade replaces it with the new one before the start (only the `motd` line, colour codes and line break stay). A rollback restores the old MOTD.
