# CLI & Operations

MixGate installs interactive terminal menus and systemd services for all three binaries: `mix` (master), `node_mix` (exit node), and `mixel` (relay).

## Master CLI (`mix` / `mixgate`)

Run `mix` (or `mixgate`) on the master server to open the interactive menu:

1. Install / Update
2. Change Installed Version
3. Change Panel Port
4. Change Sub Link Port
5. Obtain SSL Certificate for Panel Domain
6. Set Panel Domain
7. Set Sub Link Domain
8. Start / Stop Panel
9. Debugger
10. Uninstall Panel

### Direct `mixgate-master` Subcommands

These subcommands can be run directly without the interactive menu:

```bash
# Print installed version
mixgate-master version

# Print panel URL, secret path, ports, database engine, and super-admin status
mixgate-master show-info

# Run local health and port diagnostics
mixgate-master debug-check

# Reset super-admin username, password, 2FA, or login lockout bans
mixgate-master reset-admin \
  --username admin \
  --password "NewStrongPassword123" \
  --reset-2fa \
  --clear-bans

# Migrate data between SQLite and PostgreSQL (creates a safety .mgbak backup first)
mixgate-master migrate-db \
  --from-type sqlite \
  --from-dsn /var/lib/mixgate/mixgate.db \
  --to-type postgres \
  --to-dsn "postgres://mixgate:secret@127.0.0.1:5432/mixgate?sslmode=disable"

# Reset the panel database to a fresh install (stop the panel service first)
mixgate-master reset-db --confirm "RESET DATABASE"

# Enroll the local host as a node_mix exit server
mixgate-master enroll-local-node \
  --name "Local Server" \
  --output-dir /etc/mixgate/node_mix
```

Other available subcommands: `init-config`, `set-panel-port`, `set-sub-port`, `set-panel-domain`, `set-sub-domain`, and `issue-ssl`.

## Node CLI (`node_mix`)

Run `node_mix` with no arguments on an exit server:

1. Update & Sync with Master Panel Version
2. Start / Stop Node Agent
3. Troubleshoot / Diagnostics (mTLS cert, Master Hub reachability, kernel WireGuard/AmneziaWG, Xray, installed tunnel engines)
4. Uninstall Node Agent

## Relay CLI (`mixel`)

Run `mixel` with no arguments on a relay server:

1. Update & Sync with Master Panel Version
2. View Active Tunnels & Latency
3. Troubleshoot / Diagnostics (network sysctls, open ports, binaries under `/usr/local/lib/mixgate/engines/`, logs)
4. Uninstall Tunnel Agent

## Backups

### Manual Encrypted Backups (`.mgbak`)

- Export from **Settings -> Backups** or `GET /api/settings/backup/download`.
- Restore from **Settings -> Backups** or `POST /api/settings/backup/restore`.
- Archive contents are encrypted with `AES-256-GCM`.
- Backup download, restore, backup-passphrase changes, Telegram settings changes, and manual Telegram backup sends require fresh step-up re-authentication: send the current admin password in `X-Step-Up-Password` and, when TOTP is enabled, the current 2FA code in `X-Step-Up-TOTP`. A session cookie or bearer token alone is not sufficient.

### Scheduled Nightly Telegram Backups

1. Open **Settings -> Telegram Bot**.
2. Set the Bot Token and one or more Admin Chat IDs. If Telegram is unreachable directly, set a custom Telegram API Base URL.
3. Enable **Auto Backup**, choose a daily time (for example `03:00`), and select a timezone (for example `Asia/Tehran` or `UTC`).
4. Set a **backup passphrase** in **Settings -> Backups**. Telegram backups are fail-closed: master-key backups are never sent to Telegram, and scheduled backups are skipped (with a notification log entry) until a passphrase is set.
5. Click **Send Backup Now** (`POST /api/settings/telegram/backup-now`) to verify delivery.

## Database Reset (Fresh Install)

Resetting returns the panel database to fresh-install state: every MixGate table is dropped, all migrations rerun, and a new initial super-admin (`admin`, random password, new secret panel path) is created and shown once. It works on both SQLite and PostgreSQL.

Entry points, all requiring the typed confirmation `RESET DATABASE`:

- **Panel:** Settings -> Backups -> Danger Zone (super admin only, plus fresh step-up re-authentication with password and TOTP when enabled).
- **Terminal menu:** `mix` option 24 (root only; stops the panel service, resets, and restarts it).
- **Direct CLI:** `mixgate-master reset-db --confirm "RESET DATABASE"` with the panel service stopped.

Safety and scope:

- A mandatory encrypted `.mgbak` pre-reset backup is written to `<data-dir>/backups/pre-reset-*.mgbak` (mode `0600`) and verified before anything is deleted. If the backup fails, the reset aborts and the database is untouched. The backup uses the stored backup passphrase when one is set, otherwise the master key.
- Deleted: admins, resellers, clients, nodes, inbounds, tunnels, outbounds, settings, API keys, webhooks, Telegram panel settings, audit history, and the node CA. All panel sessions are invalidated and every node must be re-enrolled after the reset.
- Kept untouched: server config files (`config.env`, `master.env`, `db_config.json`), the master key, TLS certificate files on disk, and the Telegram bot installation including its data directory and `wallet.db`. Database-stored bot/panel settings are deleted, so reconfigure them after the reset. Non-MixGate tables in a shared PostgreSQL schema are not dropped. Panel/sub ports, domains, and SSL settings stored only in the database revert to config-file values after the restart.
- The panel restarts automatically after a panel-initiated reset. A `database.reset` audit entry (actor, backup filename and SHA-256, new admin username/path) is recorded in the fresh database.

## Reverse Proxies

Forwarded headers (`X-Real-IP`, `X-Forwarded-For`, `X-Forwarded-Proto`) are trusted only from loopback by default. If the panel sits behind a non-loopback reverse proxy, set `TRUSTED_PROXIES` in the service environment to a comma-separated list of proxy IPs/CIDRs, for example `TRUSTED_PROXIES=10.0.0.0/8,172.16.0.9`. Invalid entries fail closed: only loopback proxies remain trusted.

## Upgrades & Downgrades

- **Master and Xray versions:** Open **Info** (`/info`) and click the version badge to list official GitHub Releases for MixGate and Xray-core. Selecting a tag upgrades or downgrades the binary after verifying its `SHA-256` checksum.
- **Agents:** Online `node_mix` and `mixel` servers running a different version from the master show an update badge in **Nodes** and **Tunnels**, with single-node and **Update All** actions that dispatch `SELF_UPDATE` over mTLS.
