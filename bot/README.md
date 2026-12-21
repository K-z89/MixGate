# MixGate Sales Bot (Bundled VeloraBot Edition)

Automated Telegram VPN sales, billing, wallet, referral, growth, and support bot (`aiogram 3`), integrated natively with **MixGate Public Bot API v1** (`/api/v1/*`).

## Open-Source Attribution

This bot is derived from **[VeloraBot](https://github.com/navidmn56/VeloraBot)** by **Navid (`navidmn56`)**. All original sales, billing, wallet locking, SMS payment verification, coupon, referral, Growth & Sales Hub, Gemini AI support, ticket, PDF statement, and daily usage tracking modules are preserved, while the panel provisioning layer has been refactored exclusively for **MixGate** (supporting WireGuard, AmneziaWG, Xray Reality, and MTProto through one unified API).

## Bundled Deployment

This edition ships bundled directly inside the `mixgate-master` binary and runs decoupled as its own standalone systemd service (`mixgate-bot.service`) under `/opt/mixgate-bot`.

- Install, configure, update, view logs, and manage the bot from the **MixGate Panel → Bot** page (Super-Admin only).
- Updates ship with MixGate panel releases—no external GitHub repository or manual clone is required.
- Configure packages, bank cards, referrals, coupons, and support tickets inside the Telegram bot's own Admin Menu.

## Environment Variables (`/opt/mixgate-bot/.env`)

- `BOT_TOKEN` — Telegram bot token from `@BotFather`
- `ADMIN_IDS` — Comma-separated Telegram numeric admin user ID(s)
- `MIXGATE_URL` — MixGate Master URL (`http://127.0.0.1:<port>` or `https://<panel_domain>`)
- `MIXGATE_API_KEY` — Scoped MixGate Public Bot API key (`mgapi_...`)
- `MIXGATE_CA_CERT` — Optional PEM CA certificate path for self-signed HTTPS deployments
- `MIXGATE_CERT_FINGERPRINT` — Optional SHA-256 certificate fingerprint pin
- `MIXGATE_LOG_CHANNEL_ID` — Optional Telegram log channel/group ID
- `GEMINI_API_KEY` — Optional Google Gemini API key for AI support
- `BOT_LANG` — Default bot language (`fa` or `en`, default `fa`)
