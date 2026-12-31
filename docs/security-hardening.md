# Security hardening notes

## Artifact downloads
- Upstream asset names are validated (no path separators/traversal) before
  use as cache file names.
- API-resolved download URLs must be https on GitHub hosts
  (`github.com`, `api.github.com`, `*.githubusercontent.com`).

## Secrets
- The stored SMTP password is only reused for test sends to the same
  host + username; changing the host requires re-entering the password.
- Access logs redact bootstrap/enroll tokens embedded in URL paths, plus
  step-up and backup-passphrase headers.

## TOTP
- Accepted TOTP codes are single-use within their validity window
  (replay protection) for login, setup/enable/disable and step-up.

## Audit export
- `GET /api/audit-logs/export?format=csv|json&search=&limit=` (superadmin)
  exports audit logs; CSV cells are formula-injection guarded.

## Health
- `GET /api/health` liveness, `GET /api/health/ready` readiness (DB probe).
