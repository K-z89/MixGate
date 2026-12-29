# REST API & Webhooks

MixGate serves an OpenAPI 3.1 specification at `GET /api/v1/openapi.json` and includes an interactive explorer in the web panel under **API Docs** (`/api-docs`).

There are two API surfaces:

1. **Panel API (`/api/*`):** Mounted under the admin's secret base path. Uses the `mg_session` `HttpOnly` cookie, plus an `X-CSRF-Token` header matching the `mg_csrf` cookie on `POST`, `PUT`, `PATCH`, and `DELETE` requests.
2. **Public Bot API v1 (`/api/v1/*`):** Mounted at the root path for sales bots, billing panels, and automation scripts. Authenticates with `X-API-Key: mgapi_...` or `Authorization: Bearer mgapi_...`.

## Bot API v1 Keys, Scopes & Limits

Create keys in **Settings -> Bot API Keys**. The plaintext key (`mgapi_...`) is displayed once at creation and stored hashed in the database.

- **Scopes:** `info:read`, `nodes:read`, `inbounds:read`, `clients:read`, `clients:write`, `tunnels:read`, `tunnels:write`, `admins:read`.
- **Rate limiting:** Configured per key via `rate_limit_rpm`. Exceeding the limit returns HTTP `429`.
- **Reseller isolation:** Keys created by a reseller admin inherit that admin's allowed nodes, allowed inbounds, max user count, traffic pool, and expiry caps.

### Common Bot API v1 Endpoints

| Method | Path | Scope | Description |
| :--- | :--- | :--- | :--- |
| `GET` | `/api/v1/info` | `info:read` | Cluster summary, active user count, panel version |
| `GET` | `/api/v1/nodes` | `nodes:read` | List VPN nodes and relay servers |
| `GET` | `/api/v1/inbounds` | `inbounds:read` | List inbounds visible to the key owner (`id`, `remark`, `protocol`, `port`, `node_name`, `enabled`, `total_bytes`, `used_bytes`, `expiry_time`) |
| `GET` | `/api/v1/groups` | `clients:read` | List client groups |
| `GET` | `/api/v1/clients` | `clients:read` | List or search clients |
| `POST` | `/api/v1/clients` | `clients:write` | Create a client |
| `GET` | `/api/v1/clients/{id}` | `clients:read` | Fetch client details, traffic usage, `online_device_count`, and `online_ips` |
| `PATCH` | `/api/v1/clients/{id}` | `clients:write` | Update limits, expiry, enabled state, or attached inbounds |
| `POST` | `/api/v1/clients/{id}/renew` | `clients:write` | Renew a client (add traffic, add days, optionally reset usage and re-enable) |
| `DELETE` | `/api/v1/clients/{id}` | `clients:write` | Delete a client |
| `GET` | `/api/v1/clients/{id}/export` | `clients:read` | Get live `sub_url`, `share_uris`, and raw WireGuard/AmneziaWG `.conf` text (`wg_conf`, `conf_files`) |
| `POST` | `/api/v1/clients/{id}/reset-traffic` | `clients:write` | Reset client upload/download counters to zero |
| `GET` | `/api/v1/tunnels` | `tunnels:read` | List tunnels and live status |

### Example: Create a Client

```bash
curl -X POST "https://panel.example.com/api/v1/clients" \
  -H "X-API-Key: mgapi_your_secret_key" \
  -H "Content-Type: application/json" \
  -d '{
    "email_or_name": "alice_01",
    "inbound_ids": [1, 2],
    "traffic_limit_bytes": 53687091200,
    "on_hold": true,
    "on_hold_duration_days": 30,
    "max_devices": 2
  }'
```

## Webhooks

Configure outgoing webhooks in **Settings -> Webhooks** to receive HTTP `POST` notifications for client lifecycle events, node online/offline transitions, tunnel status changes, and security bans.

Each request includes the following headers:

- `X-MixGate-Event`: Event name (for example `client.depleted`, `tunnel.down`, `node.offline`).
- `X-MixGate-Event-ID`: Unique UUIDv4 delivery identifier for replay deduplication.
- `X-MixGate-Timestamp`: Unix timestamp (seconds, UTC) when the delivery was signed.
- `X-MixGate-Signature-256`: `sha256=<hex>`, computed as HMAC-SHA256 over the length-prefixed canonical encoding `<len>:<timestamp><len>:<event_id><len>:<raw_body>` using the webhook's signing secret (`whsec_...`).

Always verify `X-MixGate-Signature-256` against the length-prefixed canonical encoding: decode the hex signature, require exactly 32 bytes, compare raw MAC bytes in constant time, reject timestamps outside a `±5 minute` window, and reject replayed `X-MixGate-Event-ID` values (remember IDs for at least 11 minutes) after signature verification and before parsing JSON.

### Python (FastAPI)

```python
import hashlib
import hmac
import time
from fastapi import FastAPI, Header, HTTPException, Request

WEBHOOK_SECRET = "whsec_your_signing_secret"
MAX_SKEW_SECONDS = 300
seen_event_ids: dict[str, float] = {}
app = FastAPI()

def prune_seen(now: float) -> None:
    expired = [eid for eid, exp in seen_event_ids.items() if exp <= now]
    for eid in expired:
        seen_event_ids.pop(eid, None)

@app.post("/mixgate/webhook")
async def mixgate_webhook(
    request: Request,
    x_mixgate_event: str = Header(...),
    x_mixgate_event_id: str = Header(...),
    x_mixgate_timestamp: str = Header(...),
    x_mixgate_signature_256: str = Header(...),
):
    now = time.time()
    try:
        ts = int(x_mixgate_timestamp)
    except ValueError:
        raise HTTPException(status_code=401, detail="Invalid timestamp")
    if abs(now - ts) > MAX_SKEW_SECONDS:
        raise HTTPException(status_code=401, detail="Timestamp outside allowed window")

    prune_seen(now)
    if x_mixgate_event_id in seen_event_ids:
        raise HTTPException(status_code=409, detail="Duplicate event delivery")

    raw_body = await request.body()
    ts_b = x_mixgate_timestamp.strip().encode("utf-8")
    id_b = x_mixgate_event_id.strip().encode("utf-8")
    canonical = f"{len(ts_b)}:".encode() + ts_b + f"{len(id_b)}:".encode() + id_b + f"{len(raw_body)}:".encode() + raw_body
    expected = "sha256=" + hmac.new(
        WEBHOOK_SECRET.encode("utf-8"),
        canonical,
        hashlib.sha256,
    ).hexdigest()
    if not hmac.compare_digest(expected, x_mixgate_signature_256):
        raise HTTPException(status_code=401, detail="Invalid signature")

    seen_event_ids[x_mixgate_event_id] = now + 660
    payload = await request.json()
    return {"received": x_mixgate_event, "event_id": x_mixgate_event_id, "timestamp": payload.get("timestamp")}
```

### Node.js (Express)

```javascript
import crypto from "node:crypto";
import express from "express";

const WEBHOOK_SECRET = "whsec_your_signing_secret";
const MAX_SKEW_SECONDS = 300;
const seenEventIds = new Map();
const app = express();

function pruneSeen(nowSec) {
  for (const [id, expiresAt] of seenEventIds.entries()) {
    if (expiresAt <= nowSec) seenEventIds.delete(id);
  }
}

app.post("/mixgate/webhook", express.raw({ type: "application/json" }), (req, res) => {
  const event = String(req.header("X-MixGate-Event") || "");
  const eventId = String(req.header("X-MixGate-Event-ID") || "");
  const timestampRaw = String(req.header("X-MixGate-Timestamp") || "");
  const signature = String(req.header("X-MixGate-Signature-256") || "");

  const nowSec = Math.floor(Date.now() / 1000);
  const ts = Number.parseInt(timestampRaw, 10);
  if (!Number.isFinite(ts) || Math.abs(nowSec - ts) > MAX_SKEW_SECONDS) {
    return res.status(401).json({ error: "invalid or stale timestamp" });
  }

  pruneSeen(nowSec);
  if (!eventId || seenEventIds.has(eventId)) {
    return res.status(409).json({ error: "duplicate event delivery" });
  }

  const tsBuf = Buffer.from(timestampRaw.trim(), "utf8");
  const idBuf = Buffer.from(eventId.trim(), "utf8");
  const canonical = Buffer.concat([
    Buffer.from(`${tsBuf.length}:`, "utf8"), tsBuf,
    Buffer.from(`${idBuf.length}:`, "utf8"), idBuf,
    Buffer.from(`${req.body.length}:`, "utf8"), req.body,
  ]);
  const expected =
    "sha256=" +
    crypto.createHmac("sha256", WEBHOOK_SECRET).update(canonical).digest("hex");

  const sigBuf = Buffer.from(signature, "utf8");
  const expBuf = Buffer.from(expected, "utf8");
  if (sigBuf.length !== expBuf.length || !crypto.timingSafeEqual(sigBuf, expBuf)) {
    return res.status(401).json({ error: "invalid signature" });
  }

  seenEventIds.set(eventId, nowSec + 660);
  const payload = JSON.parse(req.body.toString("utf8"));
  return res.json({ received: event, event_id: eventId, timestamp: payload.timestamp });
});
```

### Go

```go
package main

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"math"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

type replayStore struct {
	mu   sync.Mutex
	seen map[string]time.Time
}

func (s *replayStore) checkAndMark(eventID string, ttl time.Duration) bool {
	now := time.Now().UTC()
	s.mu.Lock()
	defer s.mu.Unlock()
	for id, exp := range s.seen {
		if !now.Before(exp) {
			delete(s.seen, id)
		}
	}
	if _, exists := s.seen[eventID]; exists {
		return false
	}
	s.seen[eventID] = now.Add(ttl)
	return true
}

func webhookHandler(secret string) http.HandlerFunc {
	replays := &replayStore{seen: make(map[string]time.Time)}
	const maxSkew = 300 * time.Second

	return func(w http.ResponseWriter, r *http.Request) {
		timestampRaw := r.Header.Get("X-MixGate-Timestamp")
		eventID := r.Header.Get("X-MixGate-Event-ID")
		sig := r.Header.Get("X-MixGate-Signature-256")

		ts, err := strconv.ParseInt(timestampRaw, 10, 64)
		if err != nil || math.Abs(float64(time.Now().UTC().Unix()-ts)) > maxSkew.Seconds() {
			http.Error(w, "invalid or stale timestamp", http.StatusUnauthorized)
			return
		}
		body, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, "bad body", http.StatusBadRequest)
			return
		}
		provided, err := hex.DecodeString(strings.TrimPrefix(sig, "sha256="))
		if err != nil || len(provided) != sha256.Size {
			http.Error(w, "invalid signature", http.StatusUnauthorized)
			return
		}
		mac := hmac.New(sha256.New, []byte(secret))
		fmt.Fprintf(mac, "%d:%s%d:%s%d:", len(timestampRaw), timestampRaw, len(eventID), eventID, len(body))
		mac.Write(body)
		if !hmac.Equal(mac.Sum(nil), provided) {
			http.Error(w, "invalid signature", http.StatusUnauthorized)
			return
		}
		if eventID == "" || !replays.checkAndMark(eventID, 11*time.Minute) {
			http.Error(w, "duplicate event delivery", http.StatusConflict)
			return
		}
		w.WriteHeader(http.StatusOK)
	}
}
```
