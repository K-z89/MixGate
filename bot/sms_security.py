"""Pure SMS webhook security helpers with no Telegram or network dependency."""

import hashlib
import hmac
import math
import ipaddress
import os
import time
from datetime import datetime, timedelta, timezone
from typing import Dict, List, Optional, Tuple

HMAC_SECRET_ENV = "MIXGATE_SMS_HMAC_SECRET"
HMAC_ALLOW_UNSIGNED_ENV = "MIXGATE_SMS_HMAC_ALLOW_UNSIGNED"
MANUAL_WINDOW_ENV = "MIXGATE_SMS_MANUAL_CONFIRM_WINDOW_HOURS"
DEFAULT_MANUAL_WINDOW_HOURS = 48
HMAC_TIMESTAMP_WINDOW_SECONDS = 300


def _env_flag(name: str) -> bool:
    return os.environ.get(name, "").strip().lower() in ("1", "true", "yes", "on")


def hmac_allow_unsigned() -> bool:
    return _env_flag(HMAC_ALLOW_UNSIGNED_ENV)


def resolve_hmac_secret(configured_secret: str = "") -> str:
    env_secret = os.environ.get(HMAC_SECRET_ENV, "").strip()
    if env_secret:
        return env_secret
    return str(configured_secret or "").strip()


def verify_hmac_signature(
    secret: str,
    body: bytes,
    signature_header: str,
    timestamp_header: str,
    now_ts: Optional[float] = None,
    allow_unsigned: Optional[bool] = None,
) -> Tuple[bool, str]:
    if allow_unsigned is None:
        allow_unsigned = hmac_allow_unsigned()
    if allow_unsigned:
        return True, "unsigned_override"
    if not str(secret or "").strip():
        return False, "hmac_secret_not_configured"
    raw_ts = str(timestamp_header or "").strip()
    if not raw_ts:
        return False, "missing_timestamp"
    try:
        ts_value = float(raw_ts)
    except ValueError:
        return False, "invalid_timestamp"
    if not math.isfinite(ts_value):
        return False, "invalid_timestamp"
    if ts_value >= 1e12:
        ts_value /= 1000.0
    current = time.time() if now_ts is None else float(now_ts)
    if abs(current - ts_value) > HMAC_TIMESTAMP_WINDOW_SECONDS:
        return False, "stale_timestamp"
    sig = str(signature_header or "").strip().lower()
    if sig.startswith("sha256="):
        sig = sig[len("sha256="):].strip()
    if not sig:
        return False, "missing_signature"
    signed = raw_ts.encode("utf-8") + b"." + bytes(body or b"")
    expected = hmac.new(
        str(secret).encode("utf-8"), signed, hashlib.sha256
    ).hexdigest().lower()
    if not hmac.compare_digest(sig, expected):
        return False, "invalid_signature"
    return True, "ok"


def sign_hmac_payload(secret: str, body: bytes, timestamp: str) -> str:
    signed = str(timestamp).encode("utf-8") + b"." + bytes(body or b"")
    return hmac.new(str(secret).encode("utf-8"), signed, hashlib.sha256).hexdigest()


def manual_window_hours() -> int:
    raw = os.environ.get(MANUAL_WINDOW_ENV, "").strip()
    if not raw:
        return DEFAULT_MANUAL_WINDOW_HOURS
    try:
        value = int(raw)
    except ValueError:
        return DEFAULT_MANUAL_WINDOW_HOURS
    return max(1, min(24 * 30, value))


def sms_within_manual_window(
    tx_dt: Optional[datetime],
    now_dt: Optional[datetime] = None,
    window_hours: Optional[int] = None,
) -> bool:
    if tx_dt is None:
        return False
    if tx_dt.tzinfo is None:
        tx_dt = tx_dt.replace(tzinfo=timezone.utc)
    now = now_dt or datetime.now(timezone.utc)
    if now.tzinfo is None:
        now = now.replace(tzinfo=timezone.utc)
    hours = manual_window_hours() if window_hours is None else max(1, int(window_hours))
    if tx_dt > now + timedelta(minutes=5):
        return False
    return tx_dt >= now - timedelta(hours=hours)


def trusted_proxy_networks() -> List[ipaddress._BaseNetwork]:
    raw = os.environ.get("TRUSTED_PROXIES", "").strip() or os.environ.get(
        "MIXGATE_TRUSTED_PROXIES", ""
    ).strip()
    if not raw:
        return []
    networks = []
    for entry in raw.split(","):
        entry = entry.strip()
        if not entry:
            continue
        try:
            network = ipaddress.ip_network(entry, strict=False)
        except ValueError:
            return []
        if network.prefixlen == 0:
            return []
        networks.append(network)
    return networks


def is_trusted_proxy(remote: str) -> bool:
    try:
        addr = ipaddress.ip_address(str(remote or "").strip().strip("[]"))
    except ValueError:
        return False
    if addr.is_loopback:
        return True
    return any(addr in network for network in trusted_proxy_networks())


def extract_client_ip(remote: str, headers: Dict[str, str]) -> str:
    remote_clean = str(remote or "").strip()
    if not is_trusted_proxy(remote_clean):
        return remote_clean or "unknown"
    lowered = {}
    for key, value in (headers or {}).items():
        lowered[str(key).lower()] = str(value or "")
    forwarded = lowered.get("x-forwarded-for", "")
    chain = [part.strip() for part in forwarded.split(",") if part.strip()]
    for candidate in reversed(chain):
        try:
            addr = ipaddress.ip_address(candidate.strip("[]"))
        except ValueError:
            continue
        if is_trusted_proxy(str(addr)):
            continue
        return str(addr)
    for header_name in ("x-real-ip", "cf-connecting-ip"):
        candidate = lowered.get(header_name, "").strip()
        if not candidate:
            continue
        try:
            return str(ipaddress.ip_address(candidate.strip("[]")))
        except ValueError:
            continue
    return remote_clean or "unknown"


class BoundedRateLimiter:
    """Per-key plus global sliding-window limiter with bounded memory."""

    def __init__(
        self,
        max_keys: int = 2000,
        global_max_per_minute: int = 600,
        window_seconds: float = 60.0,
    ):
        self.max_keys = max(1, int(max_keys))
        self.global_max_per_minute = max(1, int(global_max_per_minute))
        self.window_seconds = float(window_seconds)
        self._hits: Dict[str, List[float]] = {}
        self._global_hits: List[float] = []
        self._last_prune = 0.0

    def _prune(self, now: float) -> None:
        cutoff = now - self.window_seconds
        self._global_hits = [ts for ts in self._global_hits if ts > cutoff]
        stale = []
        for key, stamps in self._hits.items():
            fresh = [ts for ts in stamps if ts > cutoff]
            if fresh:
                self._hits[key] = fresh
            else:
                stale.append(key)
        for key in stale:
            self._hits.pop(key, None)
        if len(self._hits) > self.max_keys:
            overflow = len(self._hits) - self.max_keys
            for key in list(self._hits.keys())[:overflow]:
                self._hits.pop(key, None)
        self._last_prune = now

    def allow(
        self, key: str, max_per_minute: int = 40, now: Optional[float] = None
    ) -> bool:
        current = time.time() if now is None else float(now)
        if current - self._last_prune >= self.window_seconds or len(self._hits) > 200:
            self._prune(current)
        cutoff = current - self.window_seconds
        self._global_hits = [ts for ts in self._global_hits if ts > cutoff]
        if len(self._global_hits) >= self.global_max_per_minute:
            return False
        stamps = [ts for ts in self._hits.get(key, []) if ts > cutoff]
        if len(stamps) >= max(1, int(max_per_minute)):
            self._hits[key] = stamps
            return False
        stamps.append(current)
        self._hits[key] = stamps
        self._global_hits.append(current)
        if len(self._hits) > self.max_keys:
            self._prune(current)
        return True

    def tracked_keys(self) -> int:
        return len(self._hits)
