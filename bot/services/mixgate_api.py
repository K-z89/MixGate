import asyncio
import logging
import os
import re
import ssl
from typing import Any, Dict, List, Optional, Union
from urllib.parse import quote, urlparse

import aiohttp
from aiohttp import ClientTimeout

import config as app_config

logger = logging.getLogger(__name__)

_LOOPBACK_HOSTS = {"127.0.0.1", "localhost", "::1"}
_SECRET_RE = re.compile(
    r"(mgapi_[A-Za-z0-9_\-]+|Bearer\s+[A-Za-z0-9_\-\.]+|AIza[0-9A-Za-z_\-]{20,}|"
    r"sk-[0-9A-Za-z_\-]{20,}|whsec_[0-9A-Za-z_\-]{8,}|"
    r"(?:api[_-]?key|access[_-]?token|password|secret|x-api-key)[\"']?\s*[:=]\s*[\"']?[^\s\"',;&}]+)",
    re.IGNORECASE,
)


class MixGateAPIError(Exception):
    def __init__(self, message: str, status: int = 0, code: str = ""):
        super().__init__(message)
        self.status = status
        self.code = code


class MixGateSecurityError(MixGateAPIError):
    pass


def redact_secrets(text: str, extra_secrets: Optional[List[str]] = None) -> str:
    cleaned = str(text or "")
    for secret in (extra_secrets or []):
        if secret and len(secret) >= 6:
            cleaned = cleaned.replace(secret, "[REDACTED]")
    api_key = getattr(app_config, "MIXGATE_API_KEY", "")
    if api_key and len(api_key) >= 6:
        cleaned = cleaned.replace(api_key, "[REDACTED]")
    cleaned = _SECRET_RE.sub("[REDACTED]", cleaned)
    return cleaned


def _parse_sha256_fingerprint(raw: str) -> bytes:
    cleaned = re.sub(r"[^0-9a-fA-F]", "", str(raw or ""))
    if len(cleaned) != 64:
        raise MixGateSecurityError("MIXGATE_CERT_FINGERPRINT must be a 64-char SHA-256 hex digest")
    return bytes.fromhex(cleaned)


def _validate_base_url(base_url: str) -> str:
    cleaned = str(base_url or "").strip().rstrip("/")
    if not cleaned:
        raise MixGateSecurityError("MIXGATE_URL is required")
    parsed = urlparse(cleaned)
    scheme = (parsed.scheme or "").lower()
    host = (parsed.hostname or "").lower()
    if scheme not in ("http", "https"):
        raise MixGateSecurityError("MIXGATE_URL must use https:// (or http:// for loopback only)")
    if not host:
        raise MixGateSecurityError("MIXGATE_URL must include a hostname")
    if scheme == "http" and host not in _LOOPBACK_HOSTS:
        raise MixGateSecurityError(
            "Plain HTTP is only permitted for loopback (127.0.0.1 / localhost); use HTTPS for remote hosts"
        )
    return cleaned


def _build_ssl_param(
    base_url: str,
    ca_cert: str = "",
    cert_fingerprint: str = "",
) -> Union[ssl.SSLContext, aiohttp.Fingerprint, bool]:
    parsed = urlparse(base_url)
    if (parsed.scheme or "").lower() == "http":
        return True

    fp = str(cert_fingerprint or "").strip()
    if fp:
        return aiohttp.Fingerprint(_parse_sha256_fingerprint(fp))

    ca_path = str(ca_cert or "").strip()
    if ca_path:
        if not os.path.isfile(ca_path):
            raise MixGateSecurityError(f"MIXGATE_CA_CERT file not found: {ca_path}")
        return ssl.create_default_context(cafile=ca_path)

    return ssl.create_default_context()


class MixGateClient:
    def __init__(
        self,
        base_url: Optional[str] = None,
        api_key: Optional[str] = None,
        ca_cert: Optional[str] = None,
        cert_fingerprint: Optional[str] = None,
        timeout_sec: float = 12.0,
        max_retries: int = 3,
        backoff_base: float = 0.25,
    ):
        raw_url = app_config.MIXGATE_URL if base_url is None else base_url
        self.base_url = _validate_base_url(raw_url)
        self.api_key = str(app_config.MIXGATE_API_KEY if api_key is None else api_key).strip()
        self.ca_cert = str(app_config.MIXGATE_CA_CERT if ca_cert is None else ca_cert).strip()
        self.cert_fingerprint = str(
            app_config.MIXGATE_CERT_FINGERPRINT if cert_fingerprint is None else cert_fingerprint
        ).strip()
        self.timeout = ClientTimeout(total=timeout_sec, connect=min(5.0, timeout_sec))
        self.max_retries = max(1, int(max_retries))
        self.backoff_base = max(0.05, float(backoff_base))
        self._ssl_param = _build_ssl_param(self.base_url, self.ca_cert, self.cert_fingerprint)
        self._session: Optional[aiohttp.ClientSession] = None

    def _headers(self) -> Dict[str, str]:
        headers = {
            "Accept": "application/json",
            "Content-Type": "application/json",
        }
        if self.api_key:
            headers["X-API-Key"] = self.api_key
        return headers

    async def _ensure_session(self) -> aiohttp.ClientSession:
        if self._session is None or self._session.closed:
            connector = aiohttp.TCPConnector(limit=30, limit_per_host=15)
            self._session = aiohttp.ClientSession(connector=connector, timeout=self.timeout)
        return self._session

    async def close(self) -> None:
        if self._session is not None and not self._session.closed:
            await self._session.close()
        self._session = None

    async def _request(
        self,
        method: str,
        path: str,
        *,
        params: Optional[Dict[str, Any]] = None,
        json_body: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        if not self.api_key:
            raise MixGateAPIError("MIXGATE_API_KEY is not configured", status=401, code="missing_api_key")

        url = f"{self.base_url}{path}"
        last_err: Optional[Exception] = None

        for attempt in range(self.max_retries):
            try:
                session = await self._ensure_session()
                async with session.request(
                    method,
                    url,
                    params=params,
                    json=json_body,
                    headers=self._headers(),
                    ssl=self._ssl_param,
                ) as resp:
                    text = await resp.text()
                    data: Dict[str, Any] = {}
                    if text:
                        try:
                            parsed = await resp.json(content_type=None)
                            if isinstance(parsed, dict):
                                data = parsed
                        except Exception:
                            data = {}

                    if 200 <= resp.status < 300:
                        return data

                    err_msg = redact_secrets(
                        str(data.get("error") or f"MixGate API returned HTTP {resp.status}"),
                        [self.api_key],
                    )
                    err_code = str(data.get("code") or "")

                    if resp.status in (429, 502, 503, 504) and attempt + 1 < self.max_retries:
                        delay = min(2.5, self.backoff_base * (2 ** attempt))
                        await asyncio.sleep(delay)
                        continue

                    raise MixGateAPIError(err_msg, status=resp.status, code=err_code)

            except (aiohttp.ClientSSLError, aiohttp.ServerFingerprintMismatch, ssl.SSLError) as exc:
                safe_msg = redact_secrets(f"TLS verification failed: {exc}", [self.api_key])
                logger.error("MixGate TLS error on %s %s: %s", method, path, safe_msg)
                raise MixGateSecurityError(safe_msg, status=0, code="tls_error") from None
            except MixGateAPIError:
                raise
            except (aiohttp.ClientError, asyncio.TimeoutError, OSError) as exc:
                last_err = exc
                if attempt + 1 < self.max_retries:
                    delay = min(2.5, self.backoff_base * (2 ** attempt))
                    await asyncio.sleep(delay)
                    continue
                safe_msg = redact_secrets(f"MixGate connection failed: {exc}", [self.api_key])
                logger.warning("MixGate request failed on %s %s: %s", method, path, safe_msg)
                raise MixGateAPIError(safe_msg, status=0, code="connection_error") from None

        safe_msg = redact_secrets(f"MixGate request failed: {last_err}", [self.api_key])
        raise MixGateAPIError(safe_msg, status=0, code="connection_error")

    async def health_check(self) -> Dict[str, Any]:
        return await self._request("GET", "/api/v1/info")

    async def get_stats(self) -> Dict[str, Any]:
        return await self._request("GET", "/api/v1/info")

    async def list_inbounds(self, enabled_only: bool = False) -> List[Dict[str, Any]]:
        params = {"enabled": "true"} if enabled_only else None
        data = await self._request("GET", "/api/v1/inbounds", params=params)
        inbounds = data.get("inbounds")
        return inbounds if isinstance(inbounds, list) else []

    async def list_groups(self) -> List[Dict[str, Any]]:
        data = await self._request("GET", "/api/v1/groups")
        groups = data.get("groups")
        return groups if isinstance(groups, list) else []

    async def list_nodes(self) -> List[Dict[str, Any]]:
        data = await self._request("GET", "/api/v1/nodes")
        out: List[Dict[str, Any]] = []
        for key in ("node_mix", "mixel", "nodes"):
            items = data.get(key)
            if isinstance(items, list):
                out.extend(item for item in items if isinstance(item, dict))
        return out

    async def list_clients(
        self,
        *,
        search: str = "",
        status: str = "",
        node_id: Optional[int] = None,
        inbound_id: Optional[int] = None,
        limit: int = 100,
        offset: int = 0,
    ) -> Dict[str, Any]:
        params: Dict[str, Any] = {"limit": limit, "offset": offset}
        if search:
            params["search"] = search
        if status:
            params["status"] = status
        if node_id is not None:
            params["node_id"] = int(node_id)
        if inbound_id is not None:
            params["inbound_id"] = int(inbound_id)
        return await self._request("GET", "/api/v1/clients", params=params)

    async def create_client(
        self,
        *,
        name: str,
        inbound_id: Optional[int] = None,
        inbound_ids: Optional[List[int]] = None,
        traffic_limit_bytes: int = 0,
        expiry_time: str = "",
        on_hold: bool = False,
        on_hold_duration_sec: int = 0,
        max_devices: int = 1,
        enabled: bool = True,
        group_id: Optional[int] = None,
        note: str = "",
    ) -> Dict[str, Any]:
        body: Dict[str, Any] = {
            "name": str(name).strip(),
            "traffic_limit_bytes": max(0, int(traffic_limit_bytes)),
            "on_hold": bool(on_hold),
            "on_hold_duration_sec": max(0, int(on_hold_duration_sec)),
            "max_devices": max(1, int(max_devices)),
            "enabled": bool(enabled),
        }
        if inbound_id is not None and int(inbound_id) > 0:
            body["inbound_id"] = int(inbound_id)
        if inbound_ids:
            clean_ids = [int(x) for x in inbound_ids if int(x) > 0]
            if clean_ids:
                body["inbound_ids"] = clean_ids
                body.setdefault("inbound_id", clean_ids[0])
        if expiry_time:
            body["expiry_time"] = expiry_time
        if group_id is not None and int(group_id) > 0:
            body["group_id"] = int(group_id)
        if note:
            body["note"] = str(note).strip()
        data = await self._request("POST", "/api/v1/clients", json_body=body)
        return data.get("client") if isinstance(data.get("client"), dict) else data

    async def get_client(self, client_id: int) -> Optional[Dict[str, Any]]:
        try:
            data = await self._request("GET", f"/api/v1/clients/{int(client_id)}")
            return data.get("client") if isinstance(data.get("client"), dict) else data
        except MixGateAPIError as exc:
            if exc.status == 404:
                return None
            raise

    async def get_client_by_name(self, name: str) -> Optional[Dict[str, Any]]:
        encoded = quote(str(name or "").strip(), safe="")
        if not encoded:
            return None
        try:
            data = await self._request("GET", f"/api/v1/clients/by-name/{encoded}")
            return data.get("client") if isinstance(data.get("client"), dict) else data
        except MixGateAPIError as exc:
            if exc.status == 404:
                return None
            raise

    async def update_client(self, client_id: int, **fields: Any) -> Dict[str, Any]:
        payload = {k: v for k, v in fields.items() if v is not None}
        data = await self._request("PATCH", f"/api/v1/clients/{int(client_id)}", json_body=payload)
        return data.get("client") if isinstance(data.get("client"), dict) else data

    async def renew_client(
        self,
        client_id: int,
        *,
        add_traffic_bytes: int = 0,
        add_days: int = 0,
        reset_traffic: bool = False,
        traffic_limit_bytes: Optional[int] = None,
        expiry_time: Optional[str] = None,
        enabled: Optional[bool] = None,
    ) -> Dict[str, Any]:
        body: Dict[str, Any] = {
            "add_traffic_bytes": max(0, int(add_traffic_bytes)),
            "add_days": max(0, int(add_days)),
            "reset_traffic": bool(reset_traffic),
        }
        if traffic_limit_bytes is not None:
            body["traffic_limit_bytes"] = max(0, int(traffic_limit_bytes))
        if expiry_time is not None:
            body["expiry_time"] = expiry_time
        if enabled is not None:
            body["enabled"] = bool(enabled)
        data = await self._request("POST", f"/api/v1/clients/{int(client_id)}/renew", json_body=body)
        return data.get("client") if isinstance(data.get("client"), dict) else data

    async def set_client_enabled(self, client_id: int, enabled: bool) -> Dict[str, Any]:
        return await self.update_client(client_id, enabled=bool(enabled))

    async def reset_client_traffic(self, client_id: int) -> bool:
        await self._request("POST", f"/api/v1/clients/{int(client_id)}/reset-traffic")
        return True

    async def delete_client(self, client_id: int) -> bool:
        try:
            await self._request("DELETE", f"/api/v1/clients/{int(client_id)}")
            return True
        except MixGateAPIError as exc:
            if exc.status == 404:
                return True
            raise

    async def get_client_export(self, client_id: int) -> Dict[str, Any]:
        data = await self._request("GET", f"/api/v1/clients/{int(client_id)}/export")
        conf_files = data.get("conf_files") if isinstance(data.get("conf_files"), list) else []
        wg_conf = str(data.get("wg_conf") or "")
        if not wg_conf:
            for item in conf_files:
                if isinstance(item, dict) and str(item.get("filename", "")).lower().endswith(".conf"):
                    wg_conf = str(item.get("content") or "")
                    if wg_conf:
                        break
        share_uris = data.get("share_uris") or data.get("share_links") or []
        if not isinstance(share_uris, list):
            share_uris = []
        return {
            "client_id": data.get("client_id", client_id),
            "protocol": str(data.get("protocol") or ""),
            "sub_url": str(data.get("sub_url") or ""),
            "sub_page_url": str(data.get("sub_page_url") or ""),
            "share_uris": [str(u) for u in share_uris if u],
            "share_links": [str(u) for u in share_uris if u],
            "conf_files": conf_files,
            "wg_conf": wg_conf,
            "primary_uri": str(data.get("primary_uri") or ""),
            "qr_payloads": data.get("qr_payloads") if isinstance(data.get("qr_payloads"), list) else [],
        }


_DEFAULT_CLIENT: Optional[MixGateClient] = None


def get_mixgate_client() -> MixGateClient:
    global _DEFAULT_CLIENT
    if _DEFAULT_CLIENT is None:
        _DEFAULT_CLIENT = MixGateClient()
    return _DEFAULT_CLIENT


async def close_mixgate_client() -> None:
    global _DEFAULT_CLIENT
    if _DEFAULT_CLIENT is not None:
        await _DEFAULT_CLIENT.close()
        _DEFAULT_CLIENT = None
