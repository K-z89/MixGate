import asyncio
import logging
import time
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional, Tuple, Union

import aiohttp

import config as app_config
from core.state_stores import CONFIG_LINKS_CACHE, USER_INBOUND_SELECTION
from database import READY_PACKAGES, configs_pool
from services.mixgate_api import (
    MixGateAPIError,
    close_mixgate_client,
    get_mixgate_client,
    redact_secrets,
)

logger = logging.getLogger(__name__)

INBOUND_CACHE_TTL = 120.0
INBOUND_CACHE: Dict[str, Any] = {
    "data": [],
    "time": 0.0,
    "loaded": False,
}
INBOUND_LOCK = asyncio.Lock()
panel_semaphore = asyncio.Semaphore(5)

_SHARED_HTTP_SESSION: Optional[aiohttp.ClientSession] = None


async def _ensure_session() -> aiohttp.ClientSession:
    global _SHARED_HTTP_SESSION
    if _SHARED_HTTP_SESSION is None or _SHARED_HTTP_SESSION.closed:
        _SHARED_HTTP_SESSION = aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=10))
    return _SHARED_HTTP_SESSION


async def init_http_session() -> None:
    await _ensure_session()
    try:
        client = get_mixgate_client()
        await client.health_check()
    except Exception as exc:
        logger.warning("Initial MixGate health check failed: %s", redact_secrets(str(exc)))


async def close_http_session() -> None:
    global _SHARED_HTTP_SESSION, INBOUND_CACHE
    await close_mixgate_client()
    if _SHARED_HTTP_SESSION is not None and not _SHARED_HTTP_SESSION.closed:
        await _SHARED_HTTP_SESSION.close()
    _SHARED_HTTP_SESSION = None
    INBOUND_CACHE = {"data": [], "time": 0.0, "loaded": False}


def invalidate_panel_caches() -> None:
    INBOUND_CACHE["data"] = []
    INBOUND_CACHE["time"] = 0.0
    INBOUND_CACHE["loaded"] = False


def invalidate_client_links_cache(identifier: Optional[str] = None) -> None:
    if identifier is None:
        CONFIG_LINKS_CACHE.clear()
        return
    CONFIG_LINKS_CACHE.pop(str(identifier), None)


def reset_panel_rate_limits() -> None:
    invalidate_panel_caches()


def _normalize_inbound(raw: Dict[str, Any]) -> Dict[str, Any]:
    inb_id = int(raw.get("id") or 0)
    remark = str(raw.get("remark") or raw.get("tag") or f"Inbound #{inb_id}")
    port = int(raw.get("port") or raw.get("listen_port") or 0)
    enabled = bool(raw.get("enabled", True))
    return {
        "id": inb_id,
        "tag": str(raw.get("tag") or remark),
        "remark": remark,
        "protocol": str(raw.get("protocol") or ""),
        "engine": str(raw.get("engine") or ""),
        "node_id": int(raw.get("node_id") or 0),
        "node_name": str(raw.get("node_name") or ""),
        "port": port,
        "listen_port": port,
        "enable": enabled,
        "enabled": enabled,
        "total_bytes": int(raw.get("total_bytes") or 0),
        "used_bytes": int(raw.get("used_bytes") or 0),
        "expiry_time": int(raw.get("expiry_time") or 0),
        "client_count": int(raw.get("client_count") or raw.get("active_clients") or 0),
    }


async def panel_get_inbounds(force_refresh: bool = False) -> List[Dict[str, Any]]:
    now = time.monotonic()
    if (
        not force_refresh
        and INBOUND_CACHE["loaded"]
        and (now - INBOUND_CACHE["time"]) < INBOUND_CACHE_TTL
    ):
        return list(INBOUND_CACHE["data"])

    async with INBOUND_LOCK:
        now = time.monotonic()
        if (
            not force_refresh
            and INBOUND_CACHE["loaded"]
            and (now - INBOUND_CACHE["time"]) < INBOUND_CACHE_TTL
        ):
            return list(INBOUND_CACHE["data"])
        try:
            raw_list = await get_mixgate_client().list_inbounds()
            normalized = [_normalize_inbound(item) for item in raw_list if isinstance(item, dict)]
            INBOUND_CACHE["data"] = normalized
            INBOUND_CACHE["time"] = time.monotonic()
            INBOUND_CACHE["loaded"] = True
            return list(normalized)
        except Exception as exc:
            logger.error("Failed to fetch MixGate inbounds: %s", redact_secrets(str(exc)))
            return list(INBOUND_CACHE["data"]) if INBOUND_CACHE["loaded"] else []


async def panel_get_groups() -> List[Dict[str, Any]]:
    try:
        return await get_mixgate_client().list_groups()
    except Exception as exc:
        logger.error("Failed to fetch MixGate groups: %s", redact_secrets(str(exc)))
        return []


def normalize_inbound_ids(value: Any) -> List[int]:
    if value is None:
        return []
    if isinstance(value, int):
        return [value] if value > 0 else []
    if isinstance(value, str):
        out: List[int] = []
        for part in value.split(","):
            part = part.strip()
            if part.isdigit() and int(part) > 0:
                out.append(int(part))
        return out
    if isinstance(value, (list, tuple, set)):
        out = []
        seen = set()
        for item in value:
            try:
                iid = int(item)
            except (TypeError, ValueError):
                continue
            if iid > 0 and iid not in seen:
                seen.add(iid)
                out.append(iid)
        return out
    return []


def filter_valid_inbounds(inbounds: List[Dict[str, Any]], include_disabled: bool = False) -> List[Dict[str, Any]]:
    out = []
    for inb in inbounds or []:
        if not isinstance(inb, dict):
            continue
        if not include_disabled and not bool(inb.get("enabled", inb.get("enable", True))):
            continue
        out.append(inb)
    return out


def get_inbound_display_names(inbound_ids: List[int], inbounds: Optional[List[Dict[str, Any]]] = None) -> List[str]:
    source = inbounds if inbounds is not None else INBOUND_CACHE.get("data", [])
    by_id = {int(i.get("id") or 0): i for i in source if isinstance(i, dict)}
    names = []
    for iid in normalize_inbound_ids(inbound_ids):
        item = by_id.get(iid)
        if item:
            node_name = item.get("node_name") or ""
            label = item.get("remark") or item.get("tag") or f"#{iid}"
            names.append(f"{label} ({node_name})" if node_name else label)
        else:
            names.append(f"#{iid}")
    return names


def get_user_inbound(user_id: Union[int, str]) -> List[int]:
    sel = USER_INBOUND_SELECTION.get(str(user_id))
    if sel:
        return normalize_inbound_ids(sel)
    defaults = configs_pool.get("default_inbounds") or configs_pool.get("default_inbound_ids") or []
    return normalize_inbound_ids(defaults)


def resolve_order_inbounds(order: dict, user_id: Optional[Union[int, str]] = None) -> List[int]:
    if isinstance(order, dict):
        for key in ("inbound_ids", "inbounds", "inbound_id"):
            ids = normalize_inbound_ids(order.get(key))
            if ids:
                return ids
        cat_id = order.get("category_id")
        if cat_id:
            for cat in READY_PACKAGES.get("categories", []):
                if cat.get("id") == cat_id:
                    ids = normalize_inbound_ids(cat.get("inbound_ids") or cat.get("inbounds"))
                    if ids:
                        return ids
    if user_id is not None:
        uid_inbs = get_user_inbound(user_id)
        if uid_inbs:
            return uid_inbs
    defaults = configs_pool.get("default_inbounds") or configs_pool.get("default_inbound_ids") or []
    return normalize_inbound_ids(defaults)


def get_order_client_email(order: dict) -> str:
    if not isinstance(order, dict):
        return ""
    for key in ("client_email", "email", "client_name", "config_name"):
        val = str(order.get(key) or "").strip()
        if val:
            return val
    return ""


def get_order_client_id(order: dict) -> Optional[int]:
    if not isinstance(order, dict):
        return None
    raw = order.get("mixgate_client_id") or order.get("client_id")
    try:
        cid = int(raw)
        return cid if cid > 0 else None
    except (TypeError, ValueError):
        return None


def get_order_admin_ip_cap(order: dict) -> int:
    if not isinstance(order, dict):
        return 0
    try:
        return max(0, int(order.get("ip_limit") or order.get("max_devices") or 0))
    except (TypeError, ValueError):
        return 0


def get_order_admin_hwid_cap(order: dict) -> int:
    return get_order_admin_ip_cap(order)


def match_order_category_by_inbounds(inbound_ids: List[int]) -> Optional[dict]:
    wanted = set(normalize_inbound_ids(inbound_ids))
    if not wanted:
        return None
    for cat in READY_PACKAGES.get("categories", []):
        cat_ids = set(normalize_inbound_ids(cat.get("inbound_ids") or cat.get("inbounds")))
        if cat_ids and cat_ids == wanted:
            return cat
    return None


def extract_email_from_sub_link(sub_link: str) -> Optional[str]:
    return None


def build_sub_link_from_client(client: dict) -> str:
    if isinstance(client, dict):
        return str(client.get("sub_url") or client.get("sub_link") or "")
    return ""


async def _resolve_client_record(identifier: Union[int, str, dict]) -> Optional[Dict[str, Any]]:
    client = get_mixgate_client()
    if isinstance(identifier, dict):
        cid = get_order_client_id(identifier)
        if cid:
            rec = await client.get_client(cid)
            if rec:
                return rec
        name = get_order_client_email(identifier)
        if name:
            return await client.get_client_by_name(name)
        return None
    if isinstance(identifier, int) or (isinstance(identifier, str) and identifier.isdigit()):
        rec = await client.get_client(int(identifier))
        if rec:
            return rec
    return await client.get_client_by_name(str(identifier))


async def panel_create_client(
    email: str,
    volume_gb: float = 0,
    days: int = 30,
    inbound_ids: Optional[List[int]] = None,
    ip_limit: int = 1,
    on_hold: bool = False,
    group_id: Optional[int] = None,
    note: str = "",
) -> Tuple[bool, Dict[str, Any]]:
    ids = normalize_inbound_ids(inbound_ids)
    if not ids:
        available = filter_valid_inbounds(await panel_get_inbounds())
        if available:
            ids = [int(available[0]["id"])]
    if not ids:
        return False, {"error": "No enabled MixGate inbound available"}

    traffic_bytes = int(round(float(volume_gb or 0) * (1024 ** 3))) if float(volume_gb or 0) > 0 else 0
    expiry_iso = ""
    on_hold_sec = 0
    if int(days or 0) > 0:
        if on_hold:
            on_hold_sec = int(days) * 86400
        else:
            expiry_iso = (datetime.now(timezone.utc) + timedelta(days=int(days))).strftime("%Y-%m-%dT%H:%M:%SZ")

    try:
        mg = get_mixgate_client()
        created = await mg.create_client(
            name=email,
            inbound_id=ids[0],
            inbound_ids=ids,
            traffic_limit_bytes=traffic_bytes,
            expiry_time=expiry_iso,
            on_hold=bool(on_hold),
            on_hold_duration_sec=on_hold_sec,
            max_devices=max(1, int(ip_limit or 1)),
            enabled=True,
            group_id=group_id,
            note=note,
        )
        cid = int(created.get("id") or 0)
        export = await mg.get_client_export(cid) if cid > 0 else {}
        return True, {
            "client_id": cid,
            "mixgate_client_id": cid,
            "email": created.get("name") or email,
            "name": created.get("name") or email,
            "sub_token": created.get("sub_token") or "",
            "sub_url": export.get("sub_url") or created.get("sub_url") or "",
            "sub_link": export.get("sub_url") or created.get("sub_url") or "",
            "share_uris": export.get("share_uris") or [],
            "links": export.get("share_uris") or [],
            "wg_conf": export.get("wg_conf") or "",
            "conf_files": export.get("conf_files") or [],
            "protocol": export.get("protocol") or created.get("protocol") or "",
            "inbound_ids": created.get("inbound_ids") or ids,
            "client": created,
        }
    except Exception as exc:
        safe = redact_secrets(str(exc))
        logger.error("MixGate create_client failed: %s", safe)
        return False, {"error": safe}


async def panel_get_client_info(identifier: Union[int, str, dict]) -> Optional[Dict[str, Any]]:
    try:
        return await _resolve_client_record(identifier)
    except Exception as exc:
        logger.warning("MixGate get_client_info failed: %s", redact_secrets(str(exc)))
        return None


async def panel_get_client_traffic(identifier: Union[int, str, dict]) -> Optional[Dict[str, Any]]:
    rec = await panel_get_client_info(identifier)
    if not rec:
        return None
    total = int(rec.get("traffic_limit_bytes") or 0)
    used = int(rec.get("traffic_used_bytes") or 0)
    up = int(rec.get("upload_bytes") or 0)
    down = int(rec.get("download_bytes") or (used - up if used >= up else used))
    expiry_ms = 0
    raw_exp = rec.get("expiry_time")
    if raw_exp:
        try:
            dt = datetime.fromisoformat(str(raw_exp).replace("Z", "+00:00"))
            expiry_ms = int(dt.timestamp() * 1000)
        except Exception:
            expiry_ms = 0
    return {
        "client_id": int(rec.get("id") or 0),
        "email": rec.get("name") or "",
        "up": up,
        "down": down,
        "used": used,
        "total": total,
        "remaining": int(rec.get("remaining_bytes") if rec.get("remaining_bytes") is not None else max(0, total - used)),
        "expiryTime": expiry_ms,
        "expiry_time": raw_exp,
        "remaining_days": int(rec.get("remaining_days") or 0),
        "enable": bool(rec.get("enabled", True)),
        "enabled": bool(rec.get("enabled", True)),
        "status": rec.get("status") or "active",
        "online": bool(rec.get("online", False)),
        "online_device_count": int(rec.get("online_device_count") or 0),
        "online_ips": rec.get("online_ips") or [],
        "sub_url": rec.get("sub_url") or "",
    }


async def panel_get_client_export(identifier: Union[int, str, dict]) -> Dict[str, Any]:
    rec = await panel_get_client_info(identifier)
    if not rec or not rec.get("id"):
        return {}
    try:
        return await get_mixgate_client().get_client_export(int(rec["id"]))
    except Exception as exc:
        logger.warning("MixGate get_client_export failed: %s", redact_secrets(str(exc)))
        return {}


async def panel_get_client_links(identifier: Union[int, str, dict]) -> Tuple[List[str], str, str]:
    export = await panel_get_client_export(identifier)
    if not export:
        return [], "", ""
    return (
        list(export.get("share_uris") or []),
        str(export.get("sub_url") or ""),
        str(export.get("wg_conf") or ""),
    )


async def panel_renew_client(
    identifier: Union[int, str, dict],
    *,
    add_gb: float = 0,
    add_days: int = 0,
    reset_traffic: bool = False,
) -> Tuple[bool, Dict[str, Any]]:
    rec = await panel_get_client_info(identifier)
    if not rec or not rec.get("id"):
        return False, {"error": "Client not found in MixGate"}
    add_bytes = int(round(float(add_gb or 0) * (1024 ** 3))) if float(add_gb or 0) > 0 else 0
    try:
        updated = await get_mixgate_client().renew_client(
            int(rec["id"]),
            add_traffic_bytes=add_bytes,
            add_days=max(0, int(add_days or 0)),
            reset_traffic=bool(reset_traffic),
            enabled=True,
        )
        return True, updated
    except Exception as exc:
        safe = redact_secrets(str(exc))
        logger.error("MixGate renew_client failed: %s", safe)
        return False, {"error": safe}


async def panel_set_client_enabled(identifier: Union[int, str, dict], enabled: bool) -> bool:
    rec = await panel_get_client_info(identifier)
    if not rec or not rec.get("id"):
        return False
    try:
        await get_mixgate_client().set_client_enabled(int(rec["id"]), bool(enabled))
        return True
    except Exception as exc:
        logger.error("MixGate set_client_enabled failed: %s", redact_secrets(str(exc)))
        return False


async def panel_reset_client_traffic(identifier: Union[int, str, dict]) -> bool:
    rec = await panel_get_client_info(identifier)
    if not rec or not rec.get("id"):
        return False
    try:
        return await get_mixgate_client().reset_client_traffic(int(rec["id"]))
    except Exception as exc:
        logger.error("MixGate reset_client_traffic failed: %s", redact_secrets(str(exc)))
        return False


async def panel_delete_client(identifier: Union[int, str, dict]) -> bool:
    rec = await panel_get_client_info(identifier)
    if not rec or not rec.get("id"):
        return True
    try:
        return await get_mixgate_client().delete_client(int(rec["id"]))
    except Exception as exc:
        logger.error("MixGate delete_client failed: %s", redact_secrets(str(exc)))
        return False


async def panel_get_client_online_status(identifier: Union[int, str, dict]) -> Dict[str, Any]:
    rec = await panel_get_client_info(identifier)
    if not rec:
        return {"online": False, "online_device_count": 0, "online_ips": [], "last_online_at": None}
    return {
        "online": bool(rec.get("online", False)),
        "online_device_count": int(rec.get("online_device_count") or 0),
        "online_ips": rec.get("online_ips") or [],
        "last_online_at": rec.get("last_online_at"),
    }


async def test_panel_connection() -> Tuple[bool, str, Dict[str, Any]]:
    started = time.monotonic()
    try:
        mg = get_mixgate_client()
        info = await mg.health_check()
        inbounds = await mg.list_inbounds()
        latency_ms = int((time.monotonic() - started) * 1000)
        return True, "Connected to MixGate", {
            "version": info.get("version") or "",
            "total_users": info.get("total_users", 0),
            "online_users": info.get("online_users", 0),
            "nodes_online": info.get("nodes_online", 0),
            "nodes_total": info.get("nodes_total", 0),
            "inbounds_count": len(inbounds),
            "latency_ms": latency_ms,
        }
    except MixGateAPIError as exc:
        return False, redact_secrets(str(exc)), {"status": exc.status, "code": exc.code}
    except Exception as exc:
        return False, redact_secrets(str(exc)), {}


async def get_panel_status() -> Dict[str, Any]:
    ok, msg, details = await test_panel_connection()
    return {"connected": ok, "message": msg, **details}


async def panel_update_client_fields(
    identifier: Union[int, str, dict],
    *,
    traffic_limit_bytes: Optional[int] = None,
    expiry_time: Optional[str] = None,
    max_devices: Optional[int] = None,
    enabled: Optional[bool] = None,
    on_hold: Optional[bool] = None,
    on_hold_duration_sec: Optional[int] = None,
    **extra: Any,
) -> Tuple[bool, Dict[str, Any]]:
    rec = await panel_get_client_info(identifier)
    if not rec or not rec.get("id"):
        return False, {"error": "Client not found in MixGate"}
    fields: Dict[str, Any] = {}
    if traffic_limit_bytes is not None:
        fields["traffic_limit_bytes"] = int(traffic_limit_bytes)
    if expiry_time is not None:
        fields["expiry_time"] = expiry_time
    if max_devices is not None:
        fields["max_devices"] = int(max_devices)
    if enabled is not None:
        fields["enabled"] = bool(enabled)
    if on_hold is not None:
        fields["on_hold"] = bool(on_hold)
    if on_hold_duration_sec is not None:
        fields["on_hold_duration_sec"] = int(on_hold_duration_sec)
    try:
        updated = await get_mixgate_client().update_client(int(rec["id"]), **fields)
        return True, updated
    except Exception as exc:
        return False, {"error": redact_secrets(str(exc))}


async def get_client_inbounds(identifier: Union[int, str, dict]) -> List[int]:
    rec = await panel_get_client_info(identifier)
    if not rec:
        return []
    ids = normalize_inbound_ids(rec.get("inbound_ids"))
    if ids:
        return ids
    return normalize_inbound_ids(rec.get("inbound_id"))


async def panel_attach_inbounds(identifier: Union[int, str, dict], inbound_ids: List[int]) -> bool:
    return False


async def panel_detach_inbounds(identifier: Union[int, str, dict], inbound_ids: List[int]) -> bool:
    return False


async def panel_get_client_ips(identifier: Union[int, str, dict]) -> List[str]:
    status = await panel_get_client_online_status(identifier)
    return list(status.get("online_ips") or [])


async def panel_clear_client_ips(identifier: Union[int, str, dict]) -> bool:
    return True


async def panel_get_client_hwids(identifier: Union[int, str, dict]) -> List[str]:
    return []


async def panel_delete_client_hwid(identifier: Union[int, str, dict], hwid: str) -> bool:
    return True


async def panel_clear_client_hwids(identifier: Union[int, str, dict]) -> bool:
    return True


async def find_email_by_sub_id(sub_id: str) -> Optional[str]:
    return None


def get_sub_base_url() -> str:
    return app_config.MIXGATE_URL


async def ensure_sub_base_url() -> str:
    return app_config.MIXGATE_URL


async def panel_get_online_clients() -> List[str]:
    try:
        res = await get_mixgate_client().list_clients(status="online", limit=1000)
        clients = res.get("clients") if isinstance(res, dict) else []
        return [str(c.get("name") or "") for c in clients if isinstance(c, dict) and c.get("name")]
    except Exception:
        return []


async def panel_get_last_online_map() -> Dict[str, Any]:
    return {}

