import os
import json
import time
import logging
from datetime import datetime, timezone
from typing import List, Optional

logger = logging.getLogger(__name__)

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DATA_DIR = os.path.join(BASE_DIR, "data")
os.makedirs(DATA_DIR, exist_ok=True)
USERS_FILE = os.path.join(DATA_DIR, "users.json")
ORDERS_FILE = os.path.join(DATA_DIR, "orders.json")
REFERRAL_FILE = os.path.join(DATA_DIR, "referral.json")
CONFIGS_FILE = os.path.join(DATA_DIR, "configs.json")
STATUS_FILE = os.path.join(DATA_DIR, "status.json")


def _load_dotenv_file(path: str) -> None:
    if not path or not os.path.isfile(path):
        return
    try:
        with open(path, "r", encoding="utf-8") as fh:
            for raw_line in fh:
                line = raw_line.strip()
                if not line or line.startswith("#") or "=" not in line:
                    continue
                key, value = line.split("=", 1)
                key = key.strip()
                if not key:
                    continue
                value = value.strip()
                if len(value) >= 2 and value[0] == value[-1] and value[0] in ("'", '"'):
                    value = value[1:-1]
                os.environ.setdefault(key, value)
    except Exception as exc:
        logger.warning("Failed reading .env file %s: %s", path, exc)


_load_dotenv_file(os.path.join(BASE_DIR, ".env"))
if os.path.abspath(BASE_DIR) != os.path.abspath("/opt/mixgate-bot"):
    _load_dotenv_file("/opt/mixgate-bot/.env")


def _env_str(key: str, default: str = "") -> str:
    val = os.getenv(key)
    if val is None:
        return default
    return val.strip()


def _parse_admin_ids(raw: str) -> List[int]:
    ids: List[int] = []
    seen = set()
    for part in str(raw or "").replace(";", ",").replace(" ", ",").split(","):
        cleaned = part.strip()
        if not cleaned:
            continue
        try:
            uid = int(cleaned)
        except ValueError:
            continue
        if uid > 0 and uid not in seen:
            seen.add(uid)
            ids.append(uid)
    return ids


def _parse_optional_int(raw: str) -> Optional[int]:
    cleaned = str(raw or "").strip()
    if not cleaned:
        return None
    try:
        return int(cleaned)
    except ValueError:
        return None


BOT_TOKEN = _env_str("BOT_TOKEN", "")
ADMIN_IDS: List[int] = _parse_admin_ids(_env_str("ADMIN_IDS", _env_str("ADMIN_ID", "")))
ADMIN_ID = str(ADMIN_IDS[0]) if ADMIN_IDS else ""
ADMIN_ID_INT = ADMIN_IDS[0] if ADMIN_IDS else 0

MIXGATE_URL = _env_str("MIXGATE_URL", "http://127.0.0.1:8080").rstrip("/")
MIXGATE_API_KEY = _env_str("MIXGATE_API_KEY", "")
MIXGATE_CA_CERT = _env_str("MIXGATE_CA_CERT", "")
MIXGATE_CERT_FINGERPRINT = _env_str("MIXGATE_CERT_FINGERPRINT", "")

_raw_lang = _env_str("BOT_LANG", "fa").lower()
BOT_LANG = _raw_lang if _raw_lang in ("fa", "en") else "fa"

BANK_CARD_NUMBER = _env_str("BANK_CARD_NUMBER", "")
BANK_CARD_HOLDER = _env_str("BANK_CARD_HOLDER", "")
BANK_CARD_HOLDER_EN = _env_str("BANK_CARD_HOLDER_EN", "")
BANK_NAME = _env_str("BANK_NAME", "")
BANK_NAME_EN = _env_str("BANK_NAME_EN", "")
SUPPORT_USERNAME = _env_str("SUPPORT_USERNAME", "")

START_REACTION_EMOJI = _env_str("START_REACTION_EMOJI", "⚡")

LOG_BOT_TOKEN = _env_str("LOG_BOT_TOKEN", "")
MIXGATE_LOG_CHANNEL_ID = _parse_optional_int(
    _env_str("MIXGATE_LOG_CHANNEL_ID", _env_str("LOG_CHANNEL_ID", ""))
)
LOG_CHANNEL_ID = MIXGATE_LOG_CHANNEL_ID

GEMINI_API_KEY = _env_str("GEMINI_API_KEY", "")
GEMINI_ENABLED = bool(GEMINI_API_KEY and GEMINI_API_KEY != "Gemini_API_Key")
GEMINI_MODEL = _env_str("GEMINI_MODEL", "gemini-2.5-flash")
GEMINI_TEMPERATURE = 0.7
GEMINI_MAX_TOKENS = 512
GEMINI_DAILY_LIMIT = 3
AUTO_AI_RESPONSE = True


def is_admin_user(user_id) -> bool:
    try:
        uid = int(user_id)
    except (TypeError, ValueError):
        return False
    if uid <= 0:
        return False
    return uid in ADMIN_IDS or (ADMIN_ID_INT > 0 and uid == ADMIN_ID_INT)


def is_mixgate_configured() -> bool:
    return bool(MIXGATE_URL and MIXGATE_API_KEY)


def write_bot_status(
    *,
    running: bool,
    started_at: Optional[str] = None,
    mixgate_connected: bool = False,
    bot_username: str = "",
    last_error: str = "",
) -> None:
    os.makedirs(DATA_DIR, exist_ok=True)
    payload = {
        "running": bool(running),
        "started_at": started_at or datetime.now(timezone.utc).isoformat(),
        "mixgate_connected": bool(mixgate_connected),
        "bot_username": str(bot_username or "").lstrip("@"),
        "last_error": str(last_error or ""),
        "updated_at": datetime.now(timezone.utc).isoformat(),
    }
    tmp_path = STATUS_FILE + ".tmp"
    try:
        with open(tmp_path, "w", encoding="utf-8") as fh:
            json.dump(payload, fh, ensure_ascii=False, indent=2)
        os.replace(tmp_path, STATUS_FILE)
    except Exception as exc:
        logger.warning("Failed to write status.json: %s", exc)


def load_configs_from_json():
    if not os.path.exists(CONFIGS_FILE):
        return {}
    try:
        with open(CONFIGS_FILE, "r", encoding="utf-8") as f:
            return json.load(f)
    except Exception as e:
        logger.error("Error reading configs.json: %s", e)
        return {}


def get_price_settings_text(configs_data: dict, lang: str = "fa") -> str:
    price_settings = configs_data.get("price_settings", {})
    referral_bonus = price_settings.get("referral_bonus", 5000) or 0
    min_charge = price_settings.get("min_charge", 10000) or 0
    max_charge = price_settings.get("max_charge", 5000000) or 0

    if lang == "en":
        return f"""
💰 Pricing:
- Referral Bonus: {referral_bonus:,} Toman
- Minimum Top-up: {min_charge:,} Toman
- Maximum Top-up: {max_charge:,} Toman
"""

    return f"""
💰 قیمت‌ها:
- پاداش معرفی: {referral_bonus:,} تومان
- حداقل شارژ: {min_charge:,} تومان
- حداکثر شارژ: {max_charge:,} تومان
"""


def format_volume_for_prompt(volume_gb, lang: str = "fa") -> str:
    try:
        volume = float(volume_gb)
    except (TypeError, ValueError):
        return f"{volume_gb} GB" if lang == "en" else f"{volume_gb} گیگ"

    if volume == 0:
        return "Unlimited" if lang == "en" else "نامحدود"
    if volume < 1:
        megabytes = int(round(volume * 1024))
        return f"{megabytes} MB" if lang == "en" else f"{megabytes} مگابایت"
    volume_text = str(int(volume)) if volume.is_integer() else f"{volume:g}"
    return f"{volume_text} GB" if lang == "en" else f"{volume_text} گیگابایت"


def get_ready_packages_text(configs_data: dict, lang: str = "fa") -> str:
    ready_packages = configs_data.get("ready_packages", {})
    if not ready_packages.get("enabled", False):
        return "📦 Ready packages are disabled" if lang == "en" else "📦 بسته‌های آماده غیرفعال است"

    categories = ready_packages.get("categories", [])
    if not categories:
        return "📦 No ready packages available" if lang == "en" else "📦 هیچ بسته آماده‌ای موجود نیست"

    text = "📦 Ready Packages:\n" if lang == "en" else "📦 بسته‌های آماده:\n"
    for cat in categories:
        if not cat.get("is_active", True):
            continue
        cat_name = (cat.get("name_en") if lang == "en" else cat.get("name")) or cat.get("name", "") or ""
        cat_icon = cat.get("icon", "📦") or "📦"
        cat_desc = (cat.get("description_en") if lang == "en" else cat.get("description")) or cat.get("description", "") or ""
        try:
            cat_discount = max(0, min(99, int(cat.get("discount_percent") or 0)))
        except (TypeError, ValueError):
            cat_discount = 0

        if cat_discount > 0:
            discount_tag = f" (🏷️ {cat_discount}% off)" if lang == "en" else f" (🏷️ {cat_discount}% تخفیف)"
            text += f"\n{cat_icon} {cat_name}{discount_tag}\n"
        else:
            text += f"\n{cat_icon} {cat_name}\n"

        if cat_desc:
            text += f"   {cat_desc}\n"

        for pkg in cat.get("packages", []):
            if not pkg.get("is_active", True):
                continue
            pkg_volume = pkg.get("volume", 0) or 0
            pkg_days = pkg.get("days", 30) or 30
            pkg_price = pkg.get("price", 0) or 0
            pkg_ip = pkg.get("ip_limit", 0) or 0
            eff_price = (
                max(0, pkg_price - (pkg_price * cat_discount // 100))
                if cat_discount > 0 and pkg_price > 0
                else pkg_price
            )
            volume_display = format_volume_for_prompt(pkg_volume, lang=lang)
            if lang == "en":
                ip_display = "Unlimited" if pkg_ip == 0 else str(pkg_ip)
                if cat_discount > 0 and eff_price != pkg_price:
                    text += f"   • {volume_display} / {pkg_days} days / {eff_price:,} Toman (original {pkg_price:,} Toman, {cat_discount}% off) / {ip_display} IP\n"
                else:
                    text += f"   • {volume_display} / {pkg_days} days / {pkg_price:,} Toman / {ip_display} IP\n"
            else:
                ip_display = "نامحدود" if pkg_ip == 0 else str(pkg_ip)
                if cat_discount > 0 and eff_price != pkg_price:
                    text += f"   • {volume_display} / {pkg_days} روز / {eff_price:,} تومان (قیمت اصلی {pkg_price:,} تومان، {cat_discount}% تخفیف) / {ip_display} IP\n"
                else:
                    text += f"   • {volume_display} / {pkg_days} روز / {pkg_price:,} تومان / {ip_display} IP\n"

    return text


def get_test_service_text(configs_data: dict, lang: str = "fa") -> str:
    test_service = configs_data.get("test_service", {})
    if not test_service.get("enabled", False):
        return "🧪 Free trial is disabled" if lang == "en" else "🧪 تست رایگان غیرفعال است"

    test_volume_mb = test_service.get("volume_mb")
    if test_volume_mb is not None:
        try:
            test_volume = float(test_volume_mb) / 1024
        except (TypeError, ValueError):
            test_volume = test_service.get("volume", 0) or 0
    else:
        test_volume = test_service.get("volume", 0) or 0
    test_days = test_service.get("days", 0) or 0
    max_tests = test_service.get("max_tests", 0) or 0
    ip_limit = test_service.get("ip_limit", 0) or 0
    volume_display = format_volume_for_prompt(test_volume, lang=lang)
    if lang == "en":
        ip_display = "Unlimited" if ip_limit == 0 else str(ip_limit)
        return f"""
🧪 Free Trial:
- Volume: {volume_display}
- Duration: {test_days} days
- Max Tests: {max_tests} times
- IP Limit: {ip_display}
"""
    ip_display = "نامحدود" if ip_limit == 0 else str(ip_limit)
    return f"""
🧪 تست رایگان:
- حجم: {volume_display}
- مدت: {test_days} روز
- حداکثر تست: {max_tests} بار
- محدودیت IP: {ip_display}
"""


def get_shop_status_text(configs_data: dict, lang: str = "fa") -> str:
    shop_status = configs_data.get("shop_status", {})
    if not shop_status:
        return "🛍 Shop is open" if lang == "en" else "🛍 فروشگاه باز است"
    is_open = shop_status.get("is_open", True)
    message = shop_status.get("message", "") or ""
    if is_open:
        return "🛍 Shop is open" if lang == "en" else "🛍 فروشگاه باز است"
    return f"🚫 Shop is closed\n{message}" if lang == "en" else f"🚫 فروشگاه بسته است\n{message}"


def get_force_join_text(configs_data: dict, lang: str = "fa") -> str:
    force_join = configs_data.get("force_join_settings", {})
    if not force_join.get("enabled", False):
        return ""
    channels = force_join.get("channels", [])
    if not channels:
        return ""
    text = "📢 Our Channels:\n" if lang == "en" else "📢 کانال‌های ما:\n"
    for ch in channels:
        ch_name = ch.get("name", "") or ""
        ch_username = ch.get("username", "") or ""
        if ch_username:
            text += f"• {ch_name} - {ch_username}\n"
    return text


def get_bank_card_text(lang: str = "fa") -> str:
    clean_card = "".join(filter(str.isdigit, BANK_CARD_NUMBER))
    card_formatted = " ".join([clean_card[i : i + 4] for i in range(0, len(clean_card), 4)])
    if lang == "en":
        card_holder = BANK_CARD_HOLDER_EN or BANK_CARD_HOLDER
        bank = BANK_NAME_EN or BANK_NAME
        return f"""
💳 Payment Info:
- Card Number: {card_formatted}
- Card Holder: {card_holder}
- Bank: {bank}
"""
    return f"""
💳 اطلاعات پرداخت:
- شماره کارت: {card_formatted}
- به نام: {BANK_CARD_HOLDER}
- بانک: {BANK_NAME}
"""


def get_support_text(lang: str = "fa") -> str:
    return f"\n💬 Support: {SUPPORT_USERNAME}\n" if lang == "en" else f"\n💬 پشتیبانی: {SUPPORT_USERNAME}\n"


_PROMPT_CACHE = {}
_PROMPT_CACHE_TTL = 60.0


def _get_runtime_configs_data() -> dict:
    try:
        import sys
        db_mod = sys.modules.get("database")
        if db_mod is not None:
            pool = getattr(db_mod, "configs_pool", None)
            if isinstance(pool, dict) and pool:
                return pool
    except Exception:
        pass
    return load_configs_from_json()


def generate_dynamic_system_prompt(lang: str = "fa") -> str:
    now_mono = time.monotonic()
    cached = _PROMPT_CACHE.get(lang)
    if cached is not None:
        cached_at, cached_prompt = cached
        if (now_mono - cached_at) < _PROMPT_CACHE_TTL:
            return cached_prompt

    configs_data = _get_runtime_configs_data()
    price_text = get_price_settings_text(configs_data, lang=lang)
    packages_text = get_ready_packages_text(configs_data, lang=lang)
    test_text = get_test_service_text(configs_data, lang=lang)
    shop_text = get_shop_status_text(configs_data, lang=lang)
    support_text = get_support_text(lang=lang)
    ai_sales_enabled = bool((configs_data.get("conversion_settings") or {}).get("ai_consultative_sales", True))

    if lang == "en":
        sales_guidance_en = (
            "\nSales Guidance:\n"
            "- Address buyer concerns clearly (instant automated delivery, step-by-step setup guides for iOS/Android/Windows, and fast support).\n"
            "- If a first-time user seems unsure or asks about quality, encourage trying the Free Trial (if enabled below) or starting with the most suitable entry package to remove hesitation.\n"
            "- When existing users ask about renewal, remind them their subscription link stays unchanged on renewal so they don't need to reconfigure their app.\n"
            if ai_sales_enabled
            else "\n"
        )
        prompt = f"""You are a professional, persuasive, and helpful VPN sales and technical support assistant. Answer in natural, concise, and warm English; rely strictly on the provided data below and the current user's context without inventing facts. The user snapshot is read-only and belongs to this user. Do not claim payment or service delivery unless it actually happened. Recommend volumes only; buttons are created by the bot so do not output button command instructions. Show volumes under 1 GB in megabytes (MB).{sales_guidance_en}
{shop_text}
{price_text}
{packages_text}
{test_text}
{support_text}"""
        _PROMPT_CACHE[lang] = (now_mono, prompt)
        return prompt

    sales_guidance_fa = (
        "\nراهنمای مشاوره فروش:\n"
        "- دغدغه‌های خریدار را با اطمینان برطرف کن (تحویل آنی خودکار پس از پرداخت، راهنمای گام‌به‌گام اندروید/آیفون/ویندوز، و پشتیبانی سریع).\n"
        "- اگر کاربر جدید مردد است یا درباره کیفیت و وصل‌شدن می‌پرسد، در صورت فعال بودن تست رایگان پیشنهاد بده اول رایگان امتحان کند، یا مناسب‌ترین بسته شروع را پیشنهاد کن.\n"
        "- اگر مشتری قبلی درباره تمدید می‌پرسد، یادآوری کن با تمدید، لینک اشتراکش بدون تغییر می‌ماند و نیازی به تنظیم دوباره در برنامه نیست.\n"
        if ai_sales_enabled
        else "\n"
    )
    prompt = f"""دستیار حرفه‌ای، خوش‌برخورد و مشاور فروش و پشتیبانی VPN هستی. فارسی طبیعی، گرم و موجز پاسخ بده؛ فقط از داده‌های زیر و context همین کاربر استفاده کن و چیزی را حدس نزن. snapshot فقط خواندنی و متعلق به همان کاربر است. ادعای پرداخت، تغییر داده یا تحویل کانفیگ نکن مگر واقعاً انجام شده باشد. برای بسته‌ها فقط حجم درخواستی را پیشنهاد بده؛ دکمه را ربات می‌سازد و دستور دکمه در متن ننویس. فاکتور/رسید کارت و پرداخت موجودی از مسیرهای واقعی ربات انجام می‌شوند. حجم کمتر از ۱ گیگ را به مگابایت نمایش بده.{sales_guidance_fa}
{shop_text}
{price_text}
{packages_text}
{test_text}
{support_text}"""
    _PROMPT_CACHE[lang] = (now_mono, prompt)
    return prompt


try:
    GEMINI_SYSTEM_PROMPT = generate_dynamic_system_prompt()
except Exception:
    GEMINI_SYSTEM_PROMPT = (
        "دستیار فروش و پشتیبانی VPN هستی؛ فارسی طبیعی، خلاق و موجز پاسخ بده. "
        "فقط از اطلاعات context استفاده کن، snapshot را فقط خواندنی و متعلق به همان کاربر بدان، "
        "اطلاعات محرمانه را افشا نکن و پرداخت یا تحویل انجام‌نشده را ادعا نکن."
    )


def refresh_gemini_prompt():
    global GEMINI_SYSTEM_PROMPT
    try:
        _PROMPT_CACHE.clear()
        GEMINI_SYSTEM_PROMPT = generate_dynamic_system_prompt()
        return True
    except Exception as e:
        logger.error("Error refreshing GEMINI_SYSTEM_PROMPT: %s", e)
        return False
