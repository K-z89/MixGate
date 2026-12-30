import asyncio
import copy
import importlib
import os
import sys
import unittest
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

BOT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if BOT_DIR not in sys.path:
    sys.path.insert(0, BOT_DIR)

# user_manager must be imported before routers to avoid the package's
# existing circular-import order issue in a bare test process.
import user_manager
import database
from strings import t

orders_mod = importlib.import_module("routers.orders")
payments_mod = importlib.import_module("routers.payments")
configs_mod = importlib.import_module("routers.configs_view")
admin_orders_mod = importlib.import_module("routers.admin_orders")
conversion_mod = importlib.import_module("services.conversion_engine")


OWNER_ID = 101
ATTACKER_ID = 202


class FakeMessage:
    def __init__(self):
        self.chat = SimpleNamespace(id=9001)
        self.caption = "receipt"
        self.delete = AsyncMock()
        self.edit_text = AsyncMock()
        self.edit_caption = AsyncMock()
        self.answer = AsyncMock(return_value=SimpleNamespace(message_id=7001))
        self.answer_sticker = AsyncMock()


class FakeBot:
    def __init__(self):
        self.send_photo = AsyncMock(return_value=SimpleNamespace(message_id=8001))
        self.send_document = AsyncMock(return_value=SimpleNamespace(message_id=8002))
        self.send_message = AsyncMock(return_value=SimpleNamespace(message_id=8003))


class FakeCallback:
    def __init__(self, data, user_id=OWNER_ID):
        self.data = data
        self.from_user = SimpleNamespace(id=user_id)
        self.message = FakeMessage()
        self.bot = FakeBot()
        self.answers = []

    async def answer(self, text=None, show_alert=False, **kwargs):
        self.answers.append((text, show_alert))


class FakeWalletStore:
    def claim_order(self, *args, **kwargs):
        return "claim-token"

    def release_claim(self, *args, **kwargs):
        return True

    def finalize_claim(self, *args, **kwargs):
        return True


class CouponAndConfigSecurityTestCase(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self._patchers = []

        self._coupons_snapshot = copy.deepcopy(user_manager.COUPONS)
        self._users_snapshot = copy.deepcopy(database.users)
        self._orders_snapshot = copy.deepcopy(database.orders)
        self._packages_snapshot = copy.deepcopy(database.READY_PACKAGES)
        self._cache_snapshot = copy.deepcopy(configs_mod.CONFIG_LINKS_CACHE)
        self._states_snapshot = {
            key: copy.deepcopy(dict(value))
            for key, value in dict.items(user_manager.user_states)
            if isinstance(value, dict)
        }
        self._had_state_save = "_schedule_save" in user_manager.user_states.__dict__
        self._state_save = user_manager.user_states.__dict__.get("_schedule_save")

        user_manager.COUPONS.clear()
        database.users.clear()
        database.orders.clear()
        configs_mod.CONFIG_LINKS_CACHE.clear()
        dict.clear(user_manager.user_states)
        user_manager.user_states._schedule_save = lambda: None

        database.READY_PACKAGES.clear()
        database.READY_PACKAGES.update({
            "enabled": True,
            "categories": [{
                "id": 1,
                "name": "دسته تست",
                "name_en": "Test Category",
                "is_active": True,
                "discount_percent": 0,
                "inbound_ids": [1],
                "panel_type": "mixgate",
                "packages": [{
                    "id": 10,
                    "volume": 10,
                    "days": 30,
                    "price": 100000,
                    "is_active": True,
                    "ip_limit": 0,
                }],
            }],
        })
        database.users.update({
            str(OWNER_ID): {
                "id": OWNER_ID,
                "name": "Owner",
                "lang": "fa",
                "balance": 0,
                "volume": 10,
                "days": 30,
                "coupon_code": None,
                "coupon_discount": 0,
                "coupon_applied": False,
            },
            str(ATTACKER_ID): {
                "id": ATTACKER_ID,
                "name": "Attacker",
                "lang": "fa",
                "balance": 0,
                "volume": 10,
                "days": 30,
                "coupon_code": None,
                "coupon_discount": 0,
                "coupon_applied": False,
            },
        })
        self._next_order_id = 1000
        self.panel_create = AsyncMock(return_value="https://sub.example/secret")
        self.fake_bot = FakeBot()

        def fake_update_order(order_id, **kwargs):
            order = database.orders.setdefault(str(order_id), {"order_id": order_id})
            order.update(kwargs)
            return True

        def fake_create_order(user_id, volume, days, price, order_type="purchase", ip_limit=0):
            order_id = self._next_order_id
            self._next_order_id += 1
            database.orders[str(order_id)] = {
                "order_id": order_id,
                "user_id": user_id,
                "volume": volume,
                "days": days,
                "price": price,
                "type": order_type,
                "status": "awaiting_payment",
                "ip_limit": ip_limit,
            }
            return order_id

        def fake_get_user(user_id):
            return database.users.get(str(user_id), {
                "id": user_id,
                "name": "User",
                "lang": "fa",
                "balance": 0,
                "volume": 10,
                "days": 30,
            })

        def add_patch(target, name, value):
            patcher = patch.object(target, name, value)
            patcher.start()
            self._patchers.append(patcher)

        add_patch(user_manager, "save_coupons", lambda coupons=None: True)
        add_patch(user_manager, "schedule_file_save", lambda *a, **k: None)
        add_patch(user_manager, "get_locked_balance_details", lambda user_id: (0, []))
        add_patch(conversion_mod, "get_active_auto_offer_for_user", lambda user_id: None)
        add_patch(conversion_mod, "expire_stale_open_invoices", lambda user_id=None: [])
        add_patch(conversion_mod, "enforce_max_open_invoices", lambda user_id, max_open=2: [])
        add_patch(conversion_mod, "get_invoice_deadline_minutes", lambda: 30)
        add_patch(conversion_mod, "compute_shortage_topup_plan", lambda *a, **k: None)
        add_patch(conversion_mod, "finalize_conversion_on_order_approved", AsyncMock())
        add_patch(conversion_mod, "update_order", fake_update_order)

        for module in (orders_mod, payments_mod, admin_orders_mod, configs_mod):
            if hasattr(module, "get_user"):
                add_patch(module, "get_user", fake_get_user)
            if hasattr(module, "update_order"):
                add_patch(module, "update_order", fake_update_order)
            if hasattr(module, "log_system"):
                add_patch(module, "log_system", None)

        # orders.pay_card dependencies
        add_patch(orders_mod, "BLACKLIST", set())
        add_patch(orders_mod, "check_membership", AsyncMock(return_value=True))
        add_patch(orders_mod, "check_shop_status_and_notify", AsyncMock(return_value=True))
        add_patch(orders_mod, "create_order", fake_create_order)
        add_patch(orders_mod, "panel_create_client", self.panel_create)
        add_patch(orders_mod, "get_user_inbound", lambda user_id: [1])
        add_patch(orders_mod, "send_config_with_qr_option", AsyncMock())
        add_patch(orders_mod, "send_admin_notification", AsyncMock())
        add_patch(orders_mod, "send_sticker", AsyncMock())
        add_patch(orders_mod, "build_receipt_text", lambda *a, **k: "receipt")
        add_patch(orders_mod, "get_back_only_keyboard", lambda lang: None)
        add_patch(orders_mod, "get_extension_success_keyboard", lambda *a, **k: None)
        add_patch(orders_mod, "record_purchase", lambda *a, **k: None)
        add_patch(orders_mod, "save_coupon_to_user_db", lambda user_id: True)
        add_patch(orders_mod, "debug_coupon_state", lambda *a, **k: None)
        add_patch(orders_mod, "safe_answer", AsyncMock())
        add_patch(
            orders_mod,
            "sms_payment_manager",
            SimpleNamespace(is_enabled=lambda: False),
        )

        # payments dependencies
        add_patch(payments_mod, "create_order", fake_create_order)
        add_patch(payments_mod, "panel_create_client", self.panel_create)
        add_patch(payments_mod, "create_client_in_panel", AsyncMock(return_value="https://sub.example/secret"))
        add_patch(payments_mod, "send_config_with_qr_option", AsyncMock())
        add_patch(payments_mod, "send_admin_notification", AsyncMock())
        add_patch(payments_mod, "get_back_only_keyboard", lambda lang: None)
        add_patch(payments_mod, "get_extension_success_keyboard", lambda *a, **k: None)
        add_patch(payments_mod, "get_feedback_keyboard", lambda *a, **k: None)
        add_patch(payments_mod, "record_purchase", lambda *a, **k: None)
        add_patch(payments_mod, "debug_coupon_state", lambda *a, **k: None)
        add_patch(payments_mod, "safe_answer", AsyncMock())
        add_patch(payments_mod, "safe_edit_or_send_text", AsyncMock())
        add_patch(payments_mod, "schedule_file_save", lambda *a, **k: None)
        add_patch(payments_mod, "is_mixgate_configured", lambda: True)
        add_patch(payments_mod, "find_category_by_id", lambda category_id: database.READY_PACKAGES["categories"][0])
        add_patch(payments_mod, "get_category_panel_type", lambda category: "mixgate")
        add_patch(payments_mod, "get_category_wg_config_file", lambda category: None)
        add_patch(payments_mod, "get_wallet_store", lambda: FakeWalletStore())
        add_patch(payments_mod, "fresh_balance", lambda user_id: database.users[str(user_id)]["balance"])
        add_patch(payments_mod, "check_referral_bonus", AsyncMock(return_value=False))

        def fake_debit(user_id, amount, **kwargs):
            user = database.users[str(user_id)]
            if user["balance"] < amount:
                return None
            user["balance"] -= amount
            return user["balance"]

        def fake_refund(user_id, amount, *args, **kwargs):
            user = database.users[str(user_id)]
            user["balance"] += amount
            return user["balance"]

        add_patch(payments_mod, "debit_balance", fake_debit)
        add_patch(payments_mod, "refund_balance", fake_refund)

        # admin fulfillment dependencies
        add_patch(admin_orders_mod, "get_wallet_store", lambda: FakeWalletStore())
        add_patch(admin_orders_mod, "is_mixgate_configured", lambda: True)
        add_patch(admin_orders_mod, "panel_create_client", self.panel_create)
        add_patch(admin_orders_mod, "resolve_order_inbounds", lambda order: ([1], "order"))
        add_patch(admin_orders_mod, "filter_valid_inbounds", AsyncMock(return_value=[1]))
        add_patch(admin_orders_mod, "check_referral_bonus", AsyncMock(return_value=False))
        add_patch(admin_orders_mod, "update_user_receipt_review_status", AsyncMock())
        add_patch(admin_orders_mod, "send_config_with_qr_option", AsyncMock())
        add_patch(admin_orders_mod, "send_sticker", AsyncMock())
        add_patch(admin_orders_mod, "get_feedback_keyboard", lambda *a, **k: None)
        add_patch(admin_orders_mod, "get_extension_success_keyboard", lambda *a, **k: None)
        add_patch(admin_orders_mod, "_cancel_sms_reservation_safe", lambda order_id: None)
        add_patch(admin_orders_mod, "bot", self.fake_bot)

        # config-view dependencies; counters prove non-owners stop before use
        self.wg_clients = AsyncMock(return_value=[{"inbound": {}, "client": {}}])
        self.cached_links = AsyncMock(return_value=(["vless://secret"], "owner@example"))
        self.track_download = AsyncMock()
        add_patch(configs_mod, "_get_order_wireguard_clients", self.wg_clients)
        add_patch(configs_mod, "_get_cached_config_links", self.cached_links)
        add_patch(configs_mod, "build_wireguard_config", lambda *a, **k: "[Interface]\nPrivateKey = secret")
        add_patch(configs_mod, "generate_wireguard_qr_code", lambda *a, **k: b"wg-qr")
        add_patch(configs_mod, "generate_qr_code", lambda *a, **k: b"qr")
        add_patch(configs_mod, "get_bot", lambda: self.fake_bot)
        add_patch(configs_mod, "safe_answer", AsyncMock())
        add_patch(configs_mod, "track_downloaded_file", lambda *a, **k: None)

    def tearDown(self):
        for patcher in reversed(self._patchers):
            patcher.stop()
        user_manager.COUPONS.clear()
        user_manager.COUPONS.update(self._coupons_snapshot)
        database.users.clear()
        database.users.update(self._users_snapshot)
        database.orders.clear()
        database.orders.update(self._orders_snapshot)
        database.READY_PACKAGES.clear()
        database.READY_PACKAGES.update(self._packages_snapshot)
        configs_mod.CONFIG_LINKS_CACHE.clear()
        configs_mod.CONFIG_LINKS_CACHE.update(self._cache_snapshot)
        dict.clear(user_manager.user_states)
        for key, value in self._states_snapshot.items():
            dict.__setitem__(user_manager.user_states, key, value)
        if self._had_state_save:
            user_manager.user_states._schedule_save = self._state_save
        else:
            user_manager.user_states.__dict__.pop("_schedule_save", None)

    def add_coupon(self, code="SAVE50", discount=50, **kwargs):
        coupon = {
            "status": "active",
            "discount": discount,
            "coupon_type": "normal",
            "used_by": [],
            "used_count": 0,
            "usage_limit": 0,
        }
        coupon.update(kwargs)
        user_manager.COUPONS[code] = coupon
        return coupon

    def apply_coupon(self, code="SAVE50", discount=50, user_id=OWNER_ID):
        state = user_manager.user_states.get(user_id, {})
        state.update({
            "coupon_code": code,
            "coupon_discount": discount,
            "coupon_applied": True,
        })
        user_manager.user_states[user_id] = state
        database.users[str(user_id)].update({
            "coupon_code": code,
            "coupon_discount": discount,
            "coupon_applied": True,
        })

    def checkout_state(self, price=50000, discount_percent=50, discount_source="coupon"):
        return {
            "payment_ready": True,
            "payment_type": "ready_package",
            "is_ready_package": True,
            "category_id": 1,
            "package_id": 10,
            "volume": 10,
            "days": 30,
            "price": price,
            "original_price": 100000,
            "discount_percent": discount_percent,
            "discount_source": discount_source,
            "inbound_ids": [1],
            "ip_limit": 0,
            "category_name": "دسته تست",
            "category_name_en": "Test Category",
            "panel_type": "mixgate",
            "timestamp": database.now_tehran_iso(),
        }

    def set_checkout(self, **kwargs):
        state = self.checkout_state(**kwargs)
        existing = user_manager.user_states.get(OWNER_ID, {})
        for key in ("coupon_code", "coupon_discount", "coupon_applied"):
            if key in existing:
                state[key] = existing[key]
        user_manager.user_states[OWNER_ID] = state
        return state

    def add_order(self, order_id, **kwargs):
        order = {
            "order_id": order_id,
            "user_id": OWNER_ID,
            "volume": 10,
            "days": 30,
            "price": 50000,
            "type": "ready_package",
            "status": "pending",
            "discount_source": "coupon",
            "discount_percent": 50,
            "coupon_code": "SAVE50",
            "coupon_consumed": False,
            "inbound_id": [1],
            "panel_type": "mixgate",
        }
        order.update(kwargs)
        database.orders[str(order_id)] = order
        return order

    async def test_cancel_coupon_invalidates_coupon_priced_checkout(self):
        self.add_coupon()
        self.apply_coupon()
        self.set_checkout()

        await payments_mod.cancel_coupon(FakeCallback("cancel_coupon"))

        state = user_manager.user_states[OWNER_ID]
        self.assertFalse(state["payment_ready"])
        self.assertEqual(state["price"], 100000)
        self.assertEqual(state["discount_percent"], 0)
        self.assertEqual(state["discount_source"], "none")
        self.assertNotIn("coupon_code", state)
        self.assertIsNone(database.users[str(OWNER_ID)]["coupon_code"])

    async def test_pay_card_revalidates_stale_cancelled_coupon_checkout(self):
        coupon = self.add_coupon("FREE100", 100)
        # Simulate a stale/forged checkout snapshot: price is free and claims
        # a coupon, but no coupon is currently applied.
        self.set_checkout(price=0, discount_percent=100)

        await orders_mod.pay_card(FakeCallback("pay_card"))

        order = database.orders["1000"]
        self.assertEqual(order["status"], "awaiting_payment")
        self.assertEqual(order["price"], 100000)
        self.assertEqual(order["discount_source"], "none")
        self.assertIsNone(order["coupon_code"])
        self.panel_create.assert_not_awaited()
        self.assertEqual(coupon["used_by"], [])

    async def test_valid_free_coupon_works_exactly_once_through_pay_card(self):
        coupon = self.add_coupon("FREE100", 100)
        self.apply_coupon("FREE100", 100)
        self.set_checkout(price=0, discount_percent=100)

        await orders_mod.pay_card(FakeCallback("pay_card"))

        first = database.orders["1000"]
        self.assertEqual(first["status"], "approved")
        self.assertTrue(first["coupon_consumed"])
        self.assertEqual(first["coupon_code"], "FREE100")
        self.assertEqual(coupon["used_by"], [OWNER_ID])
        self.assertEqual(self.panel_create.await_count, 1)

        # Re-applying/replaying the same coupon cannot produce another free
        # service; live revalidation turns it into a full-price invoice.
        self.apply_coupon("FREE100", 100)
        self.set_checkout(price=0, discount_percent=100)
        await orders_mod.pay_card(FakeCallback("pay_card"))

        second = database.orders["1001"]
        self.assertEqual(second["status"], "awaiting_payment")
        self.assertEqual(second["price"], 100000)
        self.assertEqual(coupon["used_by"], [OWNER_ID])
        self.assertEqual(self.panel_create.await_count, 1)

    async def test_two_card_invoices_cannot_both_use_same_coupon(self):
        coupon = self.add_coupon()
        self.apply_coupon()
        self.set_checkout()

        await orders_mod.pay_card(FakeCallback("pay_card"))
        first = database.orders["1000"]
        self.assertEqual(first["price"], 50000)
        self.assertEqual(first["coupon_code"], "SAVE50")
        self.assertFalse(first["coupon_consumed"])

        # The open first invoice reserves the coupon, so the second invoice
        # is priced without it.
        self.set_checkout()
        await orders_mod.pay_card(FakeCallback("pay_card"))
        second = database.orders["1001"]
        self.assertEqual(second["price"], 100000)
        self.assertEqual(second["discount_source"], "none")
        self.assertIsNone(second["coupon_code"])

        # Cancelling the applied coupon does not free the first invoice's
        # coupon; approval consumes that specific code exactly once.
        await payments_mod.cancel_coupon(FakeCallback("cancel_coupon"))
        self.assertTrue(admin_orders_mod._consume_coupon_for_order(first, 1000))
        # Retrying the same order is idempotent, but another discounted
        # order cannot consume the same coupon again.
        self.assertTrue(admin_orders_mod._consume_coupon_for_order(first, 1000))
        legacy_second = self.add_order(1002)
        self.assertFalse(admin_orders_mod._consume_coupon_for_order(legacy_second, 1002))
        self.assertEqual(coupon["used_by"], [OWNER_ID])

    async def test_free_delivery_failure_restores_coupon_for_retry(self):
        coupon = self.add_coupon("FREE100", 100)
        self.apply_coupon("FREE100", 100)
        self.set_checkout(price=0, discount_percent=100)
        self.panel_create.return_value = None

        await orders_mod.pay_card(FakeCallback("pay_card"))

        failed = database.orders["1000"]
        self.assertEqual(failed["status"], "cancelled")
        self.assertFalse(failed["coupon_consumed"])
        self.assertEqual(coupon["used_by"], [])
        self.assertEqual(user_manager.get_applied_coupon_code(OWNER_ID), "FREE100")

        self.panel_create.return_value = "https://sub.example/secret"
        state = user_manager.user_states[OWNER_ID]
        state["payment_ready"] = True
        state["timestamp"] = database.now_tehran_iso()
        await orders_mod.pay_card(FakeCallback("pay_card"))

        retried = database.orders["1001"]
        self.assertEqual(retried["status"], "approved")
        self.assertTrue(retried["coupon_consumed"])
        self.assertEqual(coupon["used_by"], [OWNER_ID])

    async def test_pay_balance_reserved_coupon_cannot_deliver_free(self):
        coupon = self.add_coupon("FREE100", 100)
        self.add_order(900, coupon_code="FREE100", discount_percent=100, price=0)
        self.apply_coupon("FREE100", 100)
        self.set_checkout(price=0, discount_percent=100)

        await payments_mod._process_pay_balance(FakeCallback("pay_balance"), OWNER_ID)

        self.panel_create.assert_not_awaited()
        self.assertEqual(coupon["used_by"], [])
        state = user_manager.user_states[OWNER_ID]
        self.assertTrue(state["payment_ready"])
        self.assertEqual(state["price"], 100000)
        self.assertEqual(state["discount_source"], "none")

    async def test_pay_balance_valid_free_coupon_consumed_once(self):
        coupon = self.add_coupon("FREE100", 100)
        self.apply_coupon("FREE100", 100)
        self.set_checkout(price=0, discount_percent=100)

        await payments_mod._process_pay_balance(FakeCallback("pay_balance"), OWNER_ID)

        order = database.orders["1000"]
        self.assertEqual(order["status"], "approved")
        self.assertTrue(order["coupon_consumed"])
        self.assertEqual(order["coupon_code"], "FREE100")
        self.assertEqual(coupon["used_by"], [OWNER_ID])
        self.assertEqual(self.panel_create.await_count, 1)

    async def test_reservation_released_by_cancellation_and_expiry(self):
        self.add_coupon()
        self.apply_coupon()
        category = database.READY_PACKAGES["categories"][0]
        order = self.add_order(900)

        info = user_manager.resolve_category_package_discount(
            OWNER_ID, category, user_manager.user_states[OWNER_ID]
        )
        self.assertTrue(info["coupon_reserved"])
        self.assertEqual(info["discount_source"], "none")

        order["status"] = "cancelled"
        info = user_manager.resolve_category_package_discount(
            OWNER_ID, category, user_manager.user_states[OWNER_ID]
        )
        self.assertFalse(info["coupon_reserved"])
        self.assertEqual(info["discount_source"], "coupon")

        order.update({
            "status": "awaiting_payment",
            "expires_at": (datetime.now(timezone.utc) - timedelta(minutes=1)).isoformat(),
        })
        info = user_manager.resolve_category_package_discount(
            OWNER_ID, category, user_manager.user_states[OWNER_ID]
        )
        self.assertFalse(info["coupon_reserved"])
        self.assertEqual(info["discount_source"], "coupon")

    async def test_admin_special_multi_use_and_reservations(self):
        coupon = self.add_coupon(
            "ADMIN2",
            50,
            coupon_type="admin_special",
            locked_user_id=OWNER_ID,
            usage_limit=2,
            user_usage={},
        )
        self.apply_coupon("ADMIN2", 50)
        category = database.READY_PACKAGES["categories"][0]
        self.add_order(900, coupon_code="ADMIN2")

        info = user_manager.resolve_category_package_discount(
            OWNER_ID, category, user_manager.user_states[OWNER_ID]
        )
        self.assertEqual(info["discount_source"], "coupon")
        self.assertFalse(info["coupon_reserved"])

        self.add_order(901, coupon_code="ADMIN2")
        info = user_manager.resolve_category_package_discount(
            OWNER_ID, category, user_manager.user_states[OWNER_ID]
        )
        self.assertTrue(info["coupon_reserved"])
        self.assertEqual(info["discount_source"], "none")

        database.orders.clear()
        self.assertTrue(user_manager.consume_coupon(OWNER_ID, "ADMIN2"))
        self.assertEqual(user_manager.get_applied_coupon_code(OWNER_ID), "ADMIN2")
        self.assertTrue(user_manager.consume_coupon(OWNER_ID, "ADMIN2"))
        self.assertIsNone(user_manager.get_applied_coupon_code(OWNER_ID))
        self.assertFalse(user_manager.consume_coupon(OWNER_ID, "ADMIN2"))
        self.assertEqual(coupon["user_usage"][str(OWNER_ID)], 2)

    async def test_consume_specific_coupon_preserves_different_applied_coupon(self):
        first = self.add_coupon("FIRST", 50)
        self.add_coupon("SECOND", 20)
        self.apply_coupon("SECOND", 20)

        self.assertTrue(user_manager.consume_coupon(OWNER_ID, "FIRST"))
        self.assertEqual(first["used_by"], [OWNER_ID])
        self.assertEqual(user_manager.get_applied_coupon_code(OWNER_ID), "SECOND")
        self.assertFalse(user_manager.consume_coupon(OWNER_ID, "FIRST"))

        self.assertTrue(user_manager.restore_coupon_consumption(OWNER_ID, "FIRST"))
        self.assertEqual(first["used_by"], [])
        self.assertEqual(user_manager.get_applied_coupon_code(OWNER_ID), "SECOND")

    async def test_fulfill_blocks_second_legacy_discounted_order(self):
        coupon = self.add_coupon()
        first = self.add_order(900)
        second = self.add_order(901)

        status, _ = await admin_orders_mod.fulfill_vpn_order(900)
        self.assertEqual(status, "fulfilled")
        self.assertTrue(first["coupon_consumed"])
        self.assertEqual(self.panel_create.await_count, 1)

        status, error = await admin_orders_mod.fulfill_vpn_order(901)
        self.assertEqual(status, "failed_pending_retry")
        self.assertIn("Coupon", error)
        self.assertFalse(second["coupon_consumed"])
        self.assertEqual(second["delivery_status"], "coupon_unavailable")
        self.assertEqual(coupon["used_by"], [OWNER_ID])
        self.assertEqual(self.panel_create.await_count, 1)

    async def test_approve_direct_consumes_coupon_and_blocks_second_order(self):
        coupon = self.add_coupon()
        first = self.add_order(900)
        second = self.add_order(901)

        await admin_orders_mod._approve_direct_impl(
            FakeCallback("approve_direct_900", 999), 900
        )
        self.assertEqual(first["status"], "approved")
        self.assertEqual(first["delivery_status"], "delivered")
        self.assertTrue(first["coupon_consumed"])
        self.assertEqual(coupon["used_by"], [OWNER_ID])
        self.assertEqual(self.panel_create.await_count, 1)

        callback = FakeCallback("approve_direct_901", 999)
        await admin_orders_mod._approve_direct_impl(callback, 901)
        self.assertEqual(second["status"], "pending")
        self.assertFalse(second["coupon_consumed"])
        self.assertEqual(coupon["used_by"], [OWNER_ID])
        self.assertEqual(self.panel_create.await_count, 1)
        self.assertTrue(callback.answers[-1][1])

    async def test_config_handlers_reject_non_owner_before_side_effects(self):
        self.add_order(999, status="approved", config_link="vless://secret")
        configs_mod.CONFIG_LINKS_CACHE[999] = {
            "links": ["vless://secret"],
            "email": "owner@example",
        }
        expected = t("config_not_found_3169491e56", "fa")

        callbacks = [
            FakeCallback("wireguard_config_999", ATTACKER_ID),
            FakeCallback("wireguard_file_999", ATTACKER_ID),
            FakeCallback("show_single_qr_999_0", ATTACKER_ID),
        ]
        await configs_mod.show_wireguard_config(callbacks[0])
        await configs_mod.send_wireguard_config_file(callbacks[1])
        await configs_mod.show_single_qr(callbacks[2])

        for callback in callbacks:
            self.assertEqual(callback.answers, [(expected, True)])
        self.wg_clients.assert_not_awaited()
        self.cached_links.assert_not_awaited()
        self.fake_bot.send_photo.assert_not_awaited()
        self.fake_bot.send_document.assert_not_awaited()

    async def test_config_handlers_allow_owner(self):
        self.add_order(999, status="approved", config_link="vless://secret")

        await configs_mod.show_wireguard_config(FakeCallback("wireguard_config_999"))
        await configs_mod.send_wireguard_config_file(FakeCallback("wireguard_file_999"))
        await configs_mod.show_single_qr(FakeCallback("show_single_qr_999_0"))

        self.assertEqual(self.wg_clients.await_count, 2)
        self.cached_links.assert_awaited_once_with(999)
        self.assertEqual(self.fake_bot.send_photo.await_count, 2)
        self.fake_bot.send_document.assert_awaited_once()

    async def test_show_single_qr_rejects_negative_index_before_cache(self):
        self.add_order(999, status="approved", config_link="vless://secret")
        callback = FakeCallback("show_single_qr_999_-1")

        await configs_mod.show_single_qr(callback)

        self.assertEqual(
            callback.answers,
            [(t("config_not_found_3169491e56", "fa"), True)],
        )
        self.cached_links.assert_not_awaited()
        self.fake_bot.send_photo.assert_not_awaited()


if __name__ == "__main__":
    unittest.main()
