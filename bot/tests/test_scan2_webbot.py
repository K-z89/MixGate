import asyncio
import importlib.util
import os
import sys
import tempfile
import unittest

BOT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if BOT_DIR not in sys.path:
    sys.path.insert(0, BOT_DIR)

from logging_setup import redact_sensitive_text
from strings import t
_guard_spec = importlib.util.spec_from_file_location(
    "payment_guard_under_test", os.path.join(BOT_DIR, "utils", "payment_guard.py")
)
_guard_mod = importlib.util.module_from_spec(_guard_spec)
_guard_spec.loader.exec_module(_guard_mod)
UserPaymentGuard = _guard_mod.UserPaymentGuard
from wallet_store import WalletStore


class TestScan2WalletGuards(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.store = WalletStore(os.path.join(self.tmp.name, "wallet.db"))

    def tearDown(self):
        self.tmp.cleanup()

    def test_fractional_and_bool_amounts_rejected(self):
        with self.assertRaises(ValueError):
            self.store.credit(1, 100.5, seed_balance=0)
        with self.assertRaises(ValueError):
            self.store.debit(1, True, seed_balance=100)
        with self.assertRaises(ValueError):
            self.store.set_balance(1, 10.5)
        with self.assertRaises(ValueError):
            self.store.credit_referral(1, 2, 99.9)

    def test_claim_and_credit_negative_rejected(self):
        with self.assertRaises(ValueError):
            self.store.claim_and_credit(
                10, "pending", ("pending",), "approved", 3, -500
            )
        self.assertEqual(self.store.get_balance(3, seed_balance=0), 0)

    def test_negative_seed_and_legacy_balances_clamped(self):
        self.assertEqual(self.store.get_balance(4, seed_balance=-100), 0)
        self.store.replace_balances({"5": {"id": 5, "balance": -50}})
        self.assertEqual(self.store.get_balance(5), 0)
        users = {"6": {"id": 6, "balance": -70}}
        self.store.sync_legacy(users, {}, {})
        self.assertEqual(self.store.get_balance(6), 0)
        self.assertEqual(users["6"]["balance"], 0)


class TestScan2Redaction(unittest.TestCase):
    def test_ai_keys_and_assignments_redacted(self):
        text = (
            "key AIzaSyA1234567890abcdefghijklmnopqrstuv "
            "sk-1234567890abcdefghijklmnopqrstuv "
            "whsec_1234567890abcdef "
            "password=hunter2secret "
            '"api_key": "jsonsecretvalue" '
            "X-API-Key: headersecretvalue"
        )
        redacted = redact_sensitive_text(text)
        for secret in (
            "AIzaSyA1234567890abcdefghijklmnopqrstuv",
            "sk-1234567890abcdefghijklmnopqrstuv",
            "whsec_1234567890abcdef",
            "hunter2secret",
            "jsonsecretvalue",
            "headersecretvalue",
        ):
            self.assertNotIn(secret, redacted)


class TestScan2I18nFallback(unittest.TestCase):
    def test_format_failure_strips_placeholders(self):
        rendered = t(
            "b_balance_top_up_payment_b_o_0259117500",
            "en",
            en_parts=lambda: ("only-one",),
        )
        self.assertNotIn("{0}", rendered)
        self.assertNotIn("{6}", rendered)


class TestScan2PaymentGuard(unittest.TestCase):
    def test_cancelled_acquire_releases_active_marker(self):
        async def scenario():
            guard = UserPaymentGuard()
            lock = await guard._get_lock(42)
            await lock.acquire()

            async def contender():
                async with guard.lock_user(42):
                    return True

            task = asyncio.create_task(contender())
            await asyncio.sleep(0.05)
            self.assertTrue(guard.is_in_progress(42))
            task.cancel()
            with self.assertRaises(asyncio.CancelledError):
                await task
            lock.release()
            self.assertFalse(guard.is_in_progress(42))
            async with guard.lock_user(42):
                self.assertTrue(guard.is_in_progress(42))
            self.assertFalse(guard.is_in_progress(42))

        asyncio.run(scenario())


if __name__ == "__main__":
    unittest.main()
