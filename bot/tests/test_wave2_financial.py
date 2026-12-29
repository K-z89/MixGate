import os
import sys
import tempfile
import threading
import time
import unittest
from datetime import datetime, timedelta, timezone

BOT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if BOT_DIR not in sys.path:
    sys.path.insert(0, BOT_DIR)

from sms_security import (
    BoundedRateLimiter,
    extract_client_ip,
    sign_hmac_payload,
    sms_within_manual_window,
    verify_hmac_signature,
)
from wallet_store import (
    WalletStore,
    extract_tracking_code,
    normalize_tracking_code,
    receipt_keys_for_order,
)


class Wave2StoreTestCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.store = WalletStore(os.path.join(self.tmp.name, "wallet.db"))

    def tearDown(self):
        self.tmp.cleanup()


class TestWalletAtomicity(Wave2StoreTestCase):
    def test_concurrent_topup_and_refund_exact_balance(self):
        self.store.credit(7, 1000, seed_balance=0)
        errors = []

        def topup():
            try:
                for _ in range(40):
                    self.store.credit(7, 10)
            except Exception as exc:
                errors.append(exc)

        def refund():
            try:
                for index in range(40):
                    self.store.credit(7, 5, ref_key="refund:{}".format(index))
            except Exception as exc:
                errors.append(exc)

        threads = [threading.Thread(target=topup), threading.Thread(target=refund)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        self.assertEqual(errors, [])
        self.assertEqual(self.store.get_balance(7), 1600)

    def test_debit_requires_funds_and_locked_balance(self):
        self.store.credit(8, 500, seed_balance=0)
        self.assertIsNone(self.store.debit(8, 501))
        self.assertIsNone(self.store.debit(8, 450, locked_balance=100))
        self.assertEqual(self.store.debit(8, 400, locked_balance=100), 100)
        self.assertEqual(self.store.get_balance(8), 100)

    def test_wireguard_wallet_debit_refund_on_failure_exactly_once(self):
        self.store.credit(9, 200000, seed_balance=0)
        debit_ref = "wallet-debit:wg-test"
        self.assertEqual(
            self.store.debit(9, 120000, reason="wallet_purchase", ref_key=debit_ref),
            80000,
        )
        balance, applied = self.store.refund_debit(9, 120000, debit_ref)
        self.assertTrue(applied)
        self.assertEqual(balance, 200000)
        balance, applied = self.store.refund_debit(9, 120000, debit_ref)
        self.assertFalse(applied)
        self.assertEqual(balance, 200000)
        self.assertEqual(self.store.get_balance(9), 200000)


class TestReceiptAndClaims(Wave2StoreTestCase):
    def test_duplicate_receipt_rejected_in_credit_transaction(self):
        order = {
            "receipt_file_unique_id": "unique-1",
            "receipt_photo_id": "photo-1",
            "receipt_tracking_code": "00123456789",
        }
        keys = receipt_keys_for_order(order)
        self.assertIn("tracking:123456789", keys)
        balance, applied = self.store.claim_and_credit(
            101, "pending_balance_charge", ("pending_balance_charge",), "approved",
            11, 50000, receipt_keys=keys, seed_balance=0,
        )
        self.assertTrue(applied)
        self.assertEqual(balance, 50000)
        balance, applied = self.store.claim_and_credit(
            102, "pending_balance_charge", ("pending_balance_charge",), "approved",
            12, 50000, receipt_keys=keys, seed_balance=0,
        )
        self.assertFalse(applied)
        self.assertIsNone(balance)
        self.assertEqual(self.store.get_balance(12, seed_balance=0), 0)
        self.assertTrue(self.store.receipt_consumed(keys))

    def test_tracking_normalization_persian_digits(self):
        self.assertEqual(normalize_tracking_code("۰۰۱۲۳۴-۵۶۷۸۹"), "123456789")
        self.assertEqual(extract_tracking_code("tracking 00123456789 thanks"), "123456789")

    def test_concurrent_approve_and_reject_exactly_one_wins(self):
        results = []

        def approve():
            results.append(
                self.store.claim_order(
                    201, "pending", ("pending",), "approved", terminal=True
                )
            )

        def reject():
            results.append(
                self.store.claim_order(
                    201, "pending", ("pending",), "rejected", terminal=True
                )
            )

        threads = [threading.Thread(target=approve), threading.Thread(target=reject)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        self.assertEqual(len([item for item in results if item]), 1)

    def test_processing_claim_release_allows_retry(self):
        token = self.store.claim_order(202, "pending", ("pending",), "approved")
        self.assertIsNotNone(token)
        self.assertIsNone(
            self.store.claim_order(202, "pending", ("pending",), "rejected", terminal=True)
        )
        self.assertTrue(self.store.release_claim(token))
        self.assertIsNotNone(
            self.store.claim_order(202, "pending", ("pending",), "rejected", terminal=True)
        )


class TestOrderIdsAndReferral(Wave2StoreTestCase):
    def test_deleted_order_id_never_reused(self):
        first = self.store.allocate_order_id(41)
        second = self.store.allocate_order_id(41)
        self.assertEqual(first, 42)
        self.assertEqual(second, 43)
        third = self.store.allocate_order_id(0)
        self.assertEqual(third, 44)

    def test_legacy_sync_seeds_sequence_receipts_and_referrals(self):
        users = {"5": {"id": 5, "balance": 7000}, "6": {"id": 6, "balance": 0}}
        orders = {
            "90": {
                "order_id": 90,
                "user_id": 6,
                "status": "approved",
                "type": "balance_charge",
                "receipt_file_unique_id": "legacy-unique",
                "amount": 1000,
            },
            "91": {
                "order_id": 91,
                "user_id": 6,
                "status": "approved",
                "type": "balance_charge",
                "receipt_file_unique_id": "legacy-unique",
                "amount": 1000,
            },
        }
        referrals = {"5_6": {"referrer": 5, "referred": 6, "reward_given": True}}
        stats = self.store.sync_legacy(users, orders, referrals)
        self.assertEqual(stats["max_order_id"], 91)
        self.assertEqual(self.store.allocate_order_id(0), 92)
        self.assertTrue(self.store.receipt_consumed(["file_unique:legacy-unique"]))
        balance, applied = self.store.credit_referral(5, 6, 5000)
        self.assertFalse(applied)
        self.assertEqual(balance, 7000)

    def test_referral_payout_exactly_once(self):
        self.store.credit(21, 1000, seed_balance=0)
        balance, applied = self.store.credit_referral(21, 22, 5000, order_id=301)
        self.assertTrue(applied)
        self.assertEqual(balance, 6000)
        balance, applied = self.store.credit_referral(21, 22, 5000, order_id=302)
        self.assertFalse(applied)
        self.assertEqual(balance, 6000)
        self.assertEqual(self.store.get_balance(21), 6000)


class TestSmsSecurity(unittest.TestCase):
    def test_manual_window_rejects_old_sms(self):
        now = datetime(2026, 12, 29, 12, 0, tzinfo=timezone.utc)
        self.assertTrue(
            sms_within_manual_window(now - timedelta(hours=47), now_dt=now, window_hours=48)
        )
        self.assertFalse(
            sms_within_manual_window(now - timedelta(hours=49), now_dt=now, window_hours=48)
        )
        self.assertFalse(
            sms_within_manual_window(now + timedelta(minutes=10), now_dt=now, window_hours=48)
        )

    def test_spoofed_forwarded_for_ignored_for_untrusted_remote(self):
        old_value = os.environ.pop("TRUSTED_PROXIES", None)
        old_alt = os.environ.pop("MIXGATE_TRUSTED_PROXIES", None)
        try:
            ip = extract_client_ip(
                "203.0.113.10",
                {"X-Forwarded-For": "198.51.100.99", "X-Real-IP": "198.51.100.98"},
            )
            self.assertEqual(ip, "203.0.113.10")
            trusted_ip = extract_client_ip(
                "127.0.0.1",
                {"X-Forwarded-For": "198.51.100.99, 203.0.113.10"},
            )
            self.assertEqual(trusted_ip, "203.0.113.10")
        finally:
            if old_value is not None:
                os.environ["TRUSTED_PROXIES"] = old_value
            if old_alt is not None:
                os.environ["MIXGATE_TRUSTED_PROXIES"] = old_alt

    def test_rate_limiter_per_ip_and_global_bounded(self):
        limiter = BoundedRateLimiter(max_keys=3, global_max_per_minute=5)
        now = 1000.0
        self.assertTrue(limiter.allow("1.1.1.1", max_per_minute=2, now=now))
        self.assertTrue(limiter.allow("1.1.1.1", max_per_minute=2, now=now))
        self.assertFalse(limiter.allow("1.1.1.1", max_per_minute=2, now=now))
        self.assertTrue(limiter.allow("2.2.2.2", max_per_minute=2, now=now))
        self.assertTrue(limiter.allow("3.3.3.3", max_per_minute=2, now=now))
        self.assertTrue(limiter.allow("4.4.4.4", max_per_minute=2, now=now))
        self.assertFalse(limiter.allow("5.5.5.5", max_per_minute=2, now=now))
        self.assertLessEqual(limiter.tracked_keys(), 3)

    def test_hmac_default_on_bad_signature_stale_and_override(self):
        body = b'{"sender":"bank","message":"paid"}'
        now = int(time.time())
        signature = sign_hmac_payload("secret", body, str(now))
        ok, reason = verify_hmac_signature(
            "secret", body, signature, str(now), now_ts=now, allow_unsigned=False
        )
        self.assertTrue(ok)
        self.assertEqual(reason, "ok")
        ok, reason = verify_hmac_signature(
            "", body, "", "", now_ts=now, allow_unsigned=False
        )
        self.assertFalse(ok)
        self.assertEqual(reason, "hmac_secret_not_configured")
        ok, reason = verify_hmac_signature(
            "secret", body, "00" * 32, str(now), now_ts=now, allow_unsigned=False
        )
        self.assertFalse(ok)
        self.assertEqual(reason, "invalid_signature")
        stale = now - 3600
        stale_signature = sign_hmac_payload("secret", body, str(stale))
        ok, reason = verify_hmac_signature(
            "secret", body, stale_signature, str(stale), now_ts=now, allow_unsigned=False
        )
        self.assertFalse(ok)
        self.assertEqual(reason, "stale_timestamp")
        ok, reason = verify_hmac_signature(
            "", body, "", "", now_ts=now, allow_unsigned=True
        )
        self.assertTrue(ok)
        self.assertEqual(reason, "unsigned_override")


class TestNoSslFalse(unittest.TestCase):
    def test_zero_ssl_false_in_bot(self):
        needle = "ssl" + "=False"
        hits = []
        for root, _dirs, files in os.walk(BOT_DIR):
            if "tests" in root.split(os.sep):
                continue
            for name in files:
                if not name.endswith(".py"):
                    continue
                path = os.path.join(root, name)
                with open(path, "r", encoding="utf-8") as handle:
                    if needle in handle.read():
                        hits.append(path)
        self.assertEqual(hits, [])


if __name__ == "__main__":
    unittest.main()
