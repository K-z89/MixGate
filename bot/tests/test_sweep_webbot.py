import os
import sys
import tempfile
import unittest

BOT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if BOT_DIR not in sys.path:
    sys.path.insert(0, BOT_DIR)

from logging_setup import redact_sensitive_text
from sms_security import sign_hmac_payload, verify_hmac_signature
from wallet_store import WalletStore


class TestSweepWalletGuards(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.store = WalletStore(os.path.join(self.tmp.name, "wallet.db"))

    def tearDown(self):
        self.tmp.cleanup()

    def test_referral_nonpositive_and_self_rejected(self):
        with self.assertRaises(ValueError):
            self.store.credit_referral(1, 2, 0)
        with self.assertRaises(ValueError):
            self.store.credit_referral(1, 2, -5000)
        with self.assertRaises(ValueError):
            self.store.credit_referral(1, 1, 5000)
        balance, applied = self.store.credit_referral(1, 2, 5000)
        self.assertTrue(applied)
        self.assertEqual(balance, 5000)

    def test_set_balance_negative_rejected_and_exact(self):
        self.store.credit(7, 1000, seed_balance=0)
        with self.assertRaises(ValueError):
            self.store.set_balance(7, -1)
        self.assertEqual(self.store.set_balance(7, 250), 250)
        self.assertEqual(self.store.get_balance(7), 250)
        self.assertEqual(self.store.set_balance(7, 0), 0)

    def test_zero_credit_does_not_consume_ref_key(self):
        balance, applied = self.store.credit(8, 0, ref_key="topup:1", seed_balance=0)
        self.assertEqual((balance, applied), (0, False))
        balance, applied = self.store.credit(8, 700, ref_key="topup:1")
        self.assertEqual((balance, applied), (700, True))


class TestSweepSmsSecurity(unittest.TestCase):
    def test_nan_timestamp_rejected(self):
        body = b"{}"
        sig = sign_hmac_payload("secret-value", body, "nan")
        ok, reason = verify_hmac_signature("secret-value", body, sig, "nan")
        self.assertFalse(ok)
        self.assertEqual(reason, "invalid_timestamp")

    def test_redaction_bare_token_and_keys(self):
        text = (
            "token 123456789:AAEabcdefghijklmnopqrstuvwxyz012345 "
            "key mgapi_abc123456789 Bearer abc.def-123 "
            "https://example.com/?api_key=supersecretvalue&x=1"
        )
        redacted = redact_sensitive_text(text)
        self.assertNotIn("AAEabcdefghijklmnopqrstuvwxyz012345", redacted)
        self.assertNotIn("mgapi_abc123456789", redacted)
        self.assertNotIn("abc.def-123", redacted)
        self.assertNotIn("supersecretvalue", redacted)


class TestSweepSmsParser(unittest.TestCase):
    def test_negative_and_decimal_amounts_not_misparsed(self):
        try:
            from sms_payment_system import BlubankSMSParser
        except Exception as exc:
            self.skipTest("sms_payment_system unavailable: {}".format(exc))
        base = "بلو واریز پول ساعت 12:30 تاریخ 1405/01/01 مبلغ {}"
        parsed, _reason = BlubankSMSParser.parse(
            "1000", base.format("-50000 تومان"), ["1000"]
        )
        self.assertIsNone(parsed)
        parsed, _reason = BlubankSMSParser.parse(
            "1000", base.format("1.5 تومان"), ["1000"]
        )
        self.assertIsNone(parsed)
        parsed, _reason = BlubankSMSParser.parse(
            "1000", base.format("50000 تومان"), ["1000"]
        )
        self.assertIsNotNone(parsed)
        self.assertEqual(parsed["amount_toman"], 50000)


if __name__ == "__main__":
    unittest.main()
