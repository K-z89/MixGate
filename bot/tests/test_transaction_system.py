import importlib.util
import os
import sys
import types
import unittest
from types import SimpleNamespace


BOT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if BOT_DIR not in sys.path:
    sys.path.insert(0, BOT_DIR)


def _install_missing_dependency_stubs():
    if importlib.util.find_spec("aiogram") is None:
        aiogram = types.ModuleType("aiogram")
        aiogram.F = SimpleNamespace()
        aiogram_types = types.ModuleType("aiogram.types")
        for name in (
            "CallbackQuery",
            "InlineKeyboardButton",
            "InlineKeyboardMarkup",
            "BufferedInputFile",
        ):
            setattr(aiogram_types, name, type(name, (), {}))
        aiogram_enums = types.ModuleType("aiogram.enums")
        aiogram_enums.ParseMode = SimpleNamespace(HTML="HTML")
        aiogram.types = aiogram_types
        aiogram.enums = aiogram_enums
        sys.modules["aiogram"] = aiogram
        sys.modules["aiogram.types"] = aiogram_types
        sys.modules["aiogram.enums"] = aiogram_enums

        utils = types.ModuleType("utils")
        utils.__path__ = []
        helpers = types.ModuleType("utils.helpers")

        async def safe_answer(callback, text="", alert=False):
            return None

        helpers.safe_answer = safe_answer
        utils.helpers = helpers
        sys.modules["utils"] = utils
        sys.modules["utils.helpers"] = helpers

    if any(
        importlib.util.find_spec(name) is None
        for name in ("matplotlib", "numpy", "qrcode")
    ):
        pdf_generator = types.ModuleType("transaction_pdf_generator")
        pdf_generator.build_transactions_filename = lambda bot_username=None: "transactions.pdf"
        pdf_generator.generate_transactions_pdf_bytes = lambda **kwargs: b""
        sys.modules["transaction_pdf_generator"] = pdf_generator


_install_missing_dependency_stubs()

import transaction_system


class TestTransactionDateParsing(unittest.TestCase):
    def setUp(self):
        self.previous_main = transaction_system._main

    def tearDown(self):
        transaction_system._main = self.previous_main

    def test_mixed_timezone_formats_sort_without_crashing(self):
        transaction_system._main = SimpleNamespace(
            orders={
                "1": {
                    "order_id": 1,
                    "user_id": 7,
                    "status": "approved",
                    "type": "purchase",
                    "price": 100,
                    "approved_date": "2026-12-30T10:00:00+03:30",
                },
                "2": {
                    "order_id": 2,
                    "user_id": 7,
                    "status": "approved",
                    "type": "purchase",
                    "price": 200,
                    "date": "2026-12-30 09:00:00",
                },
                "3": {
                    "order_id": 3,
                    "user_id": 7,
                    "status": "approved",
                    "type": "purchase",
                    "price": 300,
                },
            }
        )

        transactions = transaction_system.get_user_transactions(7)

        self.assertEqual(
            [transaction["order_id"] for transaction in transactions],
            [1, 2, 3],
        )
        self.assertIsNotNone(transactions[0]["date"].tzinfo)
        self.assertIsNotNone(transactions[1]["date"].tzinfo)

    def test_fractional_utc_date_is_converted_to_tehran(self):
        parsed = transaction_system._parse_order_date(
            {"approved_date": "2026-12-30T00:30:00.123456+00:00"}
        )

        self.assertIsNotNone(parsed)
        self.assertIsNotNone(parsed.tzinfo)
        self.assertEqual((parsed.hour, parsed.minute), (4, 0))


if __name__ == "__main__":
    unittest.main()
