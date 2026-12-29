import os
import re
import sys
import unittest

BOT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if BOT_DIR not in sys.path:
    sys.path.insert(0, BOT_DIR)

from wireguard_filename import sanitize_wireguard_filename


class TestWireGuardFilename(unittest.TestCase):
    def test_shared_vectors(self):
        cases = [
            ("علی رضا", "42", "wg-42.conf"),
            ("🚀🔥", "", "mixgate-wg.conf"),
            ("Very Long WireGuard Client Name 2026", "", "Very-Long-WireG.conf"),
            ("a/b.c\\d:e", "", "a-b-c-d-e.conf"),
            ("client.conf.txt", "", "client.conf"),
            ("client.txt.conf", "", "client.conf"),
            ("client.conf.text", "", "client.conf"),
            ("---___Ali___---", "", "Ali.conf"),
            ("علی-Ali-رضا-123", "", "Ali-123.conf"),
            ("__wg__home__", "", "wg_home.conf"),
            ("a -_ b", "", "a-b.conf"),
            ("12345678901234567890", "", "123456789012345.conf"),
            ("abcdefghijklmnop", "", "abcdefghijklmno.conf"),
            ("abcdefghijklmn-xyz", "", "abcdefghijklmn.conf"),
            ("", "order/987654321098", "wg-order-987654.conf"),
            ("...", "🚀", "mixgate-wg.conf"),
            ("mixgate-wg.conf", "", "mixgate-wg.conf"),
        ]
        pattern = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9_-]{0,14}\.conf$")
        for name, fallback_id, want in cases:
            with self.subTest(name=name, fallback_id=fallback_id):
                got = sanitize_wireguard_filename(name, fallback_id)
                self.assertEqual(got, want)
                self.assertRegex(got, pattern)
                self.assertFalse(got.endswith(".conf.txt"))
                self.assertFalse(got.endswith(".conf.text"))


if __name__ == "__main__":
    unittest.main()
