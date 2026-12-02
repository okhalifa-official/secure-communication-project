import unittest

from core.objectives import crypto


class CryptoTests(unittest.TestCase):
    def setUp(self):
        crypto.clear_session_key()

    def tearDown(self):
        crypto.clear_session_key()

    def test_generate_key_from_passphrase_is_repeatable(self):
        first = crypto.generate_key("same passphrase", "AES")
        second = crypto.generate_key("same passphrase", "AES")

        self.assertEqual(first, second)
        self.assertEqual(len(first), 16)
        self.assertEqual(len(crypto.generate_key("same passphrase", "DES")), 8)

    def test_generate_key_without_passphrase_returns_bytes(self):
        key = crypto.generate_key(None, "AES")

        self.assertIsInstance(key, bytes)
        self.assertEqual(len(key), 16)
        self.assertEqual(len(crypto.generate_key(None, "DES")), 8)
        self.assertNotEqual(key, crypto.generate_key(None, "AES"))

    def test_missing_key_fails_encryption_and_drops_decryption(self):
        with self.assertRaises(ValueError):
            crypto.encrypt(b"packet")
        self.assertIsNone(crypto.decrypt(b"packet"))


if __name__ == "__main__":
    unittest.main()
