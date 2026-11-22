import struct
import unittest

from core.objectives import crypto


class CryptoTests(unittest.TestCase):
    def setUp(self):
        crypto.clear_session_key()

    def tearDown(self):
        crypto.clear_session_key()

    def test_generate_key_from_passphrase_is_repeatable(self):
        first = crypto.generate_key("same passphrase")
        second = crypto.generate_key("same passphrase")

        self.assertEqual(first, second)
        self.assertEqual(len(first), 32)

    def test_generate_key_without_passphrase_returns_bytes(self):
        key = crypto.generate_key()

        self.assertIsInstance(key, bytes)
        self.assertEqual(len(key), 32)

    def test_encrypt_decrypt_round_trip_preserves_bytes_and_length(self):
        pcm = bytes(index % 256 for index in range(640))
        plaintext = struct.pack("!I", 7) + pcm
        crypto.set_session_key(crypto.generate_key("demo"))

        ciphertext = crypto.encrypt(plaintext)

        self.assertEqual(len(ciphertext), 644)
        self.assertNotEqual(ciphertext, plaintext)
        self.assertEqual(crypto.decrypt(ciphertext), plaintext)

    def test_missing_key_fails_encryption_and_drops_decryption(self):
        with self.assertRaises(ValueError):
            crypto.encrypt(b"packet")
        self.assertIsNone(crypto.decrypt(b"packet"))


if __name__ == "__main__":
    unittest.main()
