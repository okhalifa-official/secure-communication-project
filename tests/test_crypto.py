import unittest

import pytest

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


# ==========================================================================
# Known-answer self-check harness for the from-scratch primitives.
#
# These are SKIPPED until each primitive is implemented. To turn one on, delete
# its @pytest.mark.skip decorator and run `pytest tests/test_crypto.py`.
# A green KAT is strong evidence the maths is right.
# See docs/crypto_implementation_guide.md for the full specification.
# ==========================================================================


@pytest.mark.skip(reason="enable once the AES-128 primitive is implemented")
def test_aes_fips197_kat():
    """AES-128 encrypt-block against the FIPS-197 Appendix C.1 vector."""
    key = bytes.fromhex("000102030405060708090a0b0c0d0e0f")
    plaintext = bytes.fromhex("00112233445566778899aabbccddeeff")
    expected = bytes.fromhex("69c4e0d86a7b0430d8cdb78070b4c55a")

    round_keys = crypto.aes_key_expansion(key)
    assert crypto.aes_encrypt_block(plaintext, round_keys) == expected


@pytest.mark.skip(reason="enable once the single-DES primitive is implemented")
def test_des_kat():
    """Single-DES encrypt-block against the classic known-answer vector."""
    key = bytes.fromhex("133457799BBCDFF1")
    plaintext = bytes.fromhex("0123456789ABCDEF")
    expected = bytes.fromhex("85E813540F0AB405")

    subkeys = crypto.des_key_schedule(key)
    assert crypto.des_encrypt_block(plaintext, subkeys) == expected


@pytest.mark.skip(reason="enable once the RSA primitive is implemented")
def test_rsa_roundtrip():
    """RSA encrypt/decrypt round-trip on a short (sub-modulus) message."""
    message = b"secret-key-bytes"
    public, private = crypto.rsa_generate_keypair(bits=512)

    recovered = crypto.rsa_decrypt(crypto.rsa_encrypt(message, public), private)
    assert recovered == message


if __name__ == "__main__":
    unittest.main()
