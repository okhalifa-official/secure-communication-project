import unittest

from core.objectives import crypto


class GenerateKeyTests(unittest.TestCase):
    def setUp(self):
        crypto.set_algorithm("AES")

    def tearDown(self):
        crypto.set_algorithm("AES")

    def test_aes_key_length(self):
        self.assertEqual(len(crypto.generate_key("pw", "AES")), 16)

    def test_des_key_length(self):
        self.assertEqual(len(crypto.generate_key("pw", "DES")), 8)

    def test_passphrase_is_repeatable(self):
        self.assertEqual(crypto.generate_key("pw", "AES"),
                         crypto.generate_key("pw", "AES"))

    def test_random_key_differs_each_call(self):
        self.assertNotEqual(crypto.generate_key(None, "AES"),
                            crypto.generate_key(None, "AES"))

    def test_random_key_lengths(self):
        self.assertEqual(len(crypto.generate_key(None, "AES")), 16)
        self.assertEqual(len(crypto.generate_key(None, "DES")), 8)

    def test_default_algorithm_follows_active_algorithm(self):
        self.assertEqual(len(crypto.generate_key("pw")), 16)
        crypto.set_algorithm("DES")
        self.assertEqual(len(crypto.generate_key("pw")), 8)

    def test_new_call_salt_len(self):
        self.assertEqual(len(crypto.new_call_salt()), 8)


if __name__ == "__main__":
    unittest.main()
