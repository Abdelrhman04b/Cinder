# Owner: Person 1 (Crypto)

import unittest


class CryptoEngineTests(unittest.TestCase):
    def test_aes(self):
        self.skipTest("TODO: add AES encryption and decryption tests")

    def test_des(self):
        self.skipTest("TODO: add DES encryption and decryption tests")

    def test_vernam(self):
        self.skipTest("TODO: add Vernam encryption and decryption tests")

    def test_file_bytes_round_trip(self):
        self.skipTest("TODO: add a file-bytes encryption round-trip test")

    def test_wrong_key_error_handling(self):
        self.skipTest("TODO: add wrong-key error handling test")


if __name__ == "__main__":
    unittest.main()
