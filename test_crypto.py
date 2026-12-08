# Owner: Person 1 (Crypto)
# Unit tests for Playfair and DES implementations (no crypto libraries).

import ast
import os
import unittest

import crypto_engine
import crypto_visualizer

ROOT = os.path.dirname(os.path.abspath(__file__))


class NoCryptoLibraryTests(unittest.TestCase):
    """Ensure no external encryption/decryption libraries are imported."""

    FORBIDDEN_MODULES = {"Crypto", "Cryptodome", "cryptography", "nacl", "OpenSSL"}

    def _imported_top_modules(self, filename: str) -> set[str]:
        with open(os.path.join(ROOT, filename), encoding="utf-8") as fh:
            tree = ast.parse(fh.read(), filename=filename)
        mods = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    mods.add(alias.name.split(".")[0])
            elif isinstance(node, ast.ImportFrom) and node.module:
                mods.add(node.module.split(".")[0])
        return mods

    def test_no_crypto_libraries_imported(self):
        for fname in ("crypto_engine.py", "crypto_visualizer.py", "app.py"):
            imported = self._imported_top_modules(fname)
            self.assertTrue(
                imported.isdisjoint(self.FORBIDDEN_MODULES),
                f"{fname} imports forbidden crypto library: {imported & self.FORBIDDEN_MODULES}",
            )


class PlayfairTests(unittest.TestCase):
    def test_known_vector_balloon(self):
        encrypted = crypto_engine.playfair_encrypt("balloon", "MONARCHY")
        self.assertEqual(encrypted["ciphertext"], "IBSUPMNA")
        self.assertEqual(
            crypto_engine.playfair_decrypt("IBSUPMNA", "MONARCHY"), "BALXLOON"
        )
        self.assertIsInstance(encrypted["time_ms"], float)
        self.assertGreaterEqual(encrypted["time_ms"], 0.0)
        self.assertEqual(
            encrypted["size_bytes"], len(encrypted["ciphertext"].encode("utf-8"))
        )

    def test_wikipedia_vector(self):
        plaintext = "Hide the gold in the tree stump"
        encrypted = crypto_engine.playfair_encrypt(plaintext, "playfair example")
        self.assertEqual(encrypted["ciphertext"], "BMODZBXDNABEKUDMUIXMMOUVIF")
        decrypted = crypto_engine.playfair_decrypt(
            encrypted["ciphertext"], "Playfair Example"
        )
        self.assertEqual(decrypted, crypto_engine.prepare_plaintext(plaintext))

    def test_keyword_rules(self):
        square = crypto_engine.build_square("jJ mon mon")
        flat = "".join("".join(row) for row in square)
        self.assertEqual(len(flat), 25)
        self.assertNotIn("J", flat)
        self.assertEqual(flat[:4], "IMON")
        self.assertEqual(len(set(flat)), 25)

    def test_double_x_uses_z_filler(self):
        self.assertEqual(crypto_engine.prepare_plaintext("XX"), "XZXZ")
        enc = crypto_engine.playfair_encrypt("XX", "MONARCHY")
        dec = crypto_engine.playfair_decrypt(enc["ciphertext"], "MONARCHY")
        self.assertEqual(dec, "XZXZ")

    def test_round_trip_inserts_fillers(self):
        samples = ["Hello", "ATTACK AT DAWN", "Jazz"]
        for text in samples:
            with self.subTest(text=text):
                encrypted = crypto_engine.playfair_encrypt(text, "CIPHER")
                decrypted = crypto_engine.playfair_decrypt(
                    encrypted["ciphertext"], "cipher"
                )
                self.assertEqual(decrypted, crypto_engine.prepare_plaintext(text))

    def test_wrong_keyword_changes_output(self):
        encrypted = crypto_engine.playfair_encrypt("SECRET", "MONARCHY")
        wrong = crypto_engine.playfair_decrypt(encrypted["ciphertext"], "OTHER")
        self.assertNotEqual(wrong, crypto_engine.prepare_plaintext("SECRET"))

    def test_rejects_bad_input(self):
        with self.assertRaises(ValueError):
            crypto_engine.playfair_encrypt("12345", "MONARCHY")
        with self.assertRaises(ValueError):
            crypto_engine.playfair_encrypt("Hello", "123")
        with self.assertRaises(ValueError):
            crypto_engine.playfair_encrypt("Hello", "")
        with self.assertRaises(ValueError):
            crypto_engine.playfair_decrypt("ABC", "MONARCHY")
        with self.assertRaises(ValueError):
            crypto_engine.playfair_decrypt("", "MONARCHY")


class DesTests(unittest.TestCase):
    def test_nist_fips_46_3_known_vectors(self):
        vectors = [
            # Classic Grabbe / FIPS textbook vector
            ("133457799BBCDFF1", "0123456789ABCDEF", "85E813540F0AB405"),
            # NBS / NIST SP 800-17 variable plaintext & key vectors
            ("0000000000000000", "0000000000000000", "8CA64DE9C1B123A7"),
            ("FFFFFFFFFFFFFFFF", "FFFFFFFFFFFFFFFF", "7359B2163E4EDC58"),
            ("3000000000000000", "1000000000000001", "958E6E627A05557B"),
            ("0101010101010101", "95F8A5E5DD31D900", "8000000000000000"),
            ("0E329232EA6D0D73", "8787878787878787", "0000000000000000"),
        ]
        for key_hex, pt_hex, ct_hex in vectors:
            with self.subTest(key=key_hex, pt=pt_hex):
                pt = bytes.fromhex(pt_hex)
                expected_ct = bytes.fromhex(ct_hex)
                enc_blk = crypto_engine.des_encrypt_block(pt, key_hex)
                self.assertEqual(enc_blk, expected_ct)
                dec_blk = crypto_engine.des_decrypt_block(enc_blk, key_hex)
                self.assertEqual(dec_blk, pt)

    def test_cbc_known_multi_block_vector(self):
        # NIST FIPS 81 DES-CBC standard test vector:
        # Key = 0123456789ABCDEF, IV = 1234567890ABCDEF
        # Plaintext (24 bytes): "Now is the time for all "
        key_hex = "0123456789ABCDEF"
        iv_hex = "1234567890ABCDEF"
        pt = b"Now is the time for all "
        expected_first_3_blocks = bytes.fromhex(
            "E5C7CDDE872BF27C43E934008C389C0F683788499A7C05F6"
        )
        res = crypto_engine.des_encrypt(pt, key_hex, iv=iv_hex)
        # First 24 bytes correspond to the 3 plaintext blocks (followed by 8-byte PKCS#7 pad block)
        self.assertEqual(res["ciphertext"][:24], expected_first_3_blocks)
        self.assertEqual(res["size_bytes"], 32)
        recovered = crypto_engine.des_decrypt(
            res["ciphertext"], key_hex, res["iv"], res["key_check"]
        )
        self.assertEqual(recovered, pt)

    def test_des_unicode_and_binary_round_trip(self):
        key = crypto_engine.generate_des_key()
        self.assertEqual(len(key), 16)

        unicode_msg = "Top secret: مرحبا بالعالم 🔥 12345!"
        enc_txt = crypto_engine.des_encrypt(unicode_msg, key)
        dec_txt = crypto_engine.des_decrypt(
            enc_txt["ciphertext"], key, enc_txt["iv"], enc_txt["key_check"]
        )
        self.assertEqual(dec_txt.decode("utf-8"), unicode_msg)

        # Test all boundary lengths around 8-byte blocks + binary payload
        for length in [1, 7, 8, 9, 15, 16, 17, 4096]:
            blob = os.urandom(length)
            enc = crypto_engine.des_encrypt(blob, "CINDER77")
            dec = crypto_engine.des_decrypt(
                enc["ciphertext"], "CINDER77", enc["iv"], enc["key_check"]
            )
            self.assertEqual(dec, blob)

    def test_des_wrong_key_and_bad_inputs_rejected(self):
        enc = crypto_engine.des_encrypt(b"Sensitive payload", "SECRET01")
        with self.assertRaises(ValueError):
            crypto_engine.des_decrypt(
                enc["ciphertext"], "SECRET02", enc["iv"], enc["key_check"]
            )
        with self.assertRaises(ValueError):
            crypto_engine.des_encrypt(b"hello", "short")
        with self.assertRaises(ValueError):
            crypto_engine.des_encrypt(b"", "SECRET01")
        with self.assertRaises(ValueError):
            crypto_engine.pkcs7_unpad(b"\x01\x02\x03\x04\x05\x06\x07\x03", 8)

    def test_visualizer_traces_both_algorithms(self):
        pf_trace = crypto_visualizer.build_visualization(
            "Hide the gold", "PLAYFAIR", key="MONARCHY"
        )
        self.assertEqual(pf_trace["algo"], "PLAYFAIR")
        self.assertEqual(
            pf_trace["summary"]["recovered_text"],
            crypto_engine.prepare_plaintext("Hide the gold"),
        )

        des_trace = crypto_visualizer.build_visualization(
            "Hello Cinder!", "DES", key="133457799BBCDFF1"
        )
        self.assertEqual(des_trace["algo"], "DES")
        self.assertEqual(des_trace["summary"]["recovered_text"], "Hello Cinder!")

        for removed in ("RSA", "AES", "VERNAM", "HASHING", "SHA256"):
            with self.assertRaises(ValueError):
                crypto_visualizer.build_visualization("Hello", removed)


if __name__ == "__main__":
    unittest.main()
