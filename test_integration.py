"""
End-to-end integration tests for Cinder (Playfair & DES).

Checks that the three parts of the project work together:
  * Person 1 - crypto_engine.py & crypto_visualizer.py (Playfair & DES)
  * Person 2 - app.py, database.py, auth_hash.py (Flask API, SQLite, bcrypt, burn logic)
  * Person 3 - templates/ + static/main.js + static/visualizer.js

Run with:  python test_integration.py
"""

import glob
import io
import os
import re
import tempfile
import unittest
from datetime import datetime, timedelta, timezone

import app as app_module
import crypto_engine
import database

ROOT = os.path.dirname(os.path.abspath(__file__))


class IntegrationTestBase(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._tmp = tempfile.TemporaryDirectory()
        cls._orig_db = database.DB_PATH
        cls._orig_uploads = app_module.UPLOADS_DIR
        database.DB_PATH = os.path.join(cls._tmp.name, "test_drops.db")
        app_module.UPLOADS_DIR = os.path.join(cls._tmp.name, "uploads")
        os.makedirs(app_module.UPLOADS_DIR, exist_ok=True)
        database.init_db()

        app_module.app.config["TESTING"] = True
        cls.client = app_module.app.test_client()
        cls.keyword = "MONARCHY"
        cls.des_key = "133457799BBCDFF1"

    @classmethod
    def tearDownClass(cls):
        database.DB_PATH = cls._orig_db
        app_module.UPLOADS_DIR = cls._orig_uploads
        cls._tmp.cleanup()

    def create_playfair_drop(self, text, password=None, expire="5", keyword=None, max_reads="1"):
        data = {
            "algo": "PLAYFAIR",
            "type": "text",
            "text": text,
            "keyword": self.keyword if keyword is None else keyword,
            "expire_minutes": expire,
            "max_reads": max_reads,
        }
        if password:
            data["password"] = password
        resp = self.client.post("/api/drop", data=data, content_type="multipart/form-data")
        self.assertEqual(resp.status_code, 200, resp.get_data(as_text=True))
        return resp.get_json()

    def create_des_text_drop(self, text, password=None, expire="5", des_key=None, max_reads="1"):
        data = {
            "algo": "DES",
            "type": "text",
            "text": text,
            "des_key": self.des_key if des_key is None else des_key,
            "expire_minutes": expire,
            "max_reads": max_reads,
        }
        if password:
            data["password"] = password
        resp = self.client.post("/api/drop", data=data, content_type="multipart/form-data")
        self.assertEqual(resp.status_code, 200, resp.get_data(as_text=True))
        return resp.get_json()

    def create_des_file_drop(self, content, filename, password=None, des_key=None):
        data = {
            "algo": "DES",
            "type": "file",
            "file": (io.BytesIO(content), filename),
            "des_key": self.des_key if des_key is None else des_key,
            "expire_minutes": "5",
        }
        if password:
            data["password"] = password
        resp = self.client.post("/api/drop", data=data, content_type="multipart/form-data")
        self.assertEqual(resp.status_code, 200, resp.get_data(as_text=True))
        return resp.get_json()

    def uploads(self):
        return [f for f in os.listdir(app_module.UPLOADS_DIR) if f.endswith(".enc")]


class TestPages(IntegrationTestBase):
    def test_pages_render_with_correct_page_marker(self):
        for path, page in (
            ("/", "index"),
            ("/keys", "keys"),
            ("/visualizer", "visualizer"),
            ("/drop/some-id", "receive"),
        ):
            resp = self.client.get(path)
            self.assertEqual(resp.status_code, 200, path)
            html = resp.get_data(as_text=True)
            self.assertIn(f'data-page="{page}"', html)
            self.assertIn("/static/main.js", html)
            self.assertIn("/static/style.css", html)

    def test_static_assets_served(self):
        for path in ("/static/main.js", "/static/style.css", "/static/visualizer.js"):
            resp = self.client.get(path)
            self.assertEqual(resp.status_code, 200, path)
            resp.close()


class TestApiContract(IntegrationTestBase):
    def test_des_key_generation(self):
        resp = self.client.post("/api/keys/generate")
        self.assertEqual(resp.status_code, 200)
        data = resp.get_json()
        self.assertIn("des_key", data)
        self.assertRegex(data["des_key"], r"^[0-9A-F]{16}$")

    def test_playfair_text_full_lifecycle(self):
        secret = "Balloon drop at dawn"
        created = self.create_playfair_drop(secret)
        for field in ("drop_id", "algo", "link", "time_ms", "size_bytes"):
            self.assertIn(field, created)
        self.assertEqual(created["algo"], "PLAYFAIR")
        self.assertTrue(created["link"].endswith(f"/drop/{created['drop_id']}"))
        drop_id = created["drop_id"]

        info_resp = self.client.get(f"/api/drop/{drop_id}/info")
        self.assertEqual(info_resp.status_code, 200)
        info = info_resp.get_json()
        self.assertEqual(info["algo"], "PLAYFAIR")
        self.assertEqual(info["type"], "text")
        self.assertFalse(info["has_password"])
        for hidden in ("password_hash", "file_path", "encrypted_key", "iv"):
            self.assertNotIn(hidden, info)

        # Missing keyword -> 401 and drop survives
        bad = self.client.post(f"/api/drop/{drop_id}/unlock", json={"keyword": ""})
        self.assertEqual(bad.status_code, 401)
        self.assertEqual(self.client.get(f"/api/drop/{drop_id}/info").status_code, 200)

        ok = self.client.post(f"/api/drop/{drop_id}/unlock", json={"keyword": self.keyword})
        self.assertEqual(ok.status_code, 200)
        self.assertEqual(ok.get_json()["text"], crypto_engine.prepare_plaintext(secret))

        # Burned after 1 read
        self.assertEqual(
            self.client.post(f"/api/drop/{drop_id}/unlock", json={"keyword": self.keyword}).status_code,
            404,
        )
        self.assertEqual(self.client.get(f"/api/drop/{drop_id}/info").status_code, 404)

    def test_des_unicode_text_and_multi_read_lifecycle(self):
        secret = "Top secret: مرحبا بالعالم 2026!"
        created = self.create_des_text_drop(secret, des_key="CINDER77", max_reads="2")
        drop_id = created["drop_id"]

        # Wrong DES key -> 401 and drop is NOT burned
        bad = self.client.post(f"/api/drop/{drop_id}/unlock", json={"des_key": "WRONGKEY"})
        self.assertEqual(bad.status_code, 401)

        # Read 1 of 2
        ok1 = self.client.post(f"/api/drop/{drop_id}/unlock", json={"des_key": "CINDER77"})
        self.assertEqual(ok1.status_code, 200)
        self.assertEqual(ok1.get_json()["text"], secret)
        self.assertEqual(ok1.get_json()["remaining_reads"], 1)
        self.assertFalse(ok1.get_json()["burned"])

        # Read 2 of 2 -> burns
        ok2 = self.client.post(f"/api/drop/{drop_id}/unlock", json={"des_key": "CINDER77"})
        self.assertEqual(ok2.status_code, 200)
        self.assertEqual(ok2.get_json()["text"], secret)
        self.assertEqual(ok2.get_json()["remaining_reads"], 0)
        self.assertTrue(ok2.get_json()["burned"])

        self.assertEqual(self.client.get(f"/api/drop/{drop_id}/info").status_code, 404)

    def test_des_file_with_password_lifecycle(self):
        content = os.urandom(5000) + b"\x89PNG binary tail"
        created = self.create_des_file_drop(content, "../../evil report.pdf", password="hunter2")
        drop_id = created["drop_id"]
        self.assertIn(f"{drop_id}.enc", self.uploads())

        info = self.client.get(f"/api/drop/{drop_id}/info").get_json()
        self.assertEqual(info["type"], "file")
        self.assertEqual(info["algo"], "DES")
        self.assertTrue(info["has_password"])
        self.assertEqual(info["filename"], "evil_report.pdf")

        # Wrong password -> 401
        wrong_pw = self.client.post(
            f"/api/drop/{drop_id}/unlock", json={"password": "nope", "des_key": self.des_key}
        )
        self.assertEqual(wrong_pw.status_code, 401)
        self.assertIn(f"{drop_id}.enc", self.uploads())

        # Wrong DES key -> 401
        wrong_key = self.client.post(
            f"/api/drop/{drop_id}/unlock", json={"password": "hunter2", "des_key": "0000000000000000"}
        )
        self.assertEqual(wrong_key.status_code, 401)
        self.assertIn(f"{drop_id}.enc", self.uploads())

        ok = self.client.post(
            f"/api/drop/{drop_id}/unlock", json={"password": "hunter2", "des_key": self.des_key}
        )
        self.assertEqual(ok.status_code, 200)
        self.assertIn("attachment", ok.headers["Content-Disposition"])
        self.assertEqual(ok.data, content)
        ok.close()
        self.assertNotIn(f"{drop_id}.enc", self.uploads())

    def test_json_named_file_is_not_mistaken_for_text_response(self):
        content = b'{"hello": "world"}'
        drop_id = self.create_des_file_drop(content, "data.json")["drop_id"]
        ok = self.client.post(f"/api/drop/{drop_id}/unlock", json={"des_key": self.des_key})
        self.assertEqual(ok.status_code, 200)
        self.assertNotIn("application/json", ok.headers["Content-Type"])
        self.assertEqual(ok.data, content)
        ok.close()

    def test_expired_drop_is_destroyed(self):
        drop_id = self.create_playfair_drop("old news")["drop_id"]
        past = (datetime.now(timezone.utc) - timedelta(minutes=1)).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
        conn = database._get_connection()
        conn.execute("UPDATE drops SET expires_at = ? WHERE id = ?", (past, drop_id))
        conn.commit()
        conn.close()

        resp = self.client.get(f"/api/drop/{drop_id}/info")
        self.assertEqual(resp.status_code, 404)
        self.assertEqual(resp.get_json(), {"exists": False, "error": "Expired or already read"})
        self.assertNotIn(f"{drop_id}.enc", self.uploads())

    def test_benchmark_playfair_vs_des(self):
        before = sorted(self.uploads())
        resp = self.client.post(
            "/api/benchmark",
            data={"type": "text", "text": "benchmark me " * 100, "keyword": "MONARCHY"},
            content_type="multipart/form-data",
        )
        self.assertEqual(resp.status_code, 200)
        data = resp.get_json()
        for algo in ("playfair", "des"):
            self.assertIn(algo, data)
            self.assertIsInstance(data[algo]["time_ms"], (int, float))
            self.assertIsInstance(data[algo]["size_bytes"], int)
        self.assertNotIn("aes", data)
        self.assertEqual(sorted(self.uploads()), before)

    def test_visualizer_endpoint(self):
        for algo in ("PLAYFAIR", "DES"):
            resp = self.client.post(
                "/api/visualize",
                json={"message": "Hide the gold!", "algo": algo},
            )
            self.assertEqual(resp.status_code, 200)
            payload = resp.get_json()
            self.assertEqual(payload["algo"], algo)
            self.assertIn("encrypt", payload["modes"])
            self.assertIn("decrypt", payload["modes"])

        for removed in ("AES", "RSA", "VERNAM", "HASHING"):
            bad = self.client.post(
                "/api/visualize",
                json={"message": "Hide the gold!", "algo": removed},
            )
            self.assertEqual(bad.status_code, 400)

    def test_removed_algorithms_and_bad_requests_rejected(self):
        for removed in ("AES", "RSA", "VERNAM", "ROT13"):
            bad = self.client.post("/api/drop", data={"algo": removed, "type": "text", "text": "hello"})
            self.assertEqual(bad.status_code, 400)

        pf_file = self.client.post(
            "/api/drop",
            data={
                "algo": "PLAYFAIR",
                "type": "file",
                "file": (io.BytesIO(b"abc"), "a.txt"),
                "keyword": "MONARCHY",
            },
            content_type="multipart/form-data",
        )
        self.assertEqual(pf_file.status_code, 400)

        bad_des_key = self.client.post(
            "/api/drop",
            data={"algo": "DES", "type": "text", "text": "hello", "des_key": "short"},
        )
        self.assertEqual(bad_des_key.status_code, 400)


class TestFrontendWiring(unittest.TestCase):
    """Static checks that main.js and visualizer.js match the templates and backend contract."""

    @classmethod
    def setUpClass(cls):
        with open(os.path.join(ROOT, "static", "main.js"), encoding="utf-8") as fh:
            cls.js = fh.read()
        with open(os.path.join(ROOT, "static", "visualizer.js"), encoding="utf-8") as fh:
            cls.viz_js = fh.read()
        cls.html = ""
        for path in glob.glob(os.path.join(ROOT, "templates", "*.html")):
            with open(path, encoding="utf-8") as fh:
                cls.html += fh.read()

    def test_mock_mode_disabled(self):
        self.assertRegex(self.js, r"const USE_MOCK = false;")

    def test_every_element_id_used_in_js_exists(self):
        ids = set(re.findall(r"\$\('#([A-Za-z0-9_-]+)'", self.js))
        ids |= set(re.findall(r"'([A-Za-z]+(?:View|Card|Form|Result))'", self.js))
        ids |= set(re.findall(r"\$\('([A-Za-z0-9_-]+)'\)", self.viz_js))
        missing = sorted(i for i in ids if f'id="{i}"' not in self.html)
        self.assertEqual(missing, [])

    def test_js_reads_backend_field_names(self):
        for field in ("size_bytes", "time_ms", "des_key", "has_password", "expires_at", "drop_id"):
            used = f"'{field}'" in self.js or f".{field}" in self.js
            self.assertTrue(used, f"main.js never reads backend field {field!r}")

    def test_js_endpoints_match_flask_routes(self):
        rules = {r.rule for r in app_module.app.url_map.iter_rules()}
        for endpoint in ("/api/keys/generate", "/api/drop", "/api/benchmark"):
            self.assertIn(endpoint, self.js)
            self.assertIn(endpoint, rules)
        self.assertIn("/api/visualize", self.viz_js)
        self.assertIn("/api/visualize", rules)
        self.assertIn("/api/drop/<drop_id>/info", rules)
        self.assertIn("/api/drop/<drop_id>/unlock", rules)


if __name__ == "__main__":
    unittest.main(verbosity=2)
