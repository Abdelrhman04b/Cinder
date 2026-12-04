# Owner: Person 2 (Backend)

import base64
from datetime import datetime, timedelta
import hashlib
import io
import os
import secrets
import time
import uuid

from flask import Flask, render_template, request, send_file
from werkzeug.utils import secure_filename

import auth_hash
import crypto_engine
import crypto_visualizer
import database

UPLOADS_DIR = "uploads"

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 16 * 1024 * 1024  # 16 MB

os.makedirs(UPLOADS_DIR, exist_ok=True)
database.init_db()


# ---------------------------------------------------------------------------
# Temporary Crypto Stubs (used automatically until crypto_engine is merged)
# Matches Member 1's exact function signatures in crypto_engine.py.
# ---------------------------------------------------------------------------
def _extract_stub_key_tag(pem: str, expected_header: str) -> str:
    if not pem or not isinstance(pem, str):
        raise ValueError("Invalid key format")
    stripped = pem.strip()
    if stripped.startswith(expected_header):
        lines = [line.strip() for line in stripped.splitlines() if line.strip()]
        if len(lines) >= 3:
            return hashlib.sha256(lines[1].encode("utf-8")).hexdigest()[:16]
    if "BEGIN" not in stripped:
        raise ValueError("Invalid PEM key")
    return hashlib.sha256(stripped.encode("utf-8")).hexdigest()[:16]


def _stub_generate_rsa_keys() -> dict:
    token = secrets.token_hex(16)
    public_key = f"-----BEGIN PUBLIC KEY-----\n{token}\n-----END PUBLIC KEY-----"
    private_key = f"-----BEGIN PRIVATE KEY-----\n{token}\n-----END PRIVATE KEY-----"
    return {"public_key": public_key, "private_key": private_key}


def _stub_hybrid_encrypt(data: bytes, public_key_pem: str, algo: str = "AES") -> dict:
    start = time.perf_counter()
    algo_upper = algo.upper()
    if algo_upper not in ("AES", "DES"):
        raise ValueError(f"Unsupported algorithm: {algo}")
    key_tag = _extract_stub_key_tag(public_key_pem, "-----BEGIN PUBLIC KEY-----")
    key_len = 16 if algo_upper == "AES" else 8
    iv_len = 16 if algo_upper == "AES" else 8
    sym_key = secrets.token_bytes(key_len)
    iv_bytes = secrets.token_bytes(iv_len)

    keystream = (sym_key * ((len(data) // len(sym_key)) + 1))[: len(data)]
    ciphertext = bytes(b ^ k for b, k in zip(data, keystream))
    block_size = 16 if algo_upper == "AES" else 8
    pad_len = block_size - (len(ciphertext) % block_size)
    padded_ciphertext = ciphertext + bytes([pad_len] * pad_len)

    enc_key_payload = f"{algo_upper}:{key_tag}:{base64.b64encode(sym_key).decode('ascii')}"
    encrypted_key = base64.b64encode(enc_key_payload.encode("ascii")).decode("ascii")
    iv_b64 = base64.b64encode(iv_bytes).decode("ascii")
    elapsed_ms = round((time.perf_counter() - start) * 1000, 4)
    return {
        "ciphertext": padded_ciphertext,
        "encrypted_key": encrypted_key,
        "iv": iv_b64,
        "time_ms": elapsed_ms,
        "size_bytes": len(padded_ciphertext),
    }


def _stub_hybrid_decrypt(
    ciphertext: bytes,
    encrypted_key: str,
    iv: str,
    private_key_pem: str,
    algo: str = "AES",
) -> bytes:
    if not ciphertext or not encrypted_key or not iv:
        raise ValueError("Missing decryption parameters")
    priv_tag = _extract_stub_key_tag(private_key_pem, "-----BEGIN PRIVATE KEY-----")
    try:
        decoded = base64.b64decode(encrypted_key.encode("ascii")).decode("ascii")
        stored_algo, pub_tag, sym_key_b64 = decoded.split(":", 2)
        sym_key = base64.b64decode(sym_key_b64.encode("ascii"))
        base64.b64decode(iv.encode("ascii"))
    except Exception as exc:
        raise ValueError("Corrupted encrypted key or IV") from exc

    if stored_algo != algo.upper() or priv_tag != pub_tag:
        raise ValueError("Invalid private key")

    pad_len = ciphertext[-1]
    block_size = 16 if algo.upper() == "AES" else 8
    if pad_len < 1 or pad_len > block_size or ciphertext[-pad_len:] != bytes([pad_len] * pad_len):
        raise ValueError("Invalid ciphertext padding")
    raw_cipher = ciphertext[:-pad_len]
    keystream = (sym_key * ((len(raw_cipher) // len(sym_key)) + 1))[: len(raw_cipher)]
    return bytes(b ^ k for b, k in zip(raw_cipher, keystream))


def _stub_vernam_encrypt(text: str) -> dict:
    start = time.perf_counter()
    data = text.encode("utf-8")
    key_bytes = secrets.token_bytes(len(data))
    cipher_bytes = bytes(b ^ k for b, k in zip(data, key_bytes))
    elapsed_ms = round((time.perf_counter() - start) * 1000, 4)
    return {
        "ciphertext": cipher_bytes.hex(),
        "key": key_bytes.hex(),
        "time_ms": elapsed_ms,
    }


def _stub_vernam_decrypt(ciphertext: str, key: str) -> str:
    if not isinstance(ciphertext, str) or not isinstance(key, str):
        raise ValueError("Invalid Vernam inputs")
    try:
        cipher_bytes = bytes.fromhex(ciphertext)
        key_bytes = bytes.fromhex(key)
    except ValueError as exc:
        raise ValueError("Invalid Vernam hex encoding") from exc
    if len(cipher_bytes) != len(key_bytes):
        raise ValueError("Vernam key length mismatch")
    plain_bytes = bytes(c ^ k for c, k in zip(cipher_bytes, key_bytes))
    try:
        return plain_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ValueError("Decryption produced invalid UTF-8 text") from exc


def _generate_rsa_keys() -> dict:
    try:
        return crypto_engine.generate_rsa_keys()
    except NotImplementedError:
        return _stub_generate_rsa_keys()


def _hybrid_encrypt(data: bytes, public_key_pem: str, algo: str = "AES") -> dict:
    try:
        return crypto_engine.hybrid_encrypt(data, public_key_pem, algo=algo)
    except NotImplementedError:
        return _stub_hybrid_encrypt(data, public_key_pem, algo=algo)


def _hybrid_decrypt(
    ciphertext: bytes,
    encrypted_key: str,
    iv: str,
    private_key_pem: str,
    algo: str = "AES",
) -> bytes:
    try:
        return crypto_engine.hybrid_decrypt(
            ciphertext, encrypted_key, iv, private_key_pem, algo=algo
        )
    except NotImplementedError:
        return _stub_hybrid_decrypt(
            ciphertext, encrypted_key, iv, private_key_pem, algo=algo
        )


def _vernam_encrypt(text: str) -> dict:
    try:
        return crypto_engine.vernam_encrypt(text)
    except NotImplementedError:
        return _stub_vernam_encrypt(text)


def _vernam_decrypt(ciphertext: str, key: str) -> str:
    try:
        return crypto_engine.vernam_decrypt(ciphertext, key)
    except NotImplementedError:
        return _stub_vernam_decrypt(ciphertext, key)


# ---------------------------------------------------------------------------
# Payload Helpers
# ---------------------------------------------------------------------------
def _extract_payload_from_request():
    """Extract (content_type, payload_bytes, text_str, sanitized_filename) from multipart form."""
    content_type = (request.form.get("type") or "").strip().lower()
    if content_type not in ("text", "file"):
        raise ValueError("Invalid 'type'; must be 'text' or 'file'")

    if content_type == "text":
        text_value = request.form.get("text")
        if text_value is None or text_value == "":
            raise ValueError("Missing 'text' payload")
        return content_type, text_value.encode("utf-8"), text_value, None

    uploaded_file = request.files.get("file")
    if uploaded_file is None or not uploaded_file.filename:
        raise ValueError("Missing 'file' upload")

    filename = secure_filename(uploaded_file.filename) or "download.bin"
    payload_bytes = uploaded_file.read()
    return content_type, payload_bytes, None, filename


@app.errorhandler(413)
def request_entity_too_large(_error):
    return {"error": "Uploaded payload exceeds the 16 MB limit"}, 413


# ---------------------------------------------------------------------------
# Template Page Routes
# ---------------------------------------------------------------------------
@app.get("/")
def index():
    return render_template("index.html")


@app.get("/keys")
def keys():
    return render_template("keys.html")


@app.get("/visualizer")
def visualizer():
    return render_template("visualizer.html")


@app.get("/drop/<drop_id>")
def receive_drop(drop_id: str):
    return render_template("receive.html", drop_id=drop_id)


# ---------------------------------------------------------------------------
# REST API Endpoints
# ---------------------------------------------------------------------------
@app.post("/api/keys/generate")
def generate_keys():
    key_pair = _generate_rsa_keys()
    return key_pair, 200


@app.post("/api/drop")
def create_drop():
    algo = (request.form.get("algo") or "").strip().upper()
    if algo not in ("AES", "DES", "VERNAM"):
        return {"error": "Invalid 'algo'; must be 'AES', 'DES', or 'VERNAM'"}, 400

    has_parts = "expire_days" in request.form or "expire_hours" in request.form
    try:
        if has_parts:
            expire_days = int(request.form.get("expire_days", "0") or "0")
            expire_hours = int(request.form.get("expire_hours", "0") or "0")
            expire_mins = int(request.form.get("expire_minutes", "0") or "0")
            if expire_days < 0 or expire_hours < 0 or expire_mins < 0:
                raise ValueError
            expire_minutes = expire_days * 1440 + expire_hours * 60 + expire_mins
        else:
            expire_minutes = int(request.form.get("expire_minutes", "60"))
        if expire_minutes <= 0 or expire_minutes > 365 * 1440:
            raise ValueError
    except (ValueError, TypeError):
        return {
            "error": "Expiration time must be between 1 minute and 365 days"
        }, 400

    max_reads_raw = request.form.get("max_reads", "1")
    try:
        max_reads = int(max_reads_raw)
        if max_reads < 1 or max_reads > 1000:
            raise ValueError
    except (ValueError, TypeError):
        return {"error": "'max_reads' must be an integer between 1 and 1000"}, 400

    try:
        content_type, payload_bytes, text_value, filename = _extract_payload_from_request()
    except ValueError as exc:
        return {"error": str(exc)}, 400

    vernam_key = None
    encrypted_key = None
    iv = None

    try:
        if algo in ("AES", "DES"):
            public_key = (request.form.get("public_key") or "").strip()
            if not public_key:
                return {"error": "'public_key' is required for AES and DES"}, 400
            enc_result = _hybrid_encrypt(payload_bytes, public_key, algo=algo)
            encrypted_bytes = enc_result["ciphertext"]
            encrypted_key = enc_result["encrypted_key"]
            iv = enc_result["iv"]
            time_ms = enc_result["time_ms"]
            size_bytes = enc_result.get("size_bytes", len(encrypted_bytes))
        else:
            if content_type == "text":
                plain_text = text_value
            else:
                try:
                    plain_text = payload_bytes.decode("utf-8")
                except UnicodeDecodeError:
                    return {"error": "VERNAM cipher requires UTF-8 text content"}, 400
            enc_result = _vernam_encrypt(plain_text)
            raw_cipher = enc_result["ciphertext"]
            encrypted_bytes = (
                raw_cipher.encode("utf-8") if isinstance(raw_cipher, str) else raw_cipher
            )
            vernam_key = enc_result["key"]
            time_ms = enc_result["time_ms"]
            size_bytes = enc_result.get("size_bytes", len(encrypted_bytes))
    except ValueError as exc:
        return {"error": str(exc)}, 400

    drop_id = str(uuid.uuid4())
    os.makedirs(UPLOADS_DIR, exist_ok=True)
    file_path = os.path.join(UPLOADS_DIR, f"{drop_id}.enc")
    with open(file_path, "wb") as enc_file:
        enc_file.write(encrypted_bytes)

    password = request.form.get("password")
    password_hash = auth_hash.hash_password(password) if password else None

    now_utc = datetime.utcnow()
    created_at = now_utc.isoformat() + "Z"
    expires_at = (now_utc + timedelta(minutes=expire_minutes)).isoformat() + "Z"

    database.save_drop(
        {
            "id": drop_id,
            "algo": algo,
            "content_type": content_type,
            "filename": filename,
            "file_path": file_path,
            "encrypted_key": encrypted_key,
            "iv": iv,
            "password_hash": password_hash,
            "expires_at": expires_at,
            "created_at": created_at,
            "max_reads": max_reads,
            "remaining_reads": max_reads,
        }
    )

    response = {
        "drop_id": drop_id,
        "link": f"{request.host_url.rstrip('/')}/drop/{drop_id}",
        "time_ms": time_ms,
        "size_bytes": size_bytes,
        "max_reads": max_reads,
        "expires_at": expires_at,
    }
    if algo == "VERNAM":
        response["vernam_key"] = vernam_key

    return response, 200


@app.get("/api/drop/<drop_id>/info")
def drop_info(drop_id: str):
    database.cleanup_expired()
    drop = database.get_drop(drop_id)
    if drop is None:
        return {"exists": False, "error": "Expired or already read"}, 404

    return {
        "exists": True,
        "algo": drop["algo"],
        "type": drop["content_type"],
        "filename": drop["filename"],
        "has_password": bool(drop["password_hash"]),
        "expires_at": drop["expires_at"],
        "max_reads": int(drop.get("max_reads", 1)),
        "remaining_reads": int(drop.get("remaining_reads", 1)),
    }, 200


@app.post("/api/drop/<drop_id>/unlock")
def unlock_drop(drop_id: str):
    database.cleanup_expired()
    drop = database.get_drop(drop_id)
    if drop is None:
        return {"error": "Expired or already read"}, 404

    body = request.get_json(silent=True) or {}

    # Step 1: Password verification (do NOT delete drop on failure)
    if drop["password_hash"]:
        submitted_password = body.get("password")
        if not auth_hash.verify_password(submitted_password, drop["password_hash"]):
            return {"error": "Invalid password or decryption key"}, 401

    # Step 2: Decryption (do NOT delete drop on failure)
    file_path = drop["file_path"]
    if not file_path or not os.path.exists(file_path):
        database.delete_drop(drop_id)
        return {"error": "Expired or already read"}, 404

    with open(file_path, "rb") as enc_file:
        ciphertext_bytes = enc_file.read()

    algo = drop["algo"]
    content_type = drop["content_type"]

    try:
        if algo in ("AES", "DES"):
            private_key = body.get("private_key")
            if not private_key or not isinstance(private_key, str):
                raise ValueError("Missing private key")
            decrypted_bytes = _hybrid_decrypt(
                ciphertext_bytes,
                drop["encrypted_key"],
                drop["iv"],
                private_key,
                algo=algo,
            )
            if content_type == "text":
                decrypted_text = decrypted_bytes.decode("utf-8")
        else:
            vernam_key = body.get("vernam_key")
            if not vernam_key or not isinstance(vernam_key, str):
                raise ValueError("Missing Vernam key")
            ciphertext_str = ciphertext_bytes.decode("utf-8")
            decrypted_text = _vernam_decrypt(ciphertext_str, vernam_key)
            if content_type == "file":
                decrypted_bytes = decrypted_text.encode("utf-8")
    except (ValueError, TypeError):
        return {"error": "Invalid password or decryption key"}, 401

    # Step 3: Decrement remaining reads; burn (delete file + SQLite row) when 0 remain
    remaining_reads = database.consume_read(drop_id)
    burned = remaining_reads <= 0

    # Step 4: Deliver decrypted payload
    if content_type == "text":
        return {
            "text": decrypted_text,
            "remaining_reads": remaining_reads,
            "burned": burned,
        }, 200

    download_name = drop["filename"] or "download.bin"
    resp = send_file(
        io.BytesIO(decrypted_bytes),
        as_attachment=True,
        download_name=download_name,
    )
    resp.headers["X-Remaining-Reads"] = str(remaining_reads)
    resp.headers["X-Burned"] = "true" if burned else "false"
    return resp


@app.post("/api/benchmark")
def benchmark():
    try:
        _content_type, payload_bytes, _text_value, _filename = _extract_payload_from_request()
    except ValueError as exc:
        return {"error": str(exc)}, 400

    public_key = (request.form.get("public_key") or "").strip()
    if not public_key:
        public_key = _generate_rsa_keys()["public_key"]

    try:
        aes_result = _hybrid_encrypt(payload_bytes, public_key, algo="AES")
        des_result = _hybrid_encrypt(payload_bytes, public_key, algo="DES")
    except ValueError as exc:
        return {"error": str(exc)}, 400

    return {
        "aes": {
            "time_ms": aes_result["time_ms"],
            "size_bytes": aes_result.get("size_bytes", len(aes_result["ciphertext"])),
        },
        "des": {
            "time_ms": des_result["time_ms"],
            "size_bytes": des_result.get("size_bytes", len(des_result["ciphertext"])),
        },
    }, 200


@app.post("/api/visualize")
def visualize_algorithm():
    body = request.get_json(silent=True) or {}
    message = body.get("message")
    algo = body.get("algo", "DES")
    try:
        result = crypto_visualizer.build_visualization(message, algo)
    except ValueError as exc:
        return {"error": str(exc)}, 400
    return result, 200


if __name__ == "__main__":
    app.run()

