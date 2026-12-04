# Owner: Person 2 (Backend)

from datetime import datetime, timedelta
import io
import os
import uuid

from flask import Flask, render_template, request, send_file
from werkzeug.utils import secure_filename

import auth_hash
import crypto_engine
import database

UPLOADS_DIR = "uploads"

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 16 * 1024 * 1024  # 16 MB

os.makedirs(UPLOADS_DIR, exist_ok=True)
database.init_db()


# ---------------------------------------------------------------------------
# Crypto Engine (Person 1) - real implementations, stubs removed after merge
# ---------------------------------------------------------------------------
_generate_rsa_keys = crypto_engine.generate_rsa_keys
_hybrid_encrypt = crypto_engine.hybrid_encrypt
_hybrid_decrypt = crypto_engine.hybrid_decrypt
_vernam_encrypt = crypto_engine.vernam_encrypt
_vernam_decrypt = crypto_engine.vernam_decrypt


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

    expire_raw = request.form.get("expire_minutes", "60")
    try:
        expire_minutes = int(expire_raw)
        if expire_minutes <= 0:
            raise ValueError
    except (ValueError, TypeError):
        return {"error": "'expire_minutes' must be a positive integer"}, 400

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
        }
    )

    response = {
        "drop_id": drop_id,
        "link": f"/drop/{drop_id}",
        "time_ms": time_ms,
        "size_bytes": size_bytes,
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

    # Step 3: Burn-After-Reading destruction (delete file + SQLite row)
    database.delete_drop(drop_id)

    # Step 4: Deliver decrypted payload
    if content_type == "text":
        return {"text": decrypted_text}, 200

    download_name = drop["filename"] or "download.bin"
    return send_file(
        io.BytesIO(decrypted_bytes),
        mimetype="application/octet-stream",
        as_attachment=True,
        download_name=download_name,
    )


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


if __name__ == "__main__":
    app.run()

