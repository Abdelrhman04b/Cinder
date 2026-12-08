# Owner: Person 2 (Backend)

from datetime import datetime, timedelta, timezone
import io
import os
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
    if not payload_bytes:
        raise ValueError("Uploaded file cannot be empty")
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
def generate_key():
    """Generate a random 64-bit (16-hex-char) DES key."""
    return {"des_key": crypto_engine.generate_des_key()}, 200


@app.post("/api/drop")
def create_drop():
    algo = (request.form.get("algo") or "").strip().upper()
    if algo not in ("PLAYFAIR", "DES"):
        return {"error": "Invalid 'algo'; must be 'PLAYFAIR' or 'DES'"}, 400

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

    iv_hex = None
    key_check = None

    if algo == "PLAYFAIR":
        if content_type != "text":
            return {
                "error": "Playfair encrypts letters only. Switch to DES to encrypt files."
            }, 400
        keyword = (request.form.get("keyword")
                   or request.form.get("key") or "").strip()
        if not keyword:
            return {"error": "'keyword' is required for Playfair"}, 400
        try:
            enc_result = crypto_engine.playfair_encrypt(text_value, keyword)
        except ValueError as exc:
            return {"error": str(exc)}, 400
        encrypted_bytes = enc_result["ciphertext"].encode("utf-8")
    else:  # DES
        des_key = request.form.get("des_key") or request.form.get("key") or ""
        if not des_key or not des_key.strip():
            return {
                "error": "'des_key' is required for DES (8 characters or 16 hex characters)"
            }, 400
        try:
            enc_result = crypto_engine.des_encrypt(payload_bytes, des_key)
        except ValueError as exc:
            return {"error": str(exc)}, 400
        encrypted_bytes = enc_result["ciphertext"]
        iv_hex = enc_result["iv"]
        key_check = enc_result["key_check"]

    time_ms = enc_result["time_ms"]
    size_bytes = enc_result.get("size_bytes", len(encrypted_bytes))

    drop_id = str(uuid.uuid4())
    os.makedirs(UPLOADS_DIR, exist_ok=True)
    file_path = os.path.join(UPLOADS_DIR, f"{drop_id}.enc")
    with open(file_path, "wb") as enc_file:
        enc_file.write(encrypted_bytes)

    password = request.form.get("password")
    password_hash = auth_hash.hash_password(password) if password else None

    now_utc = datetime.now(timezone.utc)
    created_at = now_utc.strftime("%Y-%m-%dT%H:%M:%S.%fZ")
    expires_at = (now_utc + timedelta(minutes=expire_minutes)).strftime(
        "%Y-%m-%dT%H:%M:%S.%fZ"
    )

    database.save_drop(
        {
            "id": drop_id,
            "algo": algo,
            "content_type": content_type,
            "filename": filename,
            "file_path": file_path,
            "encrypted_key": key_check,
            "iv": iv_hex,
            "password_hash": password_hash,
            "expires_at": expires_at,
            "created_at": created_at,
            "max_reads": max_reads,
            "remaining_reads": max_reads,
        }
    )

    response = {
        "drop_id": drop_id,
        "algo": algo,
        "link": f"{request.host_url.rstrip('/')}/drop/{drop_id}",
        "time_ms": time_ms,
        "size_bytes": size_bytes,
        "max_reads": max_reads,
        "expires_at": expires_at,
    }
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

    content_type = drop["content_type"]
    algo = (drop["algo"] or "").upper()

    try:
        if algo == "PLAYFAIR":
            keyword = body.get("keyword") or body.get("key")
            if not keyword or not isinstance(keyword, str):
                raise ValueError("Missing Playfair keyword")
            ciphertext_str = ciphertext_bytes.decode("utf-8")
            decrypted_text = crypto_engine.playfair_decrypt(
                ciphertext_str, keyword)
            decrypted_bytes = decrypted_text.encode("utf-8")
        elif algo == "DES":
            des_key = body.get("des_key") or body.get("key")
            if not des_key or not isinstance(des_key, str):
                raise ValueError("Missing DES key")
            if not drop.get("iv"):
                raise ValueError("Missing DES IV")
            decrypted_bytes = crypto_engine.des_decrypt(
                ciphertext_bytes,
                des_key,
                drop["iv"],
                key_check=drop.get("encrypted_key"),
            )
            decrypted_text = (
                decrypted_bytes.decode(
                    "utf-8") if content_type == "text" else None
            )
        else:
            return {"error": f"Unsupported drop algorithm: {algo}"}, 400
    except (ValueError, TypeError, UnicodeDecodeError):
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
        mimetype="application/octet-stream",
        as_attachment=True,
        download_name=download_name,
    )
    resp.headers["X-Remaining-Reads"] = str(remaining_reads)
    resp.headers["X-Burned"] = "true" if burned else "false"
    return resp


@app.post("/api/benchmark")
def benchmark():
    try:
        content_type, payload_bytes, text_value, _filename = (
            _extract_payload_from_request()
        )
    except ValueError as exc:
        return {"error": str(exc)}, 400

    if content_type != "text" or text_value is None:
        return {
            "error": "Playfair vs. DES benchmark requires text input (Playfair operates on letters)."
        }, 400

    keyword = (request.form.get("keyword") or "").strip() or "MONARCHY"
    des_key_raw = (request.form.get("des_key") or "").strip()
    des_key = des_key_raw if des_key_raw else crypto_engine.generate_des_key()

    try:
        pf_result = crypto_engine.playfair_encrypt(text_value, keyword)
        des_result = crypto_engine.des_encrypt(payload_bytes, des_key)
    except ValueError as exc:
        return {"error": str(exc)}, 400

    return {
        "playfair": {
            "algo": "Playfair",
            "key_size": "5x5 Matrix",
            "time_ms": pf_result["time_ms"],
            "size_bytes": pf_result["size_bytes"],
        },
        "des": {
            "algo": "DES-CBC",
            "key_size": "64-bit (56-bit eff.)",
            "time_ms": des_result["time_ms"],
            "size_bytes": des_result["size_bytes"],
        },
    }, 200


@app.post("/api/visualize")
def visualize_algorithm():
    body = request.get_json(silent=True) or {}
    message = body.get("message")
    algo = body.get("algo", "PLAYFAIR")
    key = body.get("key")
    try:
        result = crypto_visualizer.build_visualization(message, algo, key=key)
    except ValueError as exc:
        return {"error": str(exc)}, 400
    return result, 200


if __name__ == "__main__":
    app.run()
