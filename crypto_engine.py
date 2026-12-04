# Owner: Person 1 (Crypto)

import base64
import os
import time

from Crypto.Cipher import AES, DES, PKCS1_OAEP
from Crypto.PublicKey import RSA
from Crypto.Util.Padding import pad, unpad


def generate_rsa_keys() -> dict:
    """
    Generate a 2048-bit RSA key pair.

    Returns:
        {
            "public_key": str,   # PEM-encoded string
            "private_key": str   # PEM-encoded string
        }
    """
    rsa_key = RSA.generate(2048)
    private_key_pem = rsa_key.export_key().decode("utf-8")
    public_key_pem = rsa_key.publickey().export_key().decode("utf-8")
    return {
        "public_key": public_key_pem,
        "private_key": private_key_pem,
    }


def _encrypt_session_key(session_key: bytes, public_key_pem: str) -> bytes:
    """Encrypt a symmetric session key using the recipient's RSA public key (PKCS1_OAEP)."""
    if not isinstance(public_key_pem, str) or not public_key_pem.strip():
        raise ValueError("Invalid RSA public key")
    try:
        rsa_public_key = RSA.import_key(public_key_pem)
        cipher_rsa = PKCS1_OAEP.new(rsa_public_key)
        return cipher_rsa.encrypt(session_key)
    except (ValueError, TypeError, IndexError) as exc:
        raise ValueError("Invalid RSA public key") from exc


def _decrypt_session_key(encrypted_session_key: bytes, private_key_pem: str) -> bytes:
    """Decrypt an RSA-encrypted symmetric session key using PKCS1_OAEP."""
    if not isinstance(private_key_pem, str) or not private_key_pem.strip():
        raise ValueError("Invalid private key or corrupted data")
    try:
        rsa_private_key = RSA.import_key(private_key_pem)
        if not rsa_private_key.has_private():
            raise ValueError("Provided key is not an RSA private key")
        cipher_rsa = PKCS1_OAEP.new(rsa_private_key)
        return cipher_rsa.decrypt(encrypted_session_key)
    except (ValueError, TypeError, IndexError) as exc:
        raise ValueError("Invalid private key or corrupted data") from exc


def hybrid_encrypt(data: bytes, public_key_pem: str, algo: str = "AES") -> dict:
    """
    Encrypt raw bytes with a random symmetric key (AES-256-CBC or DES-CBC)
    and protect the session key with RSA-OAEP.

    Args:
        data: Raw plaintext bytes (text encoded as UTF-8 or raw file bytes).
        public_key_pem: Recipient's RSA public key in PEM format.
        algo: "AES" or "DES".

    Returns:
        {
            "ciphertext": bytes,
            "encrypted_key": str,  # Base64-encoded RSA-encrypted session key
            "iv": str,             # Base64-encoded Initialization Vector
            "time_ms": float,      # Execution time in milliseconds
            "size_bytes": int      # Length of ciphertext in bytes
        }
    """
    if not isinstance(data, (bytes, bytearray)):
        raise ValueError("Plaintext data must be bytes")

    raw_data = bytes(data)
    start_time = time.perf_counter()

    if not isinstance(algo, str):
        raise ValueError("Algorithm must be 'AES' or 'DES'")

    algo_upper = algo.strip().upper()
    if algo_upper == "AES":
        session_key = os.urandom(32)  # 256-bit AES key
        iv = os.urandom(16)           # 128-bit AES block IV
        cipher = AES.new(session_key, AES.MODE_CBC, iv=iv)
        ciphertext = cipher.encrypt(pad(raw_data, AES.block_size))
    elif algo_upper == "DES":
        session_key = os.urandom(8)   # 64-bit DES key
        iv = os.urandom(8)            # 64-bit DES block IV
        cipher = DES.new(session_key, DES.MODE_CBC, iv=iv)
        ciphertext = cipher.encrypt(pad(raw_data, DES.block_size))
    else:
        raise ValueError(f"Unsupported algorithm '{algo}'. Choose 'AES' or 'DES'.")

    encrypted_session_key = _encrypt_session_key(session_key, public_key_pem)
    time_ms = round((time.perf_counter() - start_time) * 1000, 3)

    return {
        "ciphertext": ciphertext,
        "encrypted_key": base64.b64encode(encrypted_session_key).decode("utf-8"),
        "iv": base64.b64encode(iv).decode("utf-8"),
        "time_ms": time_ms,
        "size_bytes": len(ciphertext),
    }


def hybrid_decrypt(
    ciphertext: bytes,
    encrypted_key: str,
    iv: str,
    private_key_pem: str,
    algo: str = "AES",
) -> bytes:
    """
    Decrypt the session key with RSA, then decrypt and unpad the ciphertext.
    Raises ValueError on invalid key, corrupted data, or bad padding.

    Returns:
        Raw decrypted bytes.
    """
    if not isinstance(algo, str) or algo.strip().upper() not in ("AES", "DES"):
        raise ValueError("Invalid private key or corrupted data")

    if (
        not isinstance(ciphertext, (bytes, bytearray))
        or len(ciphertext) == 0
        or not isinstance(encrypted_key, str)
        or not encrypted_key.strip()
        or not isinstance(iv, str)
        or not iv.strip()
    ):
        raise ValueError("Invalid private key or corrupted data")

    algo_upper = algo.strip().upper()

    try:
        encrypted_session_key = base64.b64decode(encrypted_key, validate=True)
        iv_bytes = base64.b64decode(iv, validate=True)
        session_key = _decrypt_session_key(encrypted_session_key, private_key_pem)

        if algo_upper == "AES":
            cipher = AES.new(session_key, AES.MODE_CBC, iv=iv_bytes)
            padded_plaintext = cipher.decrypt(bytes(ciphertext))
            return unpad(padded_plaintext, AES.block_size)
        else:
            cipher = DES.new(session_key, DES.MODE_CBC, iv=iv_bytes)
            padded_plaintext = cipher.decrypt(bytes(ciphertext))
            return unpad(padded_plaintext, DES.block_size)
    except Exception as exc:
        raise ValueError("Invalid private key or corrupted data") from exc


def vernam_encrypt(text: str) -> dict:
    """
    Manual One-Time Pad (XOR) implementation for short text secrets.

    Returns:
        {
            "ciphertext": str,  # Hex-encoded ciphertext
            "key": str,         # Hex-encoded random key (same byte length as text)
            "time_ms": float    # Execution time in milliseconds
        }
    """
    if not isinstance(text, str):
        raise ValueError("Plaintext input for Vernam cipher must be a string")

    start_time = time.perf_counter()
    plaintext_bytes = text.encode("utf-8")
    key_bytes = os.urandom(len(plaintext_bytes))
    ciphertext_bytes = bytes(p ^ k for p, k in zip(plaintext_bytes, key_bytes))
    time_ms = round((time.perf_counter() - start_time) * 1000, 3)

    return {
        "ciphertext": ciphertext_bytes.hex(),
        "key": key_bytes.hex(),
        "time_ms": time_ms,
    }


def vernam_decrypt(ciphertext: str, key: str) -> str:
    """
    Decrypt Hex-encoded Vernam ciphertext using Hex-encoded key.
    Raises ValueError on mismatched lengths or invalid Hex/UTF-8.

    Returns:
        Decrypted UTF-8 string.
    """
    if not isinstance(ciphertext, str) or not isinstance(key, str):
        raise ValueError("Ciphertext and key must be hex-encoded strings")

    if any(ch.isspace() for ch in ciphertext) or any(ch.isspace() for ch in key):
        raise ValueError("Ciphertext and key must not contain whitespace")

    if len(ciphertext) != len(key):
        raise ValueError("Ciphertext and key lengths do not match")

    try:
        ciphertext_bytes = bytes.fromhex(ciphertext)
        key_bytes = bytes.fromhex(key)
    except ValueError as exc:
        raise ValueError("Invalid hex string in ciphertext or key") from exc

    if len(ciphertext_bytes) != len(key_bytes):
        raise ValueError("Ciphertext and key byte lengths do not match")

    plaintext_bytes = bytes(c ^ k for c, k in zip(ciphertext_bytes, key_bytes))

    try:
        return plaintext_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ValueError("Decryption failed: invalid UTF-8 output") from exc
