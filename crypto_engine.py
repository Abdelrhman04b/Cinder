# Owner: Person 1 (Crypto)


def generate_rsa_keys() -> dict:
    """Return a dict with PEM-encoded keys: {"public_key": str, "private_key": str}."""
    raise NotImplementedError


def hybrid_encrypt(data: bytes, public_key_pem: str, algo: str = "AES") -> dict:
    """Return {"ciphertext": bytes, "encrypted_key": str, "iv": str, "time_ms": float, "size_bytes": int}."""
    raise NotImplementedError


def hybrid_decrypt(
    ciphertext: bytes,
    encrypted_key: str,
    iv: str,
    private_key_pem: str,
    algo: str = "AES",
) -> bytes:
    """Return the decrypted plaintext bytes for the provided encrypted payload and private key."""
    raise NotImplementedError


def vernam_encrypt(text: str) -> dict:
    """Return {"ciphertext": str, "key": str, "time_ms": float} for the input text."""
    raise NotImplementedError


def vernam_decrypt(ciphertext: str, key: str) -> str:
    """Return the plaintext string for the ciphertext and its Vernam key."""
    raise NotImplementedError
