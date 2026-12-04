# Owner: Person 2 (Backend)

import bcrypt


def hash_password(password: str) -> str:
    """Hash a plaintext password using bcrypt with a newly generated salt."""
    if password is None or not isinstance(password, str):
        raise ValueError("Password must be a string")
    password_bytes = password.encode("utf-8")
    salt = bcrypt.gensalt()
    hashed_bytes = bcrypt.hashpw(password_bytes, salt)
    return hashed_bytes.decode("utf-8")


def verify_password(password: str, hashed: str) -> bool:
    """Safely verify a plaintext password against a stored bcrypt hash."""
    if not password or not hashed:
        return False
    if not isinstance(password, str) or not isinstance(hashed, str):
        return False
    try:
        return bcrypt.checkpw(password.encode("utf-8"), hashed.encode("utf-8"))
    except (ValueError, TypeError):
        return False

