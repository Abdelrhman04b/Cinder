# Owner: Person 2 (Backend)


def init_db():
    """Initialize the database; the drops table columns are id, algo, content_type, filename, file_path, encrypted_key, iv, password_hash, expires_at, created_at."""
    raise NotImplementedError


def save_drop(drop_data: dict):
    raise NotImplementedError


def get_drop(drop_id: str):
    raise NotImplementedError


def delete_drop(drop_id: str):
    raise NotImplementedError


def cleanup_expired():
    raise NotImplementedError
