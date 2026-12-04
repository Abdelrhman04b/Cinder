# Owner: Person 2 (Backend)

from contextlib import closing
from datetime import datetime, timezone
import os
import sqlite3

DB_PATH = "drops.db"


def _get_connection() -> sqlite3.Connection:
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def init_db():
    """Initialize the database; the drops table columns are id, algo, content_type, filename, file_path, encrypted_key, iv, password_hash, expires_at, created_at, max_reads, remaining_reads."""
    with closing(_get_connection()) as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS drops (
                id TEXT PRIMARY KEY,
                algo TEXT NOT NULL,
                content_type TEXT NOT NULL,
                filename TEXT,
                file_path TEXT NOT NULL,
                encrypted_key TEXT,
                iv TEXT,
                password_hash TEXT,
                expires_at TEXT NOT NULL,
                created_at TEXT NOT NULL,
                max_reads INTEGER NOT NULL DEFAULT 1,
                remaining_reads INTEGER NOT NULL DEFAULT 1
            )
            """
        )
        # Lightweight migration for existing databases created before max_reads/remaining_reads
        existing_cols = {
            row["name"] for row in conn.execute("PRAGMA table_info(drops)").fetchall()
        }
        if "max_reads" not in existing_cols:
            conn.execute(
                "ALTER TABLE drops ADD COLUMN max_reads INTEGER NOT NULL DEFAULT 1"
            )
        if "remaining_reads" not in existing_cols:
            conn.execute(
                "ALTER TABLE drops ADD COLUMN remaining_reads INTEGER NOT NULL DEFAULT 1"
            )
        conn.commit()


def save_drop(drop_data: dict):
    """Insert a new encrypted drop metadata row into the drops table."""
    created_at = drop_data.get("created_at") or _utc_now_iso()
    max_reads = int(drop_data.get("max_reads", 1))
    remaining_reads = int(drop_data.get("remaining_reads", max_reads))
    with closing(_get_connection()) as conn:
        conn.execute(
            """
            INSERT INTO drops (
                id,
                algo,
                content_type,
                filename,
                file_path,
                encrypted_key,
                iv,
                password_hash,
                expires_at,
                created_at,
                max_reads,
                remaining_reads
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                drop_data["id"],
                drop_data["algo"],
                drop_data["content_type"],
                drop_data.get("filename"),
                drop_data["file_path"],
                drop_data.get("encrypted_key"),
                drop_data.get("iv"),
                drop_data.get("password_hash"),
                drop_data["expires_at"],
                created_at,
                max_reads,
                remaining_reads,
            ),
        )
        conn.commit()


def get_drop(drop_id: str) -> dict | None:
    """Fetch a drop metadata dictionary by ID, or None if not found."""
    with closing(_get_connection()) as conn:
        cursor = conn.execute("SELECT * FROM drops WHERE id = ?", (drop_id,))
        row = cursor.fetchone()
        return dict(row) if row is not None else None


def delete_drop(drop_id: str):
    """Delete the encrypted file on disk (if present) and remove the drop row from SQLite."""
    drop = get_drop(drop_id)
    if drop is None:
        return

    file_path = drop.get("file_path")
    if file_path and os.path.exists(file_path):
        try:
            os.remove(file_path)
        except OSError:
            pass

    with closing(_get_connection()) as conn:
        conn.execute("DELETE FROM drops WHERE id = ?", (drop_id,))
        conn.commit()


def consume_read(drop_id: str) -> int:
    """Decrement remaining_reads by 1; if 0 or fewer remain, permanently delete the drop.

    Returns the number of reads remaining after this open (0 means destroyed).
    """
    with closing(_get_connection()) as conn:
        conn.execute(
            """
            UPDATE drops
            SET remaining_reads = remaining_reads - 1
            WHERE id = ? AND remaining_reads > 0
            """,
            (drop_id,),
        )
        conn.commit()
        cursor = conn.execute(
            "SELECT remaining_reads FROM drops WHERE id = ?", (drop_id,)
        )
        row = cursor.fetchone()

    if row is None:
        return 0

    remaining = int(row["remaining_reads"])
    if remaining <= 0:
        delete_drop(drop_id)
        return 0
    return remaining


def cleanup_expired():
    """Find all drops whose expires_at is earlier than current UTC time and delete each one."""
    now_iso = _utc_now_iso()
    with closing(_get_connection()) as conn:
        cursor = conn.execute(
            """
            SELECT id FROM drops
            WHERE COALESCE(julianday(expires_at) < julianday(?), expires_at < ?)
            """,
            (now_iso, now_iso),
        )
        expired_ids = [row["id"] for row in cursor.fetchall()]

    for drop_id in expired_ids:
        delete_drop(drop_id)

