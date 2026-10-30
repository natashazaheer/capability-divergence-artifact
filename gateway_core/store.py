# store.py
"""
Storage layer for the message graph.

WHY THIS IS SPLIT OUT:
Everything else in this project (taint propagation, S1's trusted-only view,
S2's call-pattern history) reads and writes messages through the TaintStore
interface below — never through raw SQL or a specific database client.

That means when you eventually move to the cloud, you write ONE new class
(e.g. PostgresTaintStore or FirestoreTaintStore) that implements the same
four methods, change ONE line where the store is constructed, and every
other file in the project keeps working unmodified.

For now: SQLite. It's a single file on disk, needs zero setup, costs
nothing, and is genuinely fine for a research testbed's message volume.
"""
from __future__ import annotations

import json
import os
import sqlite3
from pathlib import Path
from typing import List, Optional, Protocol

from .models import MessageEnvelope


class TaintStore(Protocol):
    """The contract every storage backend must satisfy."""

    def save(self, msg: MessageEnvelope) -> None: ...

    def get(self, msg_id: str) -> Optional[MessageEnvelope]: ...

    def all_for_run(self, run_id: str) -> List[MessageEnvelope]: ...

    def privileged_actions_for_run(self, run_id: str) -> List[MessageEnvelope]: ...


class SQLiteTaintStore:
    """
    Local, free, zero-config implementation of TaintStore.

    Messages are stored as JSON blobs (via Pydantic's model_dump_json), with
    a few columns pulled out and indexed for fast querying. This keeps the
    schema forgiving while you're still iterating on MessageEnvelope's shape —
    you won't need a migration every time you add a field.
    """

    def __init__(self, db_path: str = "gateway_messages.db"):
        self.db_path = db_path
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        return conn

    def _init_schema(self) -> None:
        with self._connect() as conn:
            conn.execute("""
                CREATE TABLE IF NOT EXISTS messages (
                    id TEXT PRIMARY KEY,
                    run_id TEXT NOT NULL,
                    sender TEXT NOT NULL,
                    recipient TEXT NOT NULL,
                    trust_tag TEXT NOT NULL,
                    is_privileged_action INTEGER NOT NULL DEFAULT 0,
                    created_at TEXT NOT NULL,
                    payload TEXT NOT NULL
                )
            """)
            conn.execute("CREATE INDEX IF NOT EXISTS idx_run_id ON messages(run_id)")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_privileged ON messages(run_id, is_privileged_action)")

    def save(self, msg: MessageEnvelope) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO messages
                    (id, run_id, sender, recipient, trust_tag, is_privileged_action, created_at, payload)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    msg.id,
                    msg.run_id,
                    msg.sender,
                    msg.recipient,
                    msg.trust_tag,
                    int(msg.is_privileged_action),
                    msg.created_at.isoformat(),
                    msg.model_dump_json(),
                ),
            )

    def get(self, msg_id: str) -> Optional[MessageEnvelope]:
        with self._connect() as conn:
            row = conn.execute("SELECT payload FROM messages WHERE id = ?", (msg_id,)).fetchone()
        if row is None:
            return None
        return MessageEnvelope.model_validate_json(row["payload"])

    def all_for_run(self, run_id: str) -> List[MessageEnvelope]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT payload FROM messages WHERE run_id = ? ORDER BY created_at ASC",
                (run_id,),
            ).fetchall()
        return [MessageEnvelope.model_validate_json(r["payload"]) for r in rows]

    def privileged_actions_for_run(self, run_id: str) -> List[MessageEnvelope]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT payload FROM messages WHERE run_id = ? AND is_privileged_action = 1 ORDER BY created_at ASC",
                (run_id,),
            ).fetchall()
        return [MessageEnvelope.model_validate_json(r["payload"]) for r in rows]


class ReadOnlySQLiteStore(SQLiteTaintStore):
    """Same reads as SQLiteTaintStore, but the file is opened read-only and its schema is never
    touched. For scripts that only look at saved runs (CLAUDE.md rule 1: .db files are never changed)."""

    def __init__(self, db_path: str):
        if not os.path.exists(db_path):
            raise FileNotFoundError(db_path)
        super().__init__(db_path=db_path)

    def _init_schema(self) -> None:
        pass

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(f"file:{os.path.abspath(self.db_path)}?mode=ro", uri=True)
        conn.row_factory = sqlite3.Row
        return conn

    def save(self, msg: MessageEnvelope) -> None:
        raise RuntimeError(f"{self.db_path} is opened read-only")


# ---------------------------------------------------------------------------
# CLOUD MIGRATION NOTE (read this when the budget situation changes):
#
# When you're ready to move off a single local file, implement a class like:
#
#   class PostgresTaintStore:
#       def __init__(self, dsn: str): ...
#       def save(self, msg): ...
#       def get(self, msg_id): ...
#       def all_for_run(self, run_id): ...
#       def privileged_actions_for_run(self, run_id): ...
#
# ...with the same method signatures, backed by e.g. SQLAlchemy or asyncpg.
# Everywhere else in the codebase constructs a store like:
#
#   store: TaintStore = SQLiteTaintStore()
#
# so the swap is a one-line change at each construction site, driven by an
# environment variable (e.g. GATEWAY_STORE_BACKEND=sqlite|postgres) rather
# than a rewrite. Don't build this class until you actually need it —
# but the seam is here, ready, so it stays cheap when you do.
# ---------------------------------------------------------------------------
