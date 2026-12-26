"""Persistent settings in SQLite, with numbered schema migrations."""

import sqlite3
from contextlib import closing
from pathlib import Path

# Append new statements here. Never edit or reorder the existing ones.
MIGRATIONS = [
    "CREATE TABLE settings (key TEXT PRIMARY KEY, value TEXT NOT NULL)",
    "CREATE TABLE blobs (id TEXT PRIMARY KEY, at TEXT NOT NULL) WITHOUT ROWID",
    "CREATE TABLE events (id TEXT PRIMARY KEY, at TEXT NOT NULL) WITHOUT ROWID",
    "CREATE TABLE users (id TEXT PRIMARY KEY, name TEXT NOT NULL) WITHOUT ROWID",
    "ALTER TABLE blobs ADD COLUMN generation INTEGER NOT NULL DEFAULT 0",
    "ALTER TABLE events ADD COLUMN generation INTEGER NOT NULL DEFAULT 0",
]


class Store:
    def __init__(self, path: Path):
        self.path = path
        with closing(self._connect()) as db:
            db.execute("PRAGMA journal_mode=WAL")
            version = db.execute("PRAGMA user_version").fetchone()[0]
            if version > len(MIGRATIONS):
                raise RuntimeError(
                    "The database was created by a newer version of cloudlogs2gelf."
                )
            for number, statement in enumerate(MIGRATIONS[version:], start=version + 1):
                with db:
                    db.execute("BEGIN")
                    db.execute(statement)
                    db.execute(f"PRAGMA user_version = {number}")
        path.chmod(0o600)

    def _connect(self) -> sqlite3.Connection:
        return sqlite3.connect(self.path, timeout=10)

    def get(self, key: str, default: str | None = None) -> str | None:
        with closing(self._connect()) as db:
            row = db.execute("SELECT value FROM settings WHERE key = ?", (key,)).fetchone()
        return row[0] if row else default

    def set(self, **values: str) -> None:
        with closing(self._connect()) as db, db:
            db.executemany(
                "INSERT INTO settings (key, value) VALUES (?, ?) "
                "ON CONFLICT (key) DO UPDATE SET value = excluded.value",
                values.items(),
            )

    def delete(self, *keys: str) -> None:
        with closing(self._connect()) as db, db:
            db.executemany("DELETE FROM settings WHERE key = ?", [(k,) for k in keys])

    def add(self, key: str, amount: int) -> None:
        with closing(self._connect()) as db, db:
            db.execute(
                "INSERT INTO settings (key, value) VALUES (?, ?) ON CONFLICT (key) "
                "DO UPDATE SET value = CAST(value AS INTEGER) + excluded.value",
                (key, amount),
            )

    # What the collector has already handled. Fetching old events again starts a
    # new generation: older entries no longer count as done, but they still tell
    # that an event was sent before.

    @property
    def generation(self) -> int:
        return int(self.get("generation", "0"))

    def _generation_of(self, table: str, identifier: str) -> int | None:
        with closing(self._connect()) as db:
            query = f"SELECT generation FROM {table} WHERE id = ?"
            row = db.execute(query, (identifier,)).fetchone()
        return row[0] if row else None

    def blob_done(self, identifier: str) -> bool:
        return self._generation_of("blobs", identifier) == self.generation

    def event_state(self, identifier: str) -> str:
        """"new", "sent" in this generation, or "earlier" in an older one."""
        found = self._generation_of("events", identifier)
        if found is None:
            return "new"
        return "sent" if found == self.generation else "earlier"

    def _remember(self, table: str, identifiers: list[str], at: str) -> None:
        generation = self.generation
        with closing(self._connect()) as db, db:
            db.executemany(
                f"INSERT INTO {table} (id, at, generation) VALUES (?, ?, ?) ON CONFLICT (id) "
                "DO UPDATE SET at = excluded.at, generation = excluded.generation",
                [(identifier, at, generation) for identifier in identifiers],
            )

    def finish_blob(self, identifier: str, at: str) -> None:
        self._remember("blobs", [identifier], at)

    def remember_events(self, identifiers: list[str], at: str) -> None:
        self._remember("events", identifiers, at)

    def forget_before(self, at: str) -> None:
        with closing(self._connect()) as db, db:
            db.execute("DELETE FROM blobs WHERE at < ?", (at,))
            db.execute("DELETE FROM events WHERE at < ?", (at,))

    def new_generation(self) -> None:
        self.set(generation=str(self.generation + 1))

    # Names for records in which Microsoft gives only the user's ID.

    def remember_users(self, users: dict[str, str]) -> None:
        with closing(self._connect()) as db, db:
            db.executemany(
                "INSERT INTO users VALUES (?, ?) "
                "ON CONFLICT (id) DO UPDATE SET name = excluded.name",
                users.items(),
            )

    def user_name(self, identifier: str) -> str | None:
        with closing(self._connect()) as db:
            row = db.execute("SELECT name FROM users WHERE id = ?", (identifier,)).fetchone()
        return row[0] if row else None
