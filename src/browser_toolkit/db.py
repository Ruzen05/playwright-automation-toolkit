"""Async SQLite persistence with WAL mode, migrations, and serialized write lock."""

from __future__ import annotations

import asyncio
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Literal

import aiosqlite

WorkflowType = Literal["form", "download", "monitor"]
RunStatus = Literal["ok", "changed", "failed"]

MIGRATIONS_DIR = Path(__file__).resolve().parent / "migrations"


def utc_now_iso() -> str:
    """Return the current UTC timestamp in ISO-8601 format."""
    return datetime.now(UTC).isoformat()


@dataclass(frozen=True, slots=True)
class AutomationRunRecord:
    """Stored execution record from `automation_runs`."""

    id: int
    workflow_type: WorkflowType
    workflow_name: str
    status: RunStatus
    duration_ms: int
    detail: str
    artifact_path: str | None
    ran_at: str


@dataclass(frozen=True, slots=True)
class MonitorSnapshotRecord:
    """Stored baseline/latest snapshot from `monitor_snapshots`."""

    target_id: str
    url: str
    last_status_code: int | None
    last_content_hash: str | None
    last_text_excerpt: str | None
    last_checked_at: str
    consecutive_failures: int


class Database:
    """Async SQLite database wrapper with serialized writes and schema migrations."""

    def __init__(self, db_path: Path | str) -> None:
        self.db_path = Path(db_path)
        self._conn: aiosqlite.Connection | None = None
        self._write_lock = asyncio.Lock()

    async def __aenter__(self) -> Database:
        await self.connect()
        await self.apply_migrations()
        return self

    async def __aexit__(self, exc_type: object, exc: object, tb: object) -> None:
        await self.close()

    @property
    def connection(self) -> aiosqlite.Connection:
        if self._conn is None:
            raise RuntimeError("Database is not connected; call connect() first.")
        return self._conn

    async def connect(self) -> None:
        """Open the SQLite connection and configure WAL and foreign key pragmas."""
        if self._conn is not None:
            return
        if str(self.db_path) != ":memory:":
            self.db_path.parent.mkdir(parents=True, exist_ok=True)
        conn = await aiosqlite.connect(self.db_path)
        conn.row_factory = aiosqlite.Row
        await conn.execute("PRAGMA journal_mode = WAL;")
        await conn.execute("PRAGMA foreign_keys = ON;")
        await conn.execute("PRAGMA busy_timeout = 5000;")
        await conn.commit()
        self._conn = conn

    async def close(self) -> None:
        """Close the SQLite connection if open."""
        if self._conn is not None:
            await self._conn.close()
            self._conn = None

    async def apply_migrations(self, migrations_dir: Path | None = None) -> list[str]:
        """Apply any pending `.sql` migrations in lexical order."""
        source_dir = migrations_dir or MIGRATIONS_DIR
        migration_files = sorted(source_dir.glob("*.sql"))
        applied: list[str] = []

        async with self._write_lock:
            conn = self.connection
            await conn.execute(
                """
                CREATE TABLE IF NOT EXISTS schema_migrations (
                    version TEXT PRIMARY KEY,
                    applied_at TEXT NOT NULL
                );
                """
            )
            await conn.commit()

            cursor = await conn.execute("SELECT version FROM schema_migrations;")
            rows = await cursor.fetchall()
            existing = {row["version"] for row in rows}

            for migration_file in migration_files:
                version = migration_file.stem
                if version in existing:
                    continue
                sql = migration_file.read_text(encoding="utf-8")
                await conn.executescript(sql)
                await conn.execute(
                    "INSERT OR IGNORE INTO schema_migrations (version, applied_at) VALUES (?, ?);",
                    (version, utc_now_iso()),
                )
                await conn.commit()
                applied.append(version)

        return applied

    async def record_run(
        self,
        *,
        workflow_type: WorkflowType,
        workflow_name: str,
        status: RunStatus,
        duration_ms: int,
        detail: str = "",
        artifact_path: str | None = None,
        ran_at: str | None = None,
    ) -> int:
        """Persist a workflow run in `automation_runs` and return its row ID."""
        timestamp = ran_at or utc_now_iso()
        async with self._write_lock:
            cursor = await self.connection.execute(
                """
                INSERT INTO automation_runs (
                    workflow_type, workflow_name, status, duration_ms, detail, artifact_path, ran_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?);
                """,
                (
                    workflow_type,
                    workflow_name,
                    status,
                    max(0, int(duration_ms)),
                    detail,
                    artifact_path,
                    timestamp,
                ),
            )
            await self.connection.commit()
            assert cursor.lastrowid is not None
            return int(cursor.lastrowid)

    async def get_runs(
        self,
        *,
        limit: int = 20,
        workflow_type: WorkflowType | None = None,
    ) -> list[AutomationRunRecord]:
        """Fetch recent automation runs ordered newest first."""
        safe_limit = max(1, int(limit))
        if workflow_type is not None:
            cursor = await self.connection.execute(
                """
                SELECT id, workflow_type, workflow_name, status, duration_ms,
                       detail, artifact_path, ran_at
                FROM automation_runs
                WHERE workflow_type = ?
                ORDER BY id DESC
                LIMIT ?;
                """,
                (workflow_type, safe_limit),
            )
        else:
            cursor = await self.connection.execute(
                """
                SELECT id, workflow_type, workflow_name, status, duration_ms,
                       detail, artifact_path, ran_at
                FROM automation_runs
                ORDER BY id DESC
                LIMIT ?;
                """,
                (safe_limit,),
            )
        rows = await cursor.fetchall()
        return [
            AutomationRunRecord(
                id=int(row["id"]),
                workflow_type=row["workflow_type"],
                workflow_name=row["workflow_name"],
                status=row["status"],
                duration_ms=int(row["duration_ms"]),
                detail=row["detail"],
                artifact_path=row["artifact_path"],
                ran_at=row["ran_at"],
            )
            for row in rows
        ]

    async def get_snapshot(self, target_id: str) -> MonitorSnapshotRecord | None:
        """Retrieve a stored monitor snapshot by target ID."""
        cursor = await self.connection.execute(
            """
            SELECT target_id, url, last_status_code, last_content_hash,
                   last_text_excerpt, last_checked_at, consecutive_failures
            FROM monitor_snapshots
            WHERE target_id = ?;
            """,
            (target_id,),
        )
        row = await cursor.fetchone()
        if row is None:
            return None
        return MonitorSnapshotRecord(
            target_id=row["target_id"],
            url=row["url"],
            last_status_code=row["last_status_code"],
            last_content_hash=row["last_content_hash"],
            last_text_excerpt=row["last_text_excerpt"],
            last_checked_at=row["last_checked_at"],
            consecutive_failures=int(row["consecutive_failures"]),
        )

    async def upsert_snapshot(
        self,
        *,
        target_id: str,
        url: str,
        last_status_code: int | None,
        last_content_hash: str | None,
        last_text_excerpt: str | None,
        consecutive_failures: int,
        last_checked_at: str | None = None,
    ) -> None:
        """Insert or update a target's latest monitor snapshot."""
        timestamp = last_checked_at or utc_now_iso()
        async with self._write_lock:
            await self.connection.execute(
                """
                INSERT INTO monitor_snapshots (
                    target_id, url, last_status_code, last_content_hash,
                    last_text_excerpt, last_checked_at, consecutive_failures
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(target_id) DO UPDATE SET
                    url = excluded.url,
                    last_status_code = excluded.last_status_code,
                    last_content_hash = excluded.last_content_hash,
                    last_text_excerpt = excluded.last_text_excerpt,
                    last_checked_at = excluded.last_checked_at,
                    consecutive_failures = excluded.consecutive_failures;
                """,
                (
                    target_id,
                    url,
                    last_status_code,
                    last_content_hash,
                    last_text_excerpt,
                    timestamp,
                    max(0, int(consecutive_failures)),
                ),
            )
            await self.connection.commit()
