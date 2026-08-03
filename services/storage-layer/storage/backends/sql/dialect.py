# SQLite and PostgreSQL get ONE shared repository implementation per
# domain (see repositories.py) instead of two near-identical classes —
# this is the seam that makes that possible. Every difference that
# actually matters between the two (placeholder style: `?` positional vs
# `$1, $2, ...` numbered; JSON column type: TEXT vs JSONB, which needs an
# explicit `::jsonb` cast on the way in since asyncpg doesn't
# auto-serialize dicts) is captured here. Everything else — the SQL text,
# the table/column names, the query shape — is identical and lives in
# repositories.py, so a schema change is one edit, not two.

from __future__ import annotations

import asyncio
import json
import sqlite3
from abc import ABC, abstractmethod
from pathlib import Path
from typing import Any, Sequence

import asyncpg


class SQLDialect(ABC):
    json_type: str  # DDL type name for JSON columns

    @abstractmethod
    def placeholder(self, index: int) -> str:
        """Positional parameter placeholder for a plain (non-JSON) column."""

    @abstractmethod
    def json_placeholder(self, index: int) -> str:
        """Positional parameter placeholder for a JSON column, with any
        cast the dialect needs to accept a JSON-encoded text parameter."""

    @abstractmethod
    async def ensure_schema(self, statements: Sequence[str]) -> None: ...

    @abstractmethod
    async def execute(self, query: str, params: tuple = ()) -> None: ...

    @abstractmethod
    async def executemany(self, query: str, param_sets: Sequence[tuple]) -> None: ...

    @abstractmethod
    async def fetch_all(self, query: str, params: tuple = ()) -> list[dict[str, Any]]: ...

    @abstractmethod
    async def fetch_one(self, query: str, params: tuple = ()) -> dict[str, Any] | None: ...

    @abstractmethod
    async def close(self) -> None: ...

    @staticmethod
    def dump_json(value: Any) -> str:
        return json.dumps(value)

    @staticmethod
    def load_json(value: Any) -> Any:
        if value is None:
            return None
        return json.loads(value) if isinstance(value, str) else value


class SQLiteDialect(SQLDialect):
    json_type = "TEXT"

    def __init__(self, path: Path) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(str(path), check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._conn.execute("PRAGMA journal_mode=WAL")  # concurrent readers don't block the writer
        self._conn.execute("PRAGMA foreign_keys=ON")
        # sqlite3.Connection isn't safe for concurrent use from multiple
        # threads even with check_same_thread=False; every access goes
        # through asyncio.to_thread, so this lock serializes those thread
        # hops rather than the DB engine serializing them itself.
        self._lock = asyncio.Lock()

    def placeholder(self, index: int) -> str:
        return "?"

    def json_placeholder(self, index: int) -> str:
        return "?"

    async def ensure_schema(self, statements: Sequence[str]) -> None:
        async with self._lock:
            await asyncio.to_thread(self._ensure_schema_sync, statements)

    def _ensure_schema_sync(self, statements: Sequence[str]) -> None:
        for statement in statements:
            self._conn.execute(statement)
        self._conn.commit()

    async def execute(self, query: str, params: tuple = ()) -> None:
        async with self._lock:
            await asyncio.to_thread(self._execute_sync, query, params)

    def _execute_sync(self, query: str, params: tuple) -> None:
        self._conn.execute(query, params)
        self._conn.commit()

    async def executemany(self, query: str, param_sets: Sequence[tuple]) -> None:
        async with self._lock:
            await asyncio.to_thread(self._executemany_sync, query, list(param_sets))

    def _executemany_sync(self, query: str, param_sets: list[tuple]) -> None:
        self._conn.executemany(query, param_sets)
        self._conn.commit()

    async def fetch_all(self, query: str, params: tuple = ()) -> list[dict[str, Any]]:
        async with self._lock:
            return await asyncio.to_thread(self._fetch_all_sync, query, params)

    def _fetch_all_sync(self, query: str, params: tuple) -> list[dict[str, Any]]:
        cursor = self._conn.execute(query, params)
        return [dict(row) for row in cursor.fetchall()]

    async def fetch_one(self, query: str, params: tuple = ()) -> dict[str, Any] | None:
        rows = await self.fetch_all(query, params)
        return rows[0] if rows else None

    async def close(self) -> None:
        async with self._lock:
            await asyncio.to_thread(self._conn.close)


class PostgresDialect(SQLDialect):
    json_type = "JSONB"

    def __init__(self, pool: asyncpg.Pool) -> None:
        self._pool = pool

    @classmethod
    async def connect(cls, dsn: str, min_size: int = 1, max_size: int = 10) -> "PostgresDialect":
        pool = await asyncpg.create_pool(dsn, min_size=min_size, max_size=max_size)
        return cls(pool)

    def placeholder(self, index: int) -> str:
        return f"${index}"

    def json_placeholder(self, index: int) -> str:
        return f"${index}::jsonb"

    async def ensure_schema(self, statements: Sequence[str]) -> None:
        async with self._pool.acquire() as conn:
            for statement in statements:
                await conn.execute(statement)

    async def execute(self, query: str, params: tuple = ()) -> None:
        async with self._pool.acquire() as conn:
            await conn.execute(query, *params)

    async def executemany(self, query: str, param_sets: Sequence[tuple]) -> None:
        async with self._pool.acquire() as conn:
            await conn.executemany(query, list(param_sets))

    async def fetch_all(self, query: str, params: tuple = ()) -> list[dict[str, Any]]:
        async with self._pool.acquire() as conn:
            rows = await conn.fetch(query, *params)
            return [dict(row) for row in rows]

    async def fetch_one(self, query: str, params: tuple = ()) -> dict[str, Any] | None:
        async with self._pool.acquire() as conn:
            row = await conn.fetchrow(query, *params)
            return dict(row) if row else None

    async def close(self) -> None:
        await self._pool.close()
