# One ABC per domain. Every backend (SQLite/Postgres via the shared SQL
# layer, MongoDB, Elasticsearch, Chroma) that supports a given domain
# implements that domain's ABC — the rest of the system (and this
# project's other services) code against the ABC, never against a
# specific backend's client library, so switching a domain's backend via
# config (see config.py's `*_backend` fields) never touches call sites.
#
# `insert_many` exists on the two high-volume domains (raw logs, parsed
# logs) because single-row-per-insert is the first thing that falls over
# at real log volume — every concrete implementation batches these as one
# round-trip (executemany / bulk API / bulk insert), not a loop of single
# inserts.

from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Sequence

from ..models import (
    AlertRecord,
    EmbeddingRecord,
    ParsedLogRecord,
    RawLogRecord,
    SummaryRecord,
    ThreatIntelRecord,
)


class RawLogRepository(ABC):
    @abstractmethod
    async def insert_many(self, records: Sequence[RawLogRecord]) -> None: ...

    @abstractmethod
    async def get(self, record_id: str) -> RawLogRecord | None: ...

    @abstractmethod
    async def query(
        self,
        host: str | None = None,
        source: str | None = None,
        start: str | None = None,
        end: str | None = None,
        limit: int = 100,
    ) -> list[RawLogRecord]: ...


class ParsedLogRepository(ABC):
    @abstractmethod
    async def insert_many(self, records: Sequence[ParsedLogRecord]) -> None: ...

    @abstractmethod
    async def get(self, record_id: str) -> ParsedLogRecord | None: ...

    @abstractmethod
    async def query(
        self,
        host: str | None = None,
        severity: str | None = None,
        event_type: str | None = None,
        start: str | None = None,
        end: str | None = None,
        limit: int = 100,
    ) -> list[ParsedLogRecord]: ...


class AlertRepository(ABC):
    @abstractmethod
    async def insert(self, record: AlertRecord) -> None: ...

    @abstractmethod
    async def get(self, record_id: str) -> AlertRecord | None: ...

    @abstractmethod
    async def get_by_fingerprint(self, fingerprint: str) -> AlertRecord | None: ...

    @abstractmethod
    async def update_status(self, record_id: str, status: str) -> bool: ...

    @abstractmethod
    async def query(
        self,
        host: str | None = None,
        severity: str | None = None,
        status: str | None = None,
        limit: int = 100,
    ) -> list[AlertRecord]: ...


class SummaryRepository(ABC):
    @abstractmethod
    async def insert(self, record: SummaryRecord) -> None: ...

    @abstractmethod
    async def get(self, record_id: str) -> SummaryRecord | None: ...

    @abstractmethod
    async def query(
        self,
        incident_cluster_id: str | None = None,
        summary_type: str | None = None,
        limit: int = 100,
    ) -> list[SummaryRecord]: ...


class ThreatIntelRepository(ABC):
    @abstractmethod
    async def upsert(self, record: ThreatIntelRecord) -> None: ...

    @abstractmethod
    async def get(self, indicator_type: str, indicator_value: str) -> ThreatIntelRecord | None: ...

    @abstractmethod
    async def query(self, malicious_only: bool = False, limit: int = 100) -> list[ThreatIntelRecord]: ...


class EmbeddingRepository(ABC):
    @abstractmethod
    async def add(self, record: EmbeddingRecord) -> None: ...

    @abstractmethod
    async def get(self, record_id: str) -> EmbeddingRecord | None: ...

    @abstractmethod
    async def query_similar(
        self,
        vector: Sequence[float],
        top_k: int = 5,
        source_type: str | None = None,
    ) -> list[tuple[EmbeddingRecord, float]]:
        """Returns (record, distance) pairs, nearest first."""
        ...

    @abstractmethod
    async def delete(self, record_id: str) -> bool: ...
