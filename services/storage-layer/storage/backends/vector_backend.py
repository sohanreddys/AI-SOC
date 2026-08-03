# Chroma is the one backend used for exactly one domain (embeddings) —
# see README for why embeddings aren't duplicated into SQL. Runs embedded
# (a local on-disk directory, no separate server process), which is the
# right fit for this project's scale: `PersistentClient` is genuinely
# production-viable up to a meaningful number of vectors on a single node,
# and Chroma's own client-server mode (a real service, same client API) is
# the documented upgrade path if a deployment outgrows a single embedded
# process — noted here as the scale ceiling, not built, since it's a
# deployment-topology change rather than a code change.
#
# Chroma's Python client is synchronous — there is no local/embedded async
# client, only an `AsyncHttpClient` for talking to a *remote* Chroma
# server. Every call here goes through `asyncio.to_thread`, the same
# pattern this project uses everywhere else for a blocking client library
# (see alert-engine's EmailChannel wrapping smtplib).
#
# Chroma's metadata values must be flat scalars (str/int/float/bool) — no
# nested dicts or lists. `EmbeddingRecord.metadata` is documented as
# flat-scalar-only for this reason; anything that isn't gets JSON-encoded
# as a string rather than silently dropped or raising, so a caller who
# passes a nested value still gets a working (if not natively filterable)
# record instead of a crash.

from __future__ import annotations

import asyncio
import json
from pathlib import Path
from typing import Any, Mapping, Sequence

import chromadb
from chromadb.config import Settings

from ..models import EmbeddingRecord
from .base import EmbeddingRepository


def _sanitize_metadata(metadata: Mapping[str, Any]) -> dict[str, Any]:
    sanitized: dict[str, Any] = {}
    for key, value in metadata.items():
        if value is None or isinstance(value, (str, int, float, bool)):
            sanitized[key] = value
        else:
            sanitized[key] = json.dumps(value)
    return sanitized


class VectorChromaRepository(EmbeddingRepository):
    def __init__(self, client: "chromadb.ClientAPI", collection_name: str = "embeddings") -> None:
        self._client = client
        # embedding_function=None: this repository always receives
        # precomputed vectors (from Phase 5's embeddings.py or any other
        # source), so Chroma's default sentence-transformer download/run
        # path is never exercised — nothing here ever asks Chroma to embed
        # text on our behalf.
        self._collection = client.get_or_create_collection(collection_name, embedding_function=None)

    @classmethod
    def persistent(cls, path: str | Path, collection_name: str = "embeddings") -> "VectorChromaRepository":
        client = chromadb.PersistentClient(path=str(path), settings=Settings(anonymized_telemetry=False))
        return cls(client, collection_name)

    async def add(self, record: EmbeddingRecord) -> None:
        metadata = _sanitize_metadata(
            {
                "source_type": record.source_type,
                "source_id": record.source_id,
                "model_name": record.model_name,
                "dimension": record.dimension,
                "created_at": record.created_at,
                **dict(record.metadata),
            }
        )
        await asyncio.to_thread(
            self._collection.add,
            ids=[record.id],
            embeddings=[list(record.vector)],
            documents=[record.text],
            metadatas=[metadata],
        )

    async def get(self, record_id: str) -> EmbeddingRecord | None:
        result = await asyncio.to_thread(
            self._collection.get, ids=[record_id], include=["embeddings", "documents", "metadatas"]
        )
        if not result["ids"]:
            return None
        return self._to_record(
            result["ids"][0],
            result["embeddings"][0] if result.get("embeddings") is not None else None,
            result["documents"][0],
            result["metadatas"][0],
        )

    async def query_similar(
        self,
        vector: Sequence[float],
        top_k: int = 5,
        source_type: str | None = None,
    ) -> list[tuple[EmbeddingRecord, float]]:
        where = {"source_type": source_type} if source_type else None
        result = await asyncio.to_thread(
            self._collection.query,
            query_embeddings=[list(vector)],
            n_results=top_k,
            where=where,
            include=["embeddings", "documents", "metadatas", "distances"],
        )
        if not result["ids"] or not result["ids"][0]:
            return []
        ids = result["ids"][0]
        embeddings = result["embeddings"][0] if result.get("embeddings") is not None else [None] * len(ids)
        documents = result["documents"][0]
        metadatas = result["metadatas"][0]
        distances = result["distances"][0]
        return [
            (self._to_record(ids[i], embeddings[i], documents[i], metadatas[i]), distances[i])
            for i in range(len(ids))
        ]

    async def delete(self, record_id: str) -> bool:
        existing = await self.get(record_id)
        if existing is None:
            return False
        await asyncio.to_thread(self._collection.delete, ids=[record_id])
        return True

    def _to_record(self, record_id: str, embedding, document: str | None, metadata: dict | None) -> EmbeddingRecord:
        meta = dict(metadata or {})
        source_type = meta.pop("source_type", "")
        source_id = meta.pop("source_id", "")
        model_name = meta.pop("model_name", "")
        dimension = meta.pop("dimension", 0)
        created_at = meta.pop("created_at", "")
        return EmbeddingRecord(
            id=record_id,
            source_type=source_type,
            source_id=source_id,
            model_name=model_name,
            dimension=dimension,
            vector=list(embedding) if embedding is not None else [],
            text=document or "",
            metadata=meta,
            created_at=created_at,
        )
