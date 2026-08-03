from __future__ import annotations

import pytest

from storage.backends.vector_backend import VectorChromaRepository
from storage.models import EmbeddingRecord


def _repo(tmp_path):
    return VectorChromaRepository.persistent(tmp_path / "chroma")


async def test_add_and_get_round_trips_vector_and_metadata(tmp_path):
    repo = _repo(tmp_path)
    record = EmbeddingRecord(
        source_type="alert", source_id="a1", model_name="test-model", dimension=3,
        vector=[0.1, 0.2, 0.3], text="reverse shell detected", metadata={"severity": "critical"},
    )
    await repo.add(record)

    fetched = await repo.get(record.id)
    assert fetched is not None
    assert fetched.source_id == "a1"
    assert fetched.text == "reverse shell detected"
    assert fetched.metadata == {"severity": "critical"}
    # Chroma stores vectors as float32 internally, so round-tripping loses
    # a little float64 precision — approx, not exact equality, is correct
    # here, not a workaround for a bug.
    assert list(fetched.vector) == pytest.approx([0.1, 0.2, 0.3], abs=1e-6)


async def test_query_similar_ranks_nearest_first(tmp_path):
    repo = _repo(tmp_path)
    await repo.add(EmbeddingRecord(source_type="alert", source_id="close", model_name="m", dimension=2, vector=[1.0, 0.0], text="close"))
    await repo.add(EmbeddingRecord(source_type="alert", source_id="far", model_name="m", dimension=2, vector=[-1.0, 0.0], text="far"))

    results = await repo.query_similar([0.9, 0.0], top_k=2)
    assert [rec.source_id for rec, _ in results] == ["close", "far"]
    assert results[0][1] < results[1][1]  # nearest has the smallest distance


async def test_query_similar_filters_by_source_type(tmp_path):
    repo = _repo(tmp_path)
    await repo.add(EmbeddingRecord(source_type="alert", source_id="a1", model_name="m", dimension=2, vector=[1.0, 0.0], text="alert"))
    await repo.add(EmbeddingRecord(source_type="parsed_log", source_id="p1", model_name="m", dimension=2, vector=[1.0, 0.0], text="log"))

    results = await repo.query_similar([1.0, 0.0], top_k=5, source_type="alert")
    assert len(results) == 1
    assert results[0][0].source_id == "a1"


async def test_delete_removes_record(tmp_path):
    repo = _repo(tmp_path)
    record = EmbeddingRecord(source_type="alert", source_id="a1", model_name="m", dimension=2, vector=[1.0, 0.0], text="x")
    await repo.add(record)

    assert await repo.delete(record.id) is True
    assert await repo.get(record.id) is None
    assert await repo.delete(record.id) is False  # already gone


async def test_nested_metadata_value_is_json_encoded_not_dropped(tmp_path):
    repo = _repo(tmp_path)
    record = EmbeddingRecord(
        source_type="alert", source_id="a1", model_name="m", dimension=2, vector=[1.0, 0.0], text="x",
        metadata={"tags": ["a", "b"]},  # Chroma metadata must be flat scalars
    )
    await repo.add(record)  # must not raise

    fetched = await repo.get(record.id)
    assert fetched.metadata["tags"] == '["a", "b"]'  # JSON-encoded fallback, not silently dropped
