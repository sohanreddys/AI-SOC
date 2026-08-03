# Real sentence-transformers model, not a mocked encoder -- this project
# never mocks the thing it's actually testing, and the model is already
# cached locally from ai-engine's own use of it (same model name), so this
# doesn't hit the network.

from __future__ import annotations

from dataset_pipeline.embeddings import Embedder, event_text


def test_event_text_joins_nonempty_fields():
    text = event_text({"event_type": "process_start", "severity": "high", "description": "suspicious"})
    assert text == "process_start high suspicious"


def test_event_text_skips_missing_fields():
    text = event_text({"description": "only this"})
    assert text == "only this"


def test_embedder_produces_correct_dimension_and_count():
    embedder = Embedder()
    vectors = embedder.embed(["reverse shell detected", "normal login"])
    assert len(vectors) == 2
    assert len(vectors[0]) == embedder.dimension == 384


def test_similar_texts_are_closer_than_dissimilar_ones():
    embedder = Embedder()
    a, b, c = embedder.embed(["port scan on many ports", "scanning multiple ports", "employee logged in normally"])

    def dist(x, y):
        return sum((xi - yi) ** 2 for xi, yi in zip(x, y)) ** 0.5

    assert dist(a, b) < dist(a, c)


def test_embed_empty_list_returns_empty():
    embedder = Embedder()
    assert embedder.embed([]) == []
