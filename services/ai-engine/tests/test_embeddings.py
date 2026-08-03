from ai_engine.embeddings import Embedder, EmbeddingIndex


def test_embed_returns_unit_length_vectors():
    embedder = Embedder()
    vector = embedder.embed_one("a reverse shell was launched")
    norm = (vector**2).sum() ** 0.5
    assert abs(norm - 1.0) < 1e-3


def test_embed_empty_list_returns_empty_array():
    embedder = Embedder()
    vectors = embedder.embed([])
    assert vectors.shape[0] == 0


def test_index_search_returns_semantically_similar_text_over_dissimilar():
    index = EmbeddingIndex()
    index.add("A reverse shell binary connected to an external command and control server.", {"id": "a"})
    index.add("Weekly compliance report generated and archived successfully.", {"id": "b"})

    results = index.search("Netcat was used to open an outbound shell to a remote attacker.", top_k=1)
    assert len(results) == 1
    assert results[0]["metadata"]["id"] == "a"


def test_index_search_on_empty_index_returns_empty_list():
    index = EmbeddingIndex()
    assert index.search("anything") == []


def test_index_respects_min_similarity_threshold():
    index = EmbeddingIndex()
    index.add("A reverse shell binary connected to an external command and control server.", {"id": "a"})
    results = index.search("What is the weather like today in Paris?", top_k=1, min_similarity=0.9)
    assert results == []


def test_index_len_tracks_added_records():
    index = EmbeddingIndex()
    assert len(index) == 0
    index.add("first incident", {"id": "a"})
    index.add("second incident", {"id": "b"})
    assert len(index) == 2
