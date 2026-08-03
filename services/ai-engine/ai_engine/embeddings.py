"""Sentence Transformers — semantic similarity for grounding the LLM's reasoning.

Why Sentence Transformers, specifically, over the alternatives:

- **Over TF-IDF / bag-of-words**: security narratives ("reverse shell to a
  known C2 port" vs. "outbound connection on port 4444") share almost no
  vocabulary while describing the same underlying pattern. A sparse
  lexical model would rank them unrelated; a sentence embedding places
  them close in vector space because it captures meaning, not word
  overlap.
- **Over calling an LLM for similarity**: comparing every new incident
  against a growing history of past incidents means an embedding lookup
  per comparison. Doing that via LLM calls would be one API round-trip per
  candidate — slow and expensive for what is fundamentally a nearest-
  neighbor search. A local embedding model computes a fixed-size vector
  once per incident; comparing vectors afterward is a cosine-similarity
  dot product, effectively free.
- **`all-MiniLM-L6-v2`, specifically**: a 384-dimension model, small enough
  to run on CPU with no GPU dependency (this project has no GPU
  infrastructure) and fast enough to embed on every incident without
  becoming the pipeline's bottleneck. Larger sentence-transformer models
  buy marginal quality gains on this kind of short, formulaic security
  text that don't justify the latency cost here.

This module has exactly two responsibilities: turn text into vectors
(`Embedder`), and find the most similar previously-seen texts to a new one
(`EmbeddingIndex`). Everything downstream (Root Cause Analysis's retrieval
step) is built on top of these two primitives — see `root_cause_analyzer.py`.
"""

from __future__ import annotations

import logging
import threading

import numpy as np

logger = logging.getLogger("ai_engine.embeddings")

_MODEL_NAME = "all-MiniLM-L6-v2"


class Embedder:
    """Lazy-loaded, thread-safe wrapper around a SentenceTransformer model.

    Design decision — lazy load behind a lock, not at import time: loading
    a SentenceTransformer model reads ~90MB from disk (or downloads it on
    first use) and takes real wall-clock time. Modules that only need
    `ai_engine.embeddings` for type hints or that run in a context where
    Root Cause Analysis is disabled (see `pipeline.py`) shouldn't pay that
    cost just by importing this file. The lock makes it safe to construct
    multiple `Embedder()` instances from different threads without loading
    the model twice.
    """

    _load_lock = threading.Lock()

    def __init__(self, model_name: str = _MODEL_NAME):
        self.model_name = model_name
        self._model = None

    def _ensure_loaded(self):
        if self._model is not None:
            return
        with self._load_lock:
            if self._model is not None:
                return
            from sentence_transformers import SentenceTransformer

            logger.info("loading sentence-transformer model %s", self.model_name)
            self._model = SentenceTransformer(self.model_name)

    def embed(self, texts: list[str]) -> np.ndarray:
        if not texts:
            return np.zeros((0, 384), dtype=float)
        self._ensure_loaded()
        vectors = self._model.encode(texts, convert_to_numpy=True, normalize_embeddings=True)
        return vectors

    def embed_one(self, text: str) -> np.ndarray:
        return self.embed([text])[0]


class EmbeddingIndex:
    """In-memory cosine-similarity nearest-neighbor search.

    Design decision — a plain in-memory array, not a vector database: at
    the scale a single-host SOC produces incidents (dozens to low
    thousands, not millions), a brute-force cosine similarity over a NumPy
    array is both simpler to operate and fast enough — no extra service to
    deploy, no index to keep in sync. Vectors are pre-normalized by
    `Embedder.embed()` (`normalize_embeddings=True`), so cosine similarity
    reduces to a single dot product per comparison — the whole search is
    `vectors @ query`, not a loop.
    """

    def __init__(self, embedder: Embedder | None = None):
        self.embedder = embedder or Embedder()
        self._vectors: np.ndarray | None = None
        self._records: list[dict] = []

    def add(self, text: str, metadata: dict) -> None:
        vector = self.embedder.embed_one(text)
        self._records.append({"text": text, "metadata": metadata})
        if self._vectors is None:
            self._vectors = vector.reshape(1, -1)
        else:
            self._vectors = np.vstack([self._vectors, vector])

    def search(self, query: str, top_k: int = 3, min_similarity: float = 0.3) -> list[dict]:
        if self._vectors is None or len(self._records) == 0:
            return []
        query_vector = self.embedder.embed_one(query)
        similarities = self._vectors @ query_vector
        top_indices = np.argsort(-similarities)[:top_k]
        results = []
        for idx in top_indices:
            score = float(similarities[idx])
            if score < min_similarity:
                continue
            results.append({**self._records[idx], "similarity": score})
        return results

    def __len__(self) -> int:
        return len(self._records)
