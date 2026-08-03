# Same model as ai-engine's embeddings.py ("all-MiniLM-L6-v2") for
# consistency across the project — an embedding produced here and one
# produced by the live ai-engine pipeline are directly comparable, since
# both come from the same model, not two different embedding spaces.

from __future__ import annotations

from typing import Any, Mapping, Sequence

from sentence_transformers import SentenceTransformer


def event_text(event: Mapping[str, Any]) -> str:
    parts = [str(event.get("event_type", "")), str(event.get("severity", "")), str(event.get("description", ""))]
    return " ".join(part for part in parts if part)


class Embedder:
    def __init__(self, model_name: str = "sentence-transformers/all-MiniLM-L6-v2") -> None:
        self._model = SentenceTransformer(model_name)

    @property
    def dimension(self) -> int:
        return self._model.get_sentence_embedding_dimension()

    def embed(self, texts: Sequence[str]) -> list[list[float]]:
        if not texts:
            return []
        vectors = self._model.encode(list(texts), show_progress_bar=False, convert_to_numpy=True)
        return [vector.tolist() for vector in vectors]
