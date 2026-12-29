"""Qdrant vector store adapter for semantic incident recall and context search.

Requires optional dependency group: `pip install "offensive-ai-soc[qdrant]"`.
"""

from __future__ import annotations

from typing import Any


class QdrantVectorStore:
    """Dedicated Qdrant implementation of VectorStore."""

    def __init__(
        self,
        url: str = "http://localhost:6333",
        collection: str = "soc_context",
        vector_size: int = 1536,
        api_key: str | None = None,
    ) -> None:
        try:
            from qdrant_client import QdrantClient  # type: ignore[import-not-found]
            from qdrant_client.models import (  # type: ignore[import-not-found]
                Distance,
                PointStruct,
                VectorParams,
            )
        except ImportError as exc:
            raise RuntimeError(
                "Qdrant support requires: pip install 'offensive-ai-soc[qdrant]'"
            ) from exc

        self._client = QdrantClient(url=url, api_key=api_key)
        self._collection = collection
        self._point_cls = PointStruct
        if not self._client.collection_exists(collection):
            self._client.create_collection(
                collection_name=collection,
                vectors_config=VectorParams(size=vector_size, distance=Distance.COSINE),
            )

    def upsert(self, doc_id: str, vector: list[float], payload: dict[str, Any]) -> None:
        self._client.upsert(
            collection_name=self._collection,
            points=[self._point_cls(id=doc_id, vector=vector, payload=payload)],
        )

    def search(
        self,
        query_vector: list[float],
        limit: int = 5,
    ) -> list[tuple[str, float, dict[str, Any]]]:
        hits = self._client.search(
            collection_name=self._collection,
            query_vector=query_vector,
            limit=limit,
        )
        return [(str(hit.id), float(hit.score), dict(hit.payload or {})) for hit in hits]
