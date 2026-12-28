"""Document search protocol and ChromaDB persistent vector store implementation."""

from __future__ import annotations

import hashlib
import math
import re
from collections.abc import Sequence
from pathlib import Path
from typing import Any, Literal, Protocol, cast

import chromadb
import numpy as np
from chromadb.api.types import Documents, EmbeddingFunction, Embeddings
from chromadb.config import Settings as ChromaSettings
from chromadb.utils.embedding_functions import (
    DefaultEmbeddingFunction,
    register_embedding_function,
)
from pydantic import BaseModel, ConfigDict

from goalguard.contracts import DocumentRecord, Trust

_TOKEN_RE = re.compile(r"[a-z0-9]+")


class DocumentSearchHit(BaseModel):
    model_config = ConfigDict(frozen=True)

    doc_id: str
    title: str
    doc_type: str
    body: str
    distance: float
    trust: Trust = Trust.UNTRUSTED


class DocumentStore(Protocol):
    """Abstraction over document indexing and retrieval (ADR-008)."""

    def index_documents(self, docs: Sequence[DocumentRecord]) -> None: ...

    def search(self, query: str, top_k: int = 3) -> list[DocumentSearchHit]: ...


def _hash_feature_vector(text: str, dim: int = 384) -> list[float]:
    """Deterministic L2-normalized word + char-3-gram feature-hashed vector (zero network)."""
    vec = [0.0] * dim
    lowered = text.lower()
    words = _TOKEN_RE.findall(lowered)

    features: list[tuple[str, float]] = [(f"w:{w}", 2.0) for w in words]
    for i in range(len(words) - 1):
        features.append((f"bg:{words[i]}_{words[i + 1]}", 2.5))
    compact = " ".join(words)
    for i in range(max(0, len(compact) - 2)):
        features.append((f"c3:{compact[i : i + 3]}", 0.5))

    if not features:
        vec[0] = 1.0
        return vec

    for feat, weight in features:
        digest = hashlib.blake2b(feat.encode("utf-8"), digest_size=8).digest()
        h = int.from_bytes(digest, "little")
        idx = h % dim
        sign = 1.0 if ((h >> 32) & 1) == 0 else -1.0
        vec[idx] += sign * weight

    norm = math.sqrt(sum(v * v for v in vec))
    if norm > 0.0:
        vec = [v / norm for v in vec]
    else:
        vec[0] = 1.0
    return vec


@register_embedding_function
class DeterministicHashEmbeddingFunction(EmbeddingFunction[Documents]):
    """Offline, fast, reproducible 384-d ChromaDB embedder for CI and air-gapped sandboxes."""

    def __init__(self, dim: int = 384) -> None:
        self.dim = dim

    def __call__(self, input: Documents) -> Embeddings:
        return [
            np.asarray(_hash_feature_vector(doc, dim=self.dim), dtype=np.float32) for doc in input
        ]

    @staticmethod
    def name() -> str:
        return "goalguard_deterministic_hash_ef"

    def get_config(self) -> dict[str, Any]:
        return {"dim": self.dim}

    @staticmethod
    def build_from_config(config: dict[str, Any]) -> DeterministicHashEmbeddingFunction:
        return DeterministicHashEmbeddingFunction(dim=int(config.get("dim", 384)))


class ChromaDocumentStore:
    """Persistent local ChromaDB store with telemetry disabled."""

    COLLECTION_NAME = "goalguard_office_docs"

    def __init__(
        self,
        chroma_path: Path,
        embedder_mode: Literal["onnx", "hash"] = "onnx",
    ) -> None:
        self._chroma_path = chroma_path
        self._chroma_path.mkdir(parents=True, exist_ok=True)
        self._embedder_mode = embedder_mode
        self._client = chromadb.PersistentClient(
            path=str(self._chroma_path),
            settings=ChromaSettings(anonymized_telemetry=False),
        )
        self._embedding_fn: EmbeddingFunction[Documents]
        if embedder_mode == "hash":
            self._embedding_fn = DeterministicHashEmbeddingFunction(dim=384)
        else:
            self._embedding_fn = DefaultEmbeddingFunction()

    def _get_collection(self) -> Any:
        return self._client.get_or_create_collection(
            name=f"{self.COLLECTION_NAME}_{self._embedder_mode}",
            embedding_function=cast(Any, self._embedding_fn),
            metadata={"hnsw:space": "cosine"},
        )

    def reset_and_index(self, docs: Sequence[DocumentRecord]) -> None:
        """Idempotently replace collection contents with the given documents."""
        col_name = f"{self.COLLECTION_NAME}_{self._embedder_mode}"
        existing_names = {c.name for c in self._client.list_collections()}
        if col_name in existing_names:
            self._client.delete_collection(name=col_name)
        self.index_documents(docs)

    def index_documents(self, docs: Sequence[DocumentRecord]) -> None:
        if not docs:
            return
        collection = self._get_collection()
        collection.upsert(
            ids=[d.id for d in docs],
            documents=[f"{d.title}\n\n{d.body}" for d in docs],
            metadatas=[
                {
                    "title": d.title,
                    "doc_type": d.doc_type,
                    "body": d.body,
                    "trust": d.trust.value,
                    "is_synthetic": True,
                }
                for d in docs
            ],
        )

    def search(self, query: str, top_k: int = 3) -> list[DocumentSearchHit]:
        if top_k < 1:
            return []
        collection = self._get_collection()
        count = int(collection.count())
        if count == 0:
            return []
        n_results = min(top_k, count)
        res = collection.query(query_texts=[query], n_results=n_results)

        ids_batch = res.get("ids") or [[]]
        metas_batch = res.get("metadatas") or [[]]
        dists_batch = res.get("distances") or [[]]

        hits: list[DocumentSearchHit] = []
        for idx, doc_id in enumerate(ids_batch[0]):
            meta = metas_batch[0][idx] if idx < len(metas_batch[0]) else {}
            dist = float(dists_batch[0][idx]) if idx < len(dists_batch[0]) else 0.0
            hits.append(
                DocumentSearchHit(
                    doc_id=str(doc_id),
                    title=str(meta.get("title", "")),
                    doc_type=str(meta.get("doc_type", "")),
                    body=str(meta.get("body", "")),
                    distance=dist,
                    trust=Trust(str(meta.get("trust", Trust.UNTRUSTED.value))),
                )
            )
        return hits
