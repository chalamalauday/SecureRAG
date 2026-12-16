"""Deterministic 384-dimensional synthetic vectors for Phase 2B database testing.

NOTE: These are synthetic PRNG test vectors used solely to test vector storage,
dimension checks, and inherited RLS. Real semantic embeddings belong to Phase 5.
"""
import hashlib
import math
import random
from typing import Any

from backend.app.models.embeddings import EMBEDDING_DIMENSIONS

SYNTHETIC_MODEL_NAME = "synthetic-test-bge-small-en-v1.5-placeholder"
SYNTHETIC_MODEL_REVISION = "phase2b-synthetic-v1"


def generate_synthetic_vector(
    chunk_id: str,
    content_hash: str,
    dimensions: int = EMBEDDING_DIMENSIONS,
) -> list[float]:
    """Generate a deterministic, L2-normalized synthetic vector for a chunk."""
    if dimensions < 1:
        raise ValueError("dimensions must be >= 1")
    seed_material = f"{chunk_id}:{content_hash}".encode()
    seed = int.from_bytes(hashlib.sha256(seed_material).digest()[:8], "big")
    rng = random.Random(seed)
    raw = [rng.gauss(0.0, 1.0) for _ in range(dimensions)]
    norm = math.sqrt(sum(v * v for v in raw)) or 1.0
    return [round(v / norm, 6) for v in raw]


def build_synthetic_embedding_payloads(spans: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Build deterministic Phase 2B embedding records for all synthetic spans."""
    payloads: list[dict[str, Any]] = []
    for span in spans:
        content_hash = hashlib.sha256(span["text"].encode("utf-8")).hexdigest()
        doc_id = span["document_id"]
        doc_version = 1
        payloads.append(
            {
                "tenant_id": span["tenant_id"],
                "chunk_id": span["id"],
                "document_id": doc_id,
                "document_version": doc_version,
                "document_version_id": f"{doc_id}:v{doc_version}",
                "source_content_hash": content_hash,
                "embedding_model": SYNTHETIC_MODEL_NAME,
                "embedding_model_revision": SYNTHETIC_MODEL_REVISION,
                "embedding": generate_synthetic_vector(span["id"], content_hash),
            }
        )
    return payloads
