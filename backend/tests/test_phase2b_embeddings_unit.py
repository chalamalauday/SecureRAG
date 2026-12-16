"""Offline unit tests for Phase 2B synthetic vectors, validation, and non-OneDrive env config."""
import math
from pathlib import Path
import tempfile

import pytest

from backend.app.core.config import DATASET_DIR
from backend.app.database.config import resolve_demo_creds_path, resolve_env_path
from backend.app.embeddings.synthetic import build_synthetic_embedding_payloads, generate_synthetic_vector
from backend.app.repositories.embeddings import EmbeddingInput, validate_embedding_input
from backend.app.retrieval.baseline import Corpus


@pytest.mark.unit
def test_synthetic_vectors_are_deterministic_and_384_dimensional() -> None:
    corpus = Corpus(DATASET_DIR)
    payloads1 = build_synthetic_embedding_payloads(corpus.spans)
    payloads2 = build_synthetic_embedding_payloads(corpus.spans)
    assert len(payloads1) == 106
    assert payloads1 == payloads2
    for item in payloads1:
        vec = item["embedding"]
        assert len(vec) == 384
        norm = math.sqrt(sum(v * v for v in vec))
        assert abs(norm - 1.0) < 1e-4


@pytest.mark.unit
def test_embedding_input_validation_rejects_bad_dims_and_metadata() -> None:
    valid_vec = generate_synthetic_vector("c1", "a" * 64)
    good = EmbeddingInput(
        tenant_id="aster",
        chunk_id="c1",
        document_id="d1",
        document_version=1,
        document_version_id="d1:v1",
        source_content_hash="a" * 64,
        embedding_model="synthetic-model",
        embedding_model_revision="v1",
        embedding=valid_vec,
    )
    assert len(validate_embedding_input(good)) == 384

    bad_dim = EmbeddingInput(**{**good.__dict__, "embedding": [0.1] * 128})
    with pytest.raises(ValueError, match="384-dimensional"):
        validate_embedding_input(bad_dim)

    bad_nan = EmbeddingInput(**{**good.__dict__, "embedding": [float("nan")] + [0.0] * 383})
    with pytest.raises(ValueError, match="finite"):
        validate_embedding_input(bad_nan)

    bad_hash = EmbeddingInput(**{**good.__dict__, "source_content_hash": "not-a-sha256"})
    with pytest.raises(ValueError, match="SHA-256"):
        validate_embedding_input(bad_hash)

    bad_ver = EmbeddingInput(**{**good.__dict__, "document_version": 0})
    with pytest.raises(ValueError, match="document_version"):
        validate_embedding_input(bad_ver)


@pytest.mark.unit
def test_env_resolution_prefers_explicit_and_localappdata_outside_onedrive() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        explicit = Path(tmp) / "custom.env"
        assert resolve_env_path({"SECURERAG_ENV_FILE": str(explicit)}) == explicit

        local_dir = Path(tmp) / "SecureRag"
        local_dir.mkdir(parents=True, exist_ok=True)
        local_env = local_dir / ".env"
        local_env.write_text("POSTGRES_PORT=5432\n", encoding="utf-8")
        assert resolve_env_path({"LOCALAPPDATA": tmp}) == local_env
        assert resolve_demo_creds_path({"LOCALAPPDATA": tmp}) == local_dir / ".demo-credentials.json"
