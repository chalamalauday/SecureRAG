"""Centralized configuration for SecureRAG."""
import json
from dataclasses import dataclass
from datetime import UTC, datetime
from functools import lru_cache
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
DATASET_DIR = REPO_ROOT / "research" / "datasets" / "v1"
RESULTS_DIR = REPO_ROOT / "research" / "results"
PHASE1_CONFIG_PATH = REPO_ROOT / "configs" / "phase1.json"

DEFAULT_SEED = 20261209
DEFAULT_REFERENCE_TIME = "2026-12-09T00:00:00Z"


@lru_cache(maxsize=512)
def parse_utc_timestamp(value: str) -> datetime:
    """Parse an ISO-8601 UTC timestamp string into a timezone-aware datetime."""
    normalized = value.strip()
    if normalized.endswith("Z"):
        normalized = normalized[:-1] + "+00:00"
    dt = datetime.fromisoformat(normalized)
    if dt.tzinfo is None:
        return dt.replace(tzinfo=UTC)
    return dt.astimezone(UTC)


@dataclass(frozen=True)
class Phase1Config:
    """Immutable configuration for Phase 1 synthetic dataset and baseline experiments."""

    dataset_version: str = "v1"
    seed: int = DEFAULT_SEED
    reference_time: str = DEFAULT_REFERENCE_TIME
    top_k: int = 5

    @classmethod
    def load(cls, path: Path = PHASE1_CONFIG_PATH) -> "Phase1Config":
        """Load Phase 1 configuration from disk if available, else return defaults."""
        if not path.exists():
            return cls()
        raw = json.loads(path.read_text(encoding="utf-8"))
        return cls(
            dataset_version=str(raw.get("dataset_version", "v1")),
            seed=int(raw.get("seed", DEFAULT_SEED)),
            reference_time=str(raw.get("reference_time", DEFAULT_REFERENCE_TIME)),
            top_k=int(raw.get("top_k", 5)),
        )
