"""Offline unit tests for Phase 2A database configuration, credentials, and HMAC signing."""
from datetime import datetime, timezone
from pathlib import Path
import tempfile

import pytest

from backend.app.database.bootstrap import exclusive_write, init_env, login_name
from backend.app.database.config import load_database_settings
from backend.app.database.session import sign_trusted_context
from research.datasets.generate import generate


@pytest.mark.unit
def test_unique_reader_logins_for_all_users() -> None:
    users = generate()["users"]
    names = [login_name(u["id"]) for u in users]
    assert len(names) == len(set(names)) == 28
    assert all(name.startswith("rag_user_") and len(name) <= 63 for name in names)


@pytest.mark.unit
def test_invalid_login_identifiers_rejected() -> None:
    for bad in ("bad user", "bad;user", "x" * 65, "", "UpperCase"):
        with pytest.raises(ValueError):
            login_name(bad)


@pytest.mark.unit
def test_exclusive_write_never_overwrites_secrets() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        secret_file = Path(tmp) / ".env"
        exclusive_write(secret_file, "FIRST=1\n")
        with pytest.raises(FileExistsError):
            exclusive_write(secret_file, "SECOND=2\n")
        assert secret_file.read_text(encoding="utf-8") == "FIRST=1\n"


@pytest.mark.unit
def test_init_env_and_settings_loading() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        env_path = Path(tmp) / ".env"
        init_env(env_path=env_path)
        settings = load_database_settings(env_path=env_path, environ={})
        assert settings.host == "127.0.0.1"
        assert settings.port == 5432
        assert settings.db_name == "securerag"
        assert settings.test_db_name == "securerag_test"
        assert len(settings.runtime_password) >= 32
        assert len(settings.migrator_password) >= 32
        assert len(settings.ingestor_password) >= 32
        assert len(settings.context_secret) == 64


@pytest.mark.unit
def test_sign_trusted_context_deterministic_for_fixed_inputs() -> None:
    ts = datetime(2026, 12, 9, 12, 0, 0, tzinfo=timezone.utc)
    iso1, nonce1, sig1 = sign_trusted_context("aster", "aster-hr-employee", "secret-key", issued_at=ts, nonce="abc")
    iso2, nonce2, sig2 = sign_trusted_context("aster", "aster-hr-employee", "secret-key", issued_at=ts, nonce="abc")
    assert iso1 == iso2 == "2026-12-09T12:00:00Z"
    assert nonce1 == nonce2 == "abc"
    assert sig1 == sig2
    assert len(sig1) == 64
