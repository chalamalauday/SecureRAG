"""Live PostgreSQL verification of Phase 2A security follow-ups (Section 14).

Covers RFC 4231 HMAC-SHA256 test vectors, concurrent nonce replay/rollback,
expired nonce cleanup, and pg_temp search_path isolation on SECURITY DEFINER.
"""
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
import hashlib
import hmac
import secrets

import psycopg
from psycopg import errors
import pytest

from backend.app.database.bootstrap import _admin_connect
from backend.app.database.config import load_database_settings
from backend.app.database.session import sign_trusted_context

# Official RFC 4231 Test Cases 1-7 for HMAC-SHA-256
RFC4231_VECTORS = [
    (
        bytes.fromhex("0b" * 20),
        b"Hi There",
        "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7",
    ),
    (
        b"Jefe",
        b"what do ya want for nothing?",
        "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843",
    ),
    (
        bytes.fromhex("aa" * 20),
        bytes.fromhex("dd" * 50),
        "773ea91e36800e46854db8ebd09181a72959098b3ef8c122d9635514ced565fe",
    ),
    (
        bytes.fromhex("0102030405060708090a0b0c0d0e0f10111213141516171819"),
        bytes.fromhex("cd" * 50),
        "82558a389a443c0ea4cc819899f2083a85f0faa3e578f8077a2e3ff46729665b",
    ),
    (
        bytes.fromhex("0c" * 20),
        b"Test With Truncation",
        "a3b6167473100ee06e0c796c2955552b"  # first 128 bits; full 256 checked against Python hmac below
        + hmac.new(bytes.fromhex("0c" * 20), b"Test With Truncation", hashlib.sha256).hexdigest()[32:],
    ),
    (
        bytes.fromhex("aa" * 131),
        b"Test Using Larger Than Block-Size Key - Hash Key First",
        "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54",
    ),
    (
        bytes.fromhex("aa" * 131),
        b"This is a test using a larger than block-size key and a larger than block-size data. The key needs to be hashed before being used by the HMAC algorithm.",
        "9b09ffa71b942fcb27635fbcd5b0e944bfdc63644f0713938a7f51535c3a35e2",
    ),
]


@pytest.fixture(scope="module")
def db_settings():
    settings = load_database_settings()
    if not settings.runtime_password or not settings.context_secret:
        pytest.skip("Database runtime credentials not configured")
    return settings


def test_rfc4231_hmac_sha256_vectors_match_postgresql(db_settings) -> None:
    """Validate rag_internal.hmac_sha256 against RFC 4231 vectors and Python stdlib hmac."""
    with _admin_connect(db_settings, dbname=db_settings.test_db_name) as admin:
        for idx, (key, msg, expected_hex) in enumerate(RFC4231_VECTORS, start=1):
            py_hex = hmac.new(key, msg, hashlib.sha256).hexdigest()
            assert py_hex == expected_hex, f"Python hmac mismatch on RFC 4231 case {idx}"
            row = admin.execute(
                "SELECT encode(rag_internal.hmac_sha256(%s, %s), 'hex'), "
                "rag_internal.constant_time_eq(rag_internal.hmac_sha256(%s, %s), decode(%s, 'hex'))",
                (key, msg, key, msg, expected_hex),
            ).fetchone()
            assert row == (expected_hex, True), f"PostgreSQL HMAC mismatch on RFC 4231 case {idx}"


def test_concurrent_nonce_replay_and_rollback_behavior(db_settings) -> None:
    """Concurrent replay of the same nonce allows only one winner; rollback releases nonce cleanly."""
    ts_iso, nonce, sig = sign_trusted_context("aster", "aster-hr-employee", db_settings.context_secret)

    # Case A: Two concurrent workers try to commit with the same nonce -> exactly 1 succeeds, 1 fails replay.
    def worker(delay_commit: float) -> str:
        import time

        with psycopg.connect(**db_settings.psycopg_kwargs(role="runtime", database=db_settings.test_db_name)) as conn:
            with conn.transaction():
                conn.execute(
                    "SELECT rag.set_trusted_context(%s, %s, %s::timestamptz, %s, %s)",
                    ("aster", "aster-hr-employee", ts_iso, nonce, sig),
                )
                time.sleep(delay_commit)
                return "ok"

    with ThreadPoolExecutor(max_workers=2) as pool:
        f1 = pool.submit(worker, 0.25)
        f2 = pool.submit(worker, 0.25)
        outcomes = []
        for fut in (f1, f2):
            try:
                outcomes.append(fut.result())
            except errors.RaiseException as exc:
                outcomes.append(f"replay:{exc}")

    assert outcomes.count("ok") == 1
    assert sum(1 for item in outcomes if item.startswith("replay:")) == 1

    # Case B: Transaction 1 sets context and rolls back -> Transaction 2 with same nonce succeeds.
    ts2, nonce2, sig2 = sign_trusted_context("aster", "aster-hr-employee", db_settings.context_secret)
    with psycopg.connect(**db_settings.psycopg_kwargs(role="runtime", database=db_settings.test_db_name)) as c1:
        c1.execute(
            "SELECT rag.set_trusted_context(%s, %s, %s::timestamptz, %s, %s)",
            ("aster", "aster-hr-employee", ts2, nonce2, sig2),
        )
        c1.rollback()

    with psycopg.connect(**db_settings.psycopg_kwargs(role="runtime", database=db_settings.test_db_name)) as c2:
        with c2.transaction():
            res = c2.execute(
                "SELECT rag.set_trusted_context(%s, %s, %s::timestamptz, %s, %s)",
                ("aster", "aster-hr-employee", ts2, nonce2, sig2),
            ).fetchone()[0]
            assert res is True


def test_expired_nonces_pruned_to_prevent_unbounded_growth(db_settings) -> None:
    stale_nonce = f"stale-{secrets.token_hex(8)}"
    with _admin_connect(db_settings, dbname=db_settings.test_db_name) as admin:
        admin.execute(
            "INSERT INTO rag_internal.used_nonces (nonce, expires_at) VALUES (%s, %s)",
            (stale_nonce, datetime.now(timezone.utc) - timedelta(minutes=10)),
        )
        admin.commit()

    ts_iso, fresh_nonce, sig = sign_trusted_context("aster", "aster-hr-employee", db_settings.context_secret)
    with psycopg.connect(**db_settings.psycopg_kwargs(role="runtime", database=db_settings.test_db_name)) as conn:
        with conn.transaction():
            conn.execute(
                "SELECT rag.set_trusted_context(%s, %s, %s::timestamptz, %s, %s)",
                ("aster", "aster-hr-employee", ts_iso, fresh_nonce, sig),
            )

    with _admin_connect(db_settings, dbname=db_settings.test_db_name) as admin:
        stale_exists = admin.execute(
            "SELECT 1 FROM rag_internal.used_nonces WHERE nonce = %s", (stale_nonce,)
        ).fetchone()
        fresh_exists = admin.execute(
            "SELECT 1 FROM rag_internal.used_nonces WHERE nonce = %s", (fresh_nonce,)
        ).fetchone()
        assert stale_exists is None
        assert fresh_exists == (1,)


def test_pg_temp_shadow_table_cannot_hijack_security_definer(db_settings) -> None:
    """Verify TEMP table creation is revoked from rag_runtime and search_path excludes pg_temp."""
    with psycopg.connect(**db_settings.psycopg_kwargs(role="runtime", database=db_settings.test_db_name)) as conn:
        with pytest.raises(errors.InsufficientPrivilege):
            conn.execute(
                "CREATE TEMP TABLE users (tenant_id text, id text, db_login name, department_id text, clearance int, active bool)"
            )
        conn.rollback()

    with _admin_connect(db_settings, dbname=db_settings.test_db_name) as admin:
        rows = admin.execute(
            """
            SELECT p.proname, p.proconfig
            FROM pg_proc p
            JOIN pg_namespace n ON n.oid = p.pronamespace
            WHERE n.nspname IN ('rag', 'rag_internal') AND p.prosecdef
            """
        ).fetchall()
        assert rows
        for proname, proconfig in rows:
            assert proconfig and any(c.startswith("search_path=") and "pg_temp" not in c for c in proconfig), (
                f"{proname} search_path must exclude pg_temp: {proconfig}"
            )
