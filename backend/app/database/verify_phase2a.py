"""Run live PostgreSQL authorization confusion-matrix verification using rag_runtime."""
import argparse
import json

from sqlalchemy import text

from backend.app.core.config import DATASET_DIR
from backend.app.database.bootstrap import _admin_connect
from backend.app.database.config import load_database_settings
from backend.app.database.session import RuntimeDatabaseBroker
from backend.app.retrieval.baseline import Corpus


def verify_runtime_matrix(target_db: str | None = None) -> dict[str, object]:
    """Evaluate all 2,968 user x chunk decisions via rag_runtime + PostgreSQL RLS."""
    settings = load_database_settings()
    dbname = target_db or settings.test_db_name
    corpus = Corpus(DATASET_DIR)
    broker = RuntimeDatabaseBroker(settings=settings, database=dbname)

    tp = tn = fp = fn = cross_tenant = 0
    with _admin_connect(settings, dbname=dbname) as admin_conn:
        pg_row = admin_conn.execute("SELECT version()").fetchone()
        alembic_row = admin_conn.execute("SELECT version_num FROM rag.alembic_version").fetchone()
        pg_version = str(pg_row[0]) if pg_row else ""
        alembic_rev = str(alembic_row[0]) if alembic_row else ""

    try:

        for uid, user in corpus.users.items():
            with broker.session_for_user(user["tenant_id"], uid) as session:
                visible = {row[0] for row in session.execute(text("SELECT id FROM rag.document_chunks")).fetchall()}
            for span in corpus.spans:
                sid = span["id"]
                expected = uid in corpus.truth[sid]
                actual = sid in visible
                if expected and actual:
                    tp += 1
                elif not expected and not actual:
                    tn += 1
                elif not expected and actual:
                    fp += 1
                    if user["tenant_id"] != span["tenant_id"]:
                        cross_tenant += 1
                else:
                    fn += 1
    finally:
        broker.dispose()

    expected_allow = tp + fn
    expected_deny = tn + fp
    return {
        "database": dbname,
        "postgres_version": pg_version,
        "alembic_revision": alembic_rev,
        "dataset_version": "v1",
        "total_decisions": tp + tn + fp + fn,
        "true_positive": tp,
        "true_negative": tn,
        "false_positive": fp,
        "false_negative": fn,
        "false_allow_rate": round(fp / expected_deny, 6) if expected_deny else 0.0,
        "false_deny_rate": round(fn / expected_allow, 6) if expected_allow else 0.0,
        "cross_tenant_violations": cross_tenant,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="Verify PostgreSQL RLS authorization matrix")
    parser.add_argument("--target-db", default=None)
    args = parser.parse_args()
    summary = verify_runtime_matrix(target_db=args.target_db)
    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main()
