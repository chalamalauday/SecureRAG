"""Verify Tasks 3 & 4: pgvector extension version, fresh & Phase-4-upgraded schemas, RLS, ownership, privileges, and data counts."""
import json
from pathlib import Path
from backend.app.core.config import REPO_ROOT
from backend.app.database.bootstrap import _admin_connect, ensure_policy_admin_role
from backend.app.database.config import load_database_settings


def inspect_db(settings, dbname: str) -> dict:
    with _admin_connect(settings, dbname=dbname) as conn:
        ext = conn.execute("SELECT extname, extversion FROM pg_extension WHERE extname = 'vector'").fetchone()
        vec_dim = conn.execute("SELECT vector_dims('[1,2,3]'::public.vector)").fetchone()[0]
        rls = conn.execute(
            "SELECT relrowsecurity, relforcerowsecurity, pg_get_userbyid(relowner) "
            "FROM pg_class WHERE oid = 'rag.chunk_embeddings'::regclass"
        ).fetchone()
        policies = conn.execute(
            "SELECT policyname, cmd, roles FROM pg_policies WHERE schemaname = 'rag' AND tablename = 'chunk_embeddings' ORDER BY policyname"
        ).fetchall()
        fks = conn.execute(
            "SELECT conname FROM pg_constraint WHERE conrelid = 'rag.chunk_embeddings'::regclass AND contype IN ('f','c','u') ORDER BY conname"
        ).fetchall()
        priv_runtime = [
            r[0]
            for r in conn.execute(
                "SELECT privilege_type FROM information_schema.role_table_grants "
                "WHERE table_schema='rag' AND table_name='chunk_embeddings' AND grantee='rag_runtime' ORDER BY privilege_type"
            ).fetchall()
        ]
        priv_ingestor = [
            r[0]
            for r in conn.execute(
                "SELECT privilege_type FROM information_schema.role_table_grants "
                "WHERE table_schema='rag' AND table_name='chunk_embeddings' AND grantee='rag_ingestor' ORDER BY privilege_type"
            ).fetchall()
        ]
        counts = conn.execute(
            "SELECT "
            "(SELECT count(*) FROM rag.users), "
            "(SELECT count(*) FROM rag.policies), "
            "(SELECT count(*) FROM rag.documents), "
            "(SELECT count(*) FROM rag.document_chunks), "
            "(SELECT count(*) FROM rag.evaluation_queries)"
        ).fetchone()
        alembic_revs = [r[0] for r in conn.execute("SELECT version_num FROM rag.alembic_version ORDER BY version_num").fetchall()]
        return {
            "database": dbname,
            "alembic_revisions": alembic_revs,
            "pg_extension_vector": list(ext) if ext else None,
            "vector_dims_probe": vec_dim,
            "chunk_embeddings_rls_and_owner": list(rls) if rls else None,
            "chunk_embeddings_policies": [[p[0], p[1], list(p[2])] for p in policies],
            "chunk_embeddings_constraints": [c[0] for c in fks],
            "runtime_privileges": priv_runtime,
            "ingestor_privileges": priv_ingestor,
            "table_counts": {
                "users": counts[0],
                "policies": counts[1],
                "documents": counts[2],
                "chunks": counts[3],
                "evaluation_queries": counts[4],
            },
        }


def main() -> None:
    s = load_database_settings()
    ensure_policy_admin_role(s, ("securerag_fresh_verify",))
    report = {
        db: inspect_db(s, db)
        for db in (s.db_name, s.test_db_name, "securerag_fresh_verify")
    }
    with _admin_connect(s, dbname="postgres") as admin:
        admin.autocommit = True
        admin.execute("DROP DATABASE IF EXISTS securerag_fresh_verify")
    report["fresh_verify_db_dropped"] = True
    out = REPO_ROOT / "research" / "results" / "phase5b_pgvector_migration_verification.json"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
