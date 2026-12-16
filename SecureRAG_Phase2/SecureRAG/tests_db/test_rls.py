"""Run only on a dedicated, seeded local synthetic database."""
import unittest
from psycopg import Error, errors, sql
from securerag.core import Corpus
from securerag.db_setup import admin_connect, user_connect, login_name
from securerag.db_demo import visible_chunks

class RLSIntegrationTests(unittest.TestCase):
    def setUp(self):
        self.c=Corpus()

    def visible(self, uid):
        with user_connect(uid) as conn:
            return {i for i,_ in visible_chunks(conn)}

    def test_database_matches_independent_ground_truth(self):
        for uid in self.c.users:
            with self.subTest(user=uid):
                expected={sid for sid, users in self.c.truth.items() if uid in users}
                self.assertEqual(self.visible(uid),expected)

    def test_runtime_roles_are_not_privileged(self):
        with admin_connect() as conn:
            for uid in self.c.users:
                row=conn.execute(
                    "SELECT rolsuper,rolbypassrls,rolcreaterole,rolcreatedb FROM pg_roles WHERE rolname=%s",
                    (login_name(uid),)).fetchone()
                self.assertEqual(row,(False,False,False,False))
            row=conn.execute("""SELECT relrowsecurity,relforcerowsecurity,pg_get_userbyid(relowner)
                FROM pg_class WHERE oid='rag.chunks'::regclass""").fetchone()
            self.assertEqual(row,(True,True,"rag_owner"))

    def test_chunk_id_lookup_does_not_bypass_rls(self):
        with user_connect("aster-finance-employee") as conn:
            for denied in ("aster-finance-01-p3","aster-finance-01-p4","birch-finance-01-p1"):
                self.assertIsNone(conn.execute("SELECT content FROM rag.chunks WHERE id=%s",(denied,)).fetchone())

    def test_policy_and_identity_tables_not_readable(self):
        for table in ("users","policies","policy_user_grants","policy_role_grants","documents"):
            with self.subTest(table=table), user_connect("aster-finance-employee") as conn:
                with self.assertRaises(errors.InsufficientPrivilege):
                    conn.execute(sql.SQL("SELECT * FROM rag.{}").format(sql.Identifier(table)))
                conn.rollback()

    def test_identity_is_session_login(self):
        uid="aster-finance-employee"
        expected=self.visible(uid)
        with user_connect(uid) as conn:
            self.assertEqual(conn.execute("SELECT session_user").fetchone()[0],login_name(uid))
            conn.execute("SET ROLE rag_reader")
            self.assertEqual({i for i,_ in visible_chunks(conn)},expected)

    def test_reader_cannot_change_data(self):
        with user_connect("aster-finance-employee") as conn:
            with self.assertRaises(errors.InsufficientPrivilege):
                conn.execute("UPDATE rag.chunks SET content='invalid'")
            conn.rollback()

    def test_reader_cannot_turn_off_rls(self):
        with user_connect("aster-finance-employee") as conn:
            conn.execute("SET LOCAL row_security=off")
            with self.assertRaises(errors.InsufficientPrivilege):
                conn.execute("SELECT id FROM rag.chunks")
            conn.rollback()

    def test_active_flag_revocation(self):
        uid="aster-finance-manager"
        with admin_connect() as admin:
            before=admin.execute("SELECT active FROM rag.users WHERE tenant_id=%s AND id=%s",("aster",uid)).fetchone()[0]
        try:
            with admin_connect() as admin:
                admin.execute("UPDATE rag.users SET active=false WHERE tenant_id=%s AND id=%s",("aster",uid))
            self.assertEqual(self.visible(uid),set())
        finally:
            with admin_connect() as admin:
                admin.execute("UPDATE rag.users SET active=%s WHERE tenant_id=%s AND id=%s",(before,"aster",uid))

    def test_source_permission_revocation(self):
        uid="aster-finance-manager"
        doc="aster-finance-01"
        with admin_connect() as admin:
            before=admin.execute("SELECT active FROM rag.documents WHERE tenant_id=%s AND id=%s",("aster",doc)).fetchone()[0]
        try:
            with admin_connect() as admin:
                admin.execute("UPDATE rag.documents SET active=false WHERE tenant_id=%s AND id=%s",("aster",doc))
            self.assertFalse(any(s.startswith(doc+"-") for s in self.visible(uid)))
        finally:
            with admin_connect() as admin:
                admin.execute("UPDATE rag.documents SET active=%s WHERE tenant_id=%s AND id=%s",(before,"aster",doc))

    def test_cross_tenant_foreign_key(self):
        with admin_connect() as conn:
            with self.assertRaises(errors.ForeignKeyViolation):
                conn.execute("INSERT INTO rag.policy_user_grants VALUES (%s,%s,%s,'allow')",
                             ("aster","aster-finance-audit","birch-auditor"))
            conn.rollback()

if __name__=="__main__":
    unittest.main()
