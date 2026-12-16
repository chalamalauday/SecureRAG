"""Phase 2 database read demo; only authenticated test identities, no similarity yet."""
import argparse
from .db_setup import user_connect

def visible_chunks(conn):
    # No WHERE clause: PostgreSQL RLS is the enforcement boundary.
    with conn.cursor() as cur:
        cur.execute("SELECT id, content FROM rag.chunks ORDER BY id")
        return cur.fetchall()

if __name__=="__main__":
    p=argparse.ArgumentParser(description="Local synthetic RLS demo")
    p.add_argument("--user",required=True)
    args=p.parse_args()
    with user_connect(args.user) as conn:
        rows=visible_chunks(conn)
        print(f"{len(rows)} permitted rows")
        for cid,text in rows:
            print(f"{cid}: {text}")
