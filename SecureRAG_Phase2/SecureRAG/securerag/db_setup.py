"""Local synthetic PostgreSQL lab setup. Admin credentials never used by retrieval."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
from .generate import generate

ROOT = Path(__file__).resolve().parents[1]
ENV = ROOT / ".env"
CREDS = ROOT / ".demo-credentials.json"

def exclusive_write(path, text):
    # Exclusive create: never overwrite existing secrets.
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(text)

def init_env():
    exclusive_write(ENV, f"POSTGRES_PASSWORD={secrets.token_urlsafe(40)}\nPOSTGRES_PORT=55432\n")
    print("Created local .env. Keep it private.")

def config():
    values = {}
    for line in ENV.read_text(encoding="utf-8").splitlines():
        if line.strip() and not line.startswith("#"):
            k, v = line.split("=", 1)
            values[k] = v
    return dict(host="127.0.0.1", port=int(values["POSTGRES_PORT"]),
                dbname="securerag", connect_timeout=5)

def admin_connect():
    import psycopg
    password = next(line.split("=", 1)[1] for line in ENV.read_text().splitlines()
                    if line.startswith("POSTGRES_PASSWORD="))
    return psycopg.connect(**config(), user="postgres", password=password)

def user_connect(user_id):
    import psycopg
    credentials = json.loads(CREDS.read_text(encoding="utf-8"))
    # This is a local developer-only credential file. Not an API or authentication flow.
    entry = credentials[user_id]
    return psycopg.connect(**config(), user=entry["login"], password=entry["password"])

def login_name(uid):
    if not re.fullmatch(r"[a-z0-9-]+", uid):
        raise ValueError("unexpected synthetic identity")
    result = "rag_user_" + uid.replace("-", "_")
    if len(result) > 63:
        raise ValueError("login identifier too long")
    return result

def seed():
    from psycopg import sql
    if CREDS.exists():
        raise FileExistsError("Existing demo credentials found; seed is a one-time operation.")
    data=generate()
    credentials = {}
    with admin_connect() as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT count(*) FROM rag.tenants")
            if cur.fetchone()[0]:
                raise RuntimeError("Database already seeded; refusing to overwrite.")
            for tenant in sorted({u["tenant_id"] for u in data["users"]}):
                cur.execute("INSERT INTO rag.tenants VALUES (%s)", (tenant,))
            for u in data["users"]:
                login=login_name(u["id"])
                password=secrets.token_urlsafe(32)
                cur.execute(sql.SQL("CREATE ROLE {} LOGIN INHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS PASSWORD {}").format(sql.Identifier(login),sql.Literal(password)))
                cur.execute(sql.SQL("GRANT rag_reader TO {}").format(sql.Identifier(login)))
                credentials[u["id"]] = {"login":login, "password":password}
                cur.execute("INSERT INTO rag.users VALUES (%s,%s,%s,%s,%s,%s)",
                            (u["tenant_id"],u["id"],login,u["department"],u["clearance"],u["active"]))
                for role in u["roles"]:
                    cur.execute("INSERT INTO rag.roles VALUES (%s,%s) ON CONFLICT DO NOTHING",(u["tenant_id"],role))
                    cur.execute("INSERT INTO rag.user_roles VALUES (%s,%s,%s)",(u["tenant_id"],u["id"],role))
            for p in data["policies"]:
                t,pid=p["tenant_id"],p["id"]
                cur.execute("INSERT INTO rag.policies (tenant_id,id,department,min_clearance) VALUES (%s,%s,%s,%s)",(t,pid,p.get("department"),p["min_clearance"]))
                for r in p["roles"]:
                    cur.execute("INSERT INTO rag.policy_role_grants VALUES (%s,%s,%s,'allow')",(t,pid,r))
                for effect, key in (("allow","users"),("deny","denied_users")):
                    for uid in p[key]:
                        cur.execute("INSERT INTO rag.policy_user_grants VALUES (%s,%s,%s,%s)",(t,pid,uid,effect))
            for d in data["documents"]:
                cur.execute("INSERT INTO rag.documents VALUES (%s,%s,%s,%s,%s)",(d["tenant_id"],d["id"],d["title"],d["source_policy_id"],d["active"]))
            for s in data["spans"]:
                cur.execute("INSERT INTO rag.sections VALUES (%s,%s,%s) ON CONFLICT DO NOTHING",(s["tenant_id"],s["document_id"],s["section_id"]))
                cur.execute("INSERT INTO rag.chunks (tenant_id,id,document_id,section_id,ordinal,policy_id,content,content_sha256,active) VALUES (%s,%s,%s,%s,%s,%s,%s,%s,true)",
                            (s["tenant_id"],s["id"],s["document_id"],s["section_id"],s["order"],s["policy_id"],s["text"],hashlib.sha256(s["text"].encode()).hexdigest()))
        # Write secrets before commit. If commit fails, do not reuse this file; investigate.
        exclusive_write(CREDS, json.dumps(credentials,indent=2)+"\n")
    print(f"Seeded {len(data['users'])} synthetic identities and {len(data['spans'])} protected chunks.")
    print("Demo credentials are local secrets; never commit or share them.")

if __name__ == "__main__":
    p=argparse.ArgumentParser()
    p.add_argument("action",choices=("init-env","seed"))
    args=p.parse_args()
    (init_env if args.action=="init-env" else seed)()
