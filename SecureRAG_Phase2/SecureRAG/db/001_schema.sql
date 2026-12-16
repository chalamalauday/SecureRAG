-- Fresh, dedicated development database only. No shared runtime admin account.
BEGIN;
CREATE EXTENSION IF NOT EXISTS vector;
CREATE ROLE rag_owner NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;
CREATE ROLE rag_reader NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;
REVOKE CREATE ON SCHEMA public FROM PUBLIC;
REVOKE CONNECT, TEMPORARY ON DATABASE securerag FROM PUBLIC;
GRANT CONNECT ON DATABASE securerag TO rag_reader;
CREATE SCHEMA rag AUTHORIZATION rag_owner;
SET ROLE rag_owner;
ALTER DEFAULT PRIVILEGES REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC;

CREATE TABLE rag.tenants (
    id text PRIMARY KEY
);
CREATE TABLE rag.users (
    tenant_id text NOT NULL REFERENCES rag.tenants(id),
    id text NOT NULL,
    db_login name NOT NULL UNIQUE,
    department text NOT NULL,
    clearance integer NOT NULL CHECK (clearance BETWEEN 0 AND 4),
    active boolean NOT NULL DEFAULT false,
    PRIMARY KEY (tenant_id,id)
);
CREATE TABLE rag.roles (
    tenant_id text NOT NULL REFERENCES rag.tenants(id),
    name text NOT NULL,
    PRIMARY KEY (tenant_id,name)
);
CREATE TABLE rag.user_roles (
    tenant_id text NOT NULL,
    user_id text NOT NULL,
    role_name text NOT NULL,
    PRIMARY KEY (tenant_id,user_id,role_name),
    FOREIGN KEY (tenant_id,user_id) REFERENCES rag.users(tenant_id,id),
    FOREIGN KEY (tenant_id,role_name) REFERENCES rag.roles(tenant_id,name)
);
CREATE TABLE rag.policies (
    tenant_id text NOT NULL REFERENCES rag.tenants(id),
    id text NOT NULL,
    department text,
    min_clearance integer NOT NULL CHECK (min_clearance BETWEEN 0 AND 4),
    active boolean NOT NULL DEFAULT true,
    version bigint NOT NULL DEFAULT 1 CHECK (version > 0),
    PRIMARY KEY (tenant_id,id)
);
CREATE TABLE rag.policy_role_grants (
    tenant_id text NOT NULL,
    policy_id text NOT NULL,
    role_name text NOT NULL,
    effect text NOT NULL CHECK (effect IN ('allow','deny')),
    PRIMARY KEY (tenant_id,policy_id,role_name,effect),
    FOREIGN KEY (tenant_id,policy_id) REFERENCES rag.policies(tenant_id,id),
    FOREIGN KEY (tenant_id,role_name) REFERENCES rag.roles(tenant_id,name)
);
CREATE TABLE rag.policy_user_grants (
    tenant_id text NOT NULL,
    policy_id text NOT NULL,
    user_id text NOT NULL,
    effect text NOT NULL CHECK (effect IN ('allow','deny')),
    PRIMARY KEY (tenant_id,policy_id,user_id,effect),
    FOREIGN KEY (tenant_id,policy_id) REFERENCES rag.policies(tenant_id,id),
    FOREIGN KEY (tenant_id,user_id) REFERENCES rag.users(tenant_id,id)
);
CREATE TABLE rag.documents (
    tenant_id text NOT NULL,
    id text NOT NULL,
    title text NOT NULL,
    source_policy_id text NOT NULL,
    active boolean NOT NULL DEFAULT false,
    PRIMARY KEY (tenant_id,id),
    FOREIGN KEY (tenant_id,source_policy_id) REFERENCES rag.policies(tenant_id,id)
);
CREATE TABLE rag.sections (
    tenant_id text NOT NULL,
    document_id text NOT NULL,
    id text NOT NULL,
    PRIMARY KEY (tenant_id,document_id,id),
    FOREIGN KEY (tenant_id,document_id) REFERENCES rag.documents(tenant_id,id)
);
CREATE TABLE rag.chunks (
    tenant_id text NOT NULL,
    id text NOT NULL,
    document_id text NOT NULL,
    section_id text NOT NULL,
    ordinal integer NOT NULL CHECK (ordinal > 0),
    policy_id text NOT NULL,
    content text NOT NULL,
    content_sha256 text NOT NULL CHECK (length(content_sha256) = 64),
    active boolean NOT NULL DEFAULT false,
    embedding public.vector(384), -- populated in a later ingestion milestone
    PRIMARY KEY (tenant_id,id),
    UNIQUE (tenant_id,document_id,ordinal),
    FOREIGN KEY (tenant_id,document_id,section_id) REFERENCES rag.sections(tenant_id,document_id,id),
    FOREIGN KEY (tenant_id,policy_id) REFERENCES rag.policies(tenant_id,id)
);
CREATE INDEX chunks_document_idx ON rag.chunks (tenant_id,document_id,section_id);
CREATE INDEX chunks_policy_idx ON rag.chunks (tenant_id,policy_id);
-- No shared ANN index in strict mode.

-- Internally used helper, not executable by ordinary logins.
CREATE FUNCTION rag.policy_allows(p_tenant text, p_user text, p_policy text)
RETURNS boolean LANGUAGE sql STABLE
SET search_path = pg_catalog, rag, pg_temp
AS $$
  SELECT EXISTS (
    SELECT 1 FROM rag.users u
    JOIN rag.policies p ON p.tenant_id = u.tenant_id AND p.id = p_policy
    WHERE u.tenant_id = p_tenant AND u.id = p_user
      AND u.active AND p.active AND u.clearance >= p.min_clearance
      AND (p.department IS NULL OR p.department = u.department)
      AND NOT EXISTS (
         SELECT 1 FROM rag.policy_user_grants g
         WHERE g.tenant_id=p.tenant_id AND g.policy_id=p.id AND g.user_id=u.id AND g.effect='deny'
      )
      AND NOT EXISTS (
         SELECT 1 FROM rag.policy_role_grants g
         JOIN rag.user_roles ur ON ur.tenant_id=g.tenant_id AND ur.role_name=g.role_name
         WHERE g.tenant_id=p.tenant_id AND g.policy_id=p.id AND ur.user_id=u.id AND g.effect='deny'
      )
      AND (
         EXISTS (
           SELECT 1 FROM rag.policy_user_grants g
           WHERE g.tenant_id=p.tenant_id AND g.policy_id=p.id AND g.user_id=u.id AND g.effect='allow'
         )
         OR EXISTS (
           SELECT 1 FROM rag.policy_role_grants g
           JOIN rag.user_roles ur ON ur.tenant_id=g.tenant_id AND ur.role_name=g.role_name
           WHERE g.tenant_id=p.tenant_id AND g.policy_id=p.id AND ur.user_id=u.id AND g.effect='allow'
         )
      )
  );
$$;

-- Resolve identity from the authenticated DB session; never from client attributes or a GUC.
-- Narrow definer helper only returns a boolean and does not read chunk content.
CREATE FUNCTION rag.can_read_chunk(p_tenant text, p_document text, p_policy text)
RETURNS boolean LANGUAGE sql STABLE SECURITY DEFINER
SET search_path = pg_catalog, rag, pg_temp
AS $$
  SELECT EXISTS (
    SELECT 1 FROM rag.users u
    JOIN rag.documents d ON d.tenant_id=u.tenant_id AND d.id=p_document
    WHERE u.db_login=session_user AND u.tenant_id=p_tenant
      AND u.active AND d.active
      AND rag.policy_allows(u.tenant_id,u.id,d.source_policy_id)
      AND rag.policy_allows(u.tenant_id,u.id,p_policy)
  );
$$;

REVOKE ALL ON FUNCTION rag.policy_allows(text,text,text) FROM PUBLIC;
REVOKE ALL ON FUNCTION rag.can_read_chunk(text,text,text) FROM PUBLIC;
ALTER TABLE rag.chunks ENABLE ROW LEVEL SECURITY;
ALTER TABLE rag.chunks FORCE ROW LEVEL SECURITY;
CREATE POLICY permitted_chunks ON rag.chunks FOR SELECT TO rag_reader
    USING (active AND rag.can_read_chunk(tenant_id,document_id,policy_id));

-- Explicit read boundary: no access to administrators' policy or identity tables.
REVOKE ALL ON ALL TABLES IN SCHEMA rag FROM PUBLIC, rag_reader;
GRANT USAGE ON SCHEMA rag TO rag_reader;
GRANT SELECT ON rag.chunks TO rag_reader;
GRANT EXECUTE ON FUNCTION rag.can_read_chunk(text,text,text) TO rag_reader;
RESET ROLE;
COMMIT;
