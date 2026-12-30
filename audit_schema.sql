-- AIScale.pro HCCS v1.0 — Append-Only Audit & RLS RAG Schema
--
-- Compliance scope note:
--   - `ai_compliance_audit_log` and `ai_human_signoffs` record tamper-evident
--     inference metadata and SHA-256 hashes (SOC 2 CC7.2, HIPAA §164.312(b)).
--   - Hash-only logs do NOT replace record-retention mandates such as DOT
--     49 CFR §40.333, which require retaining the actual signed SAP/testing
--     records in encrypted, access-controlled archival storage.
--   - Under GDPR, cryptographic hashes of personal data and `actor_id` remain
--     pseudonymous personal data and require a documented retention schedule.
--
-- Ownership & Least Privilege:
--   - `init-db/00_init_roles.sh` creates `hccs_app` using `HCCS_APP_DB_PASSWORD`
--     before this script runs as `hccs_admin` (table owner).
--   - Application services connect as `hccs_app` (SELECT/INSERT only on audit
--     tables; cannot ALTER, DROP, TRUNCATE, or disable triggers).

CREATE EXTENSION IF NOT EXISTS pgcrypto;
CREATE EXTENSION IF NOT EXISTS vector;

-- 1. Append-only inference audit log (hashes + metadata only; no raw PHI/PII)
CREATE TABLE IF NOT EXISTS ai_compliance_audit_log (
  id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  occurred_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
  actor_id        TEXT NOT NULL,
  tenant_id       TEXT NOT NULL,
  workflow_name   TEXT NOT NULL,
  model_name      TEXT NOT NULL,
  model_sha256    TEXT NOT NULL CHECK (model_sha256 ~ '^sha256:[0-9a-f]{64}$'),
  prompt_version  TEXT NOT NULL,
  pii_redacted    BOOLEAN NOT NULL DEFAULT false,
  schema_valid    BOOLEAN NOT NULL DEFAULT true,
  input_sha256    TEXT NOT NULL CHECK (input_sha256 ~ '^[0-9a-f]{64}$'),
  output_sha256   TEXT NOT NULL CHECK (output_sha256 ~ '^[0-9a-f]{64}$'),
  approval_status TEXT NOT NULL DEFAULT 'pending'
    CHECK (approval_status IN ('pending')),
  UNIQUE (id, tenant_id)
);

CREATE INDEX IF NOT EXISTS idx_audit_tenant_time
  ON ai_compliance_audit_log (tenant_id, occurred_at DESC);

CREATE INDEX IF NOT EXISTS idx_audit_workflow_status
  ON ai_compliance_audit_log (workflow_name, approval_status);

-- 2. Separate append-only human-in-the-loop signoff table
--    Composite FK (audit_id, tenant_id) prevents cross-tenant signoffs at the DB layer.
CREATE TABLE IF NOT EXISTS ai_human_signoffs (
  id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  audit_id        UUID NOT NULL,
  tenant_id       TEXT NOT NULL,
  reviewer_id     TEXT NOT NULL,
  decision        TEXT NOT NULL CHECK (decision IN ('approved', 'rejected')),
  rationale       TEXT,
  signed_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
  FOREIGN KEY (audit_id, tenant_id)
    REFERENCES ai_compliance_audit_log (id, tenant_id)
);

CREATE INDEX IF NOT EXISTS idx_signoffs_audit_id
  ON ai_human_signoffs (audit_id, signed_at DESC);

-- 3. Tenant-isolated RAG document store (erasable Layer 3 storage, separate from audit log)
CREATE TABLE IF NOT EXISTS rag_documents (
  id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id       TEXT NOT NULL,
  source_ref      TEXT NOT NULL,
  content         TEXT NOT NULL,
  embedding       vector(768),
  created_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- 4. Separation of duties: prevent self-approval at the database layer
CREATE OR REPLACE FUNCTION prevent_self_approval()
RETURNS trigger AS $$
DECLARE
  origin_actor TEXT;
BEGIN
  SELECT actor_id
    INTO origin_actor
    FROM ai_compliance_audit_log
   WHERE id = NEW.audit_id
     AND tenant_id = NEW.tenant_id;

  IF origin_actor IS NULL THEN
    RAISE EXCEPTION 'Audit record % not found for tenant %', NEW.audit_id, NEW.tenant_id;
  END IF;

  IF origin_actor = NEW.reviewer_id THEN
    RAISE EXCEPTION 'Self-approval is prohibited: reviewer_id (%) cannot approve own audit record %',
      NEW.reviewer_id, NEW.audit_id;
  END IF;

  RETURN NEW;
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS trg_no_self_approval ON ai_human_signoffs;
CREATE TRIGGER trg_no_self_approval
  BEFORE INSERT ON ai_human_signoffs
  FOR EACH ROW EXECUTE FUNCTION prevent_self_approval();

-- 5. Immutability triggers blocking UPDATE, DELETE, AND TRUNCATE
CREATE OR REPLACE FUNCTION prevent_audit_mutation()
RETURNS trigger AS $$
BEGIN
  RAISE EXCEPTION 'Audit tables are strictly append-only; UPDATE, DELETE, and TRUNCATE are prohibited';
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS trg_no_audit_update ON ai_compliance_audit_log;
CREATE TRIGGER trg_no_audit_update
  BEFORE UPDATE OR DELETE ON ai_compliance_audit_log
  FOR EACH ROW EXECUTE FUNCTION prevent_audit_mutation();

DROP TRIGGER IF EXISTS trg_no_audit_truncate ON ai_compliance_audit_log;
CREATE TRIGGER trg_no_audit_truncate
  BEFORE TRUNCATE ON ai_compliance_audit_log
  FOR EACH STATEMENT EXECUTE FUNCTION prevent_audit_mutation();

DROP TRIGGER IF EXISTS trg_no_signoff_update ON ai_human_signoffs;
CREATE TRIGGER trg_no_signoff_update
  BEFORE UPDATE OR DELETE ON ai_human_signoffs
  FOR EACH ROW EXECUTE FUNCTION prevent_audit_mutation();

DROP TRIGGER IF EXISTS trg_no_signoff_truncate ON ai_human_signoffs;
CREATE TRIGGER trg_no_signoff_truncate
  BEFORE TRUNCATE ON ai_human_signoffs
  FOR EACH STATEMENT EXECUTE FUNCTION prevent_audit_mutation();

-- 6. Row-Level Security (RLS) enforced per tenant_id via session setting `app.current_tenant_id`
ALTER TABLE ai_compliance_audit_log ENABLE ROW LEVEL SECURITY;
ALTER TABLE ai_compliance_audit_log FORCE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS p_audit_tenant_isolation ON ai_compliance_audit_log;
CREATE POLICY p_audit_tenant_isolation ON ai_compliance_audit_log
  USING (tenant_id = current_setting('app.current_tenant_id', true))
  WITH CHECK (tenant_id = current_setting('app.current_tenant_id', true));

ALTER TABLE ai_human_signoffs ENABLE ROW LEVEL SECURITY;
ALTER TABLE ai_human_signoffs FORCE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS p_signoffs_tenant_isolation ON ai_human_signoffs;
CREATE POLICY p_signoffs_tenant_isolation ON ai_human_signoffs
  USING (tenant_id = current_setting('app.current_tenant_id', true))
  WITH CHECK (tenant_id = current_setting('app.current_tenant_id', true));

ALTER TABLE rag_documents ENABLE ROW LEVEL SECURITY;
ALTER TABLE rag_documents FORCE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS p_rag_tenant_isolation ON rag_documents;
CREATE POLICY p_rag_tenant_isolation ON rag_documents
  USING (tenant_id = current_setting('app.current_tenant_id', true))
  WITH CHECK (tenant_id = current_setting('app.current_tenant_id', true));

-- 7. Least-privilege grants for hccs_app
REVOKE ALL ON ai_compliance_audit_log, ai_human_signoffs, rag_documents FROM PUBLIC;
GRANT SELECT, INSERT ON ai_compliance_audit_log TO hccs_app;
GRANT SELECT, INSERT ON ai_human_signoffs TO hccs_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON rag_documents TO hccs_app;
