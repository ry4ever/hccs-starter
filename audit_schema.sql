-- AIScale.pro HCCS v1.0 — Append-Only AI Compliance Audit Schema
-- Mapped to SOC 2 CC7.2, DOT 49 CFR §40.333, HIPAA §164.312(b), and GDPR Art. 30
-- Full specification: https://aiscale.pro/framework/hccs

CREATE EXTENSION IF NOT EXISTS pgcrypto;
CREATE EXTENSION IF NOT EXISTS vector;

CREATE TABLE IF NOT EXISTS ai_compliance_audit_log (
  id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  occurred_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
  actor_id        TEXT NOT NULL,
  tenant_id       TEXT NOT NULL,
  workflow_name   TEXT NOT NULL,
  model_name      TEXT NOT NULL,
  model_sha256    TEXT NOT NULL,
  prompt_version  TEXT NOT NULL,
  pii_redacted    BOOLEAN NOT NULL DEFAULT false,
  input_sha256    TEXT NOT NULL,
  output_sha256   TEXT NOT NULL,
  human_reviewer  TEXT,
  approval_status TEXT NOT NULL DEFAULT 'pending'
    CHECK (approval_status IN ('auto_passed', 'pending', 'approved', 'rejected'))
);

CREATE INDEX IF NOT EXISTS idx_audit_tenant_time
  ON ai_compliance_audit_log (tenant_id, occurred_at DESC);

CREATE INDEX IF NOT EXISTS idx_audit_workflow_status
  ON ai_compliance_audit_log (workflow_name, approval_status);

-- Prevent accidental mutation or deletion of audit records
CREATE OR REPLACE FUNCTION prevent_audit_mutation()
RETURNS trigger AS $$
BEGIN
  RAISE EXCEPTION 'ai_compliance_audit_log is append-only; UPDATE/DELETE is prohibited';
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS trg_no_audit_update ON ai_compliance_audit_log;
CREATE TRIGGER trg_no_audit_update
  BEFORE UPDATE OR DELETE ON ai_compliance_audit_log
  FOR EACH ROW EXECUTE FUNCTION prevent_audit_mutation();
