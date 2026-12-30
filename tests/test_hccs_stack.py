"""
End-to-end runtime verification suite for HCCS Starter.

Tests:
  1. Gateway unit & integration behaviors (JWT auth, 7 starter regex redactors,
     real Ollama /api/tags digest lookup + mismatch 409, JSON schema validation 422,
     fail-closed Postgres audit persistence, RLS tenant isolation, reviewer signoff).
  2. Live PostgreSQL audit_schema.sql controls (hccs_app least-privilege grants,
     UPDATE/DELETE/TRUNCATE immutability triggers, FORCE ROW LEVEL SECURITY).
"""

import os
import subprocess
import time
from datetime import datetime, timezone

import httpx
import jwt
import psycopg
import pytest

GATEWAY_URL = os.getenv("TEST_GATEWAY_URL", "http://127.0.0.1:8000")
JWT_SECRET = os.getenv("HCCS_JWT_SECRET", "ci-test-jwt-secret-32-bytes-minimum!!")
ADMIN_DSN = os.getenv(
    "TEST_ADMIN_DSN",
    "postgresql://hccs_admin:change-me-admin-in-production@127.0.0.1:5432/hccs_compliance",
)
APP_DSN = os.getenv(
    "TEST_APP_DSN",
    "postgresql://hccs_app:change-me-app-in-production@127.0.0.1:5432/hccs_compliance",
)
MOCK_DIGEST = os.getenv(
    "HCCS_EXPECTED_MODEL_DIGEST",
    "sha256:" + "a" * 64,
)


def make_token(actor_id: str, tenant_id: str, role: str = "operator") -> str:
    return jwt.encode(
        {
            "sub": actor_id,
            "tenant_id": tenant_id,
            "role": role,
            "iat": int(datetime.now(timezone.utc).timestamp()),
        },
        JWT_SECRET,
        algorithm="HS256",
    )


def test_health_endpoint():
    r = httpx.get(f"{GATEWAY_URL}/health", timeout=10)
    assert r.status_code == 200
    body = r.json()
    assert body["status"] == "ok"
    assert body["digest_pin_enforced"] is True


def test_unauthenticated_request_rejected():
    r = httpx.post(
        f"{GATEWAY_URL}/v1/compliant-chat",
        json={"prompt": "hello"},
        timeout=10,
    )
    assert r.status_code == 401


def test_invalid_jwt_rejected():
    r = httpx.post(
        f"{GATEWAY_URL}/v1/compliant-chat",
        headers={"Authorization": "Bearer not-a-valid-token"},
        json={"prompt": "hello"},
        timeout=10,
    )
    assert r.status_code == 401


def test_redaction_digest_pin_audit_and_signoff_flow():
    op_token = make_token("alice", "tenant-alpha", "operator")
    prompt = (
        "Driver SSN 123-45-6789 card 4111111111111111 key sk-1234567890abcdefghijkl "
        "email alice@example.org phone 303-555-0199 dob 04/12/1984 ip 10.20.30.40 "
        "name John Doe"
    )
    r = httpx.post(
        f"{GATEWAY_URL}/v1/compliant-chat",
        headers={"Authorization": f"Bearer {op_token}"},
        json={
            "workflow_name": "dot_49cfr40_sap_draft",
            "model": "qwen2.5:32b",
            "prompt_version": "v1.1",
            "prompt": prompt,
            "response_schema": {
                "type": "object",
                "required": ["echoed_prompt", "requires_sap_signoff"],
                "properties": {
                    "echoed_prompt": {"type": "string"},
                    "requires_sap_signoff": {"const": True},
                },
            },
        },
        timeout=15,
    )
    assert r.status_code == 200, r.text
    data = r.json()
    assert data["approval_status"] == "pending"
    echoed = data["response"]["echoed_prompt"]

    # Verify all 7 structured starter patterns were redacted before reaching Ollama
    for secret in [
        "123-45-6789",
        "4111111111111111",
        "sk-1234567890abcdefghijkl",
        "alice@example.org",
        "303-555-0199",
        "04/12/1984",
        "10.20.30.40",
    ]:
        assert secret not in echoed
    # Confirm free-text name is NOT claimed to be caught by starter regex
    assert "John Doe" in echoed

    audit = data["audit"]
    assert audit["model_sha256"] == MOCK_DIGEST
    assert audit["pii_redacted"] is True
    assert audit["schema_valid"] is True
    audit_id = audit["id"]

    # Non-reviewer cannot sign off
    r_forbid = httpx.post(
        f"{GATEWAY_URL}/v1/approvals/{audit_id}",
        headers={"Authorization": f"Bearer {op_token}"},
        json={"decision": "approved", "rationale": "operator attempt"},
        timeout=10,
    )
    assert r_forbid.status_code == 403

    # Reviewer CAN sign off -> inserts row in ai_human_signoffs
    rev_token = make_token("dr-sap", "tenant-alpha", "sap_reviewer")
    r_ok = httpx.post(
        f"{GATEWAY_URL}/v1/approvals/{audit_id}",
        headers={"Authorization": f"Bearer {rev_token}"},
        json={"decision": "approved", "rationale": "Verified per 49 CFR 40.291"},
        timeout=10,
    )
    assert r_ok.status_code == 200, r_ok.text
    assert r_ok.json()["decision"] == "approved"


def test_digest_mismatch_returns_409():
    op_token = make_token("alice", "tenant-alpha", "operator")
    r = httpx.post(
        f"{GATEWAY_URL}/v1/compliant-chat",
        headers={"Authorization": f"Bearer {op_token}"},
        json={"model": "wrong-digest-model:latest", "prompt": "hello"},
        timeout=10,
    )
    assert r.status_code == 409


def test_json_schema_violation_returns_422_and_persists_audit():
    op_token = make_token("alice", "tenant-alpha", "operator")
    r = httpx.post(
        f"{GATEWAY_URL}/v1/compliant-chat",
        headers={"Authorization": f"Bearer {op_token}"},
        json={
            "workflow_name": "schema_fail_test",
            "model": "qwen2.5:32b",
            "prompt": "trigger schema mismatch",
            "response_schema": {
                "type": "object",
                "required": ["nonexistent_required_field"],
                "properties": {"nonexistent_required_field": {"type": "number"}},
            },
        },
        timeout=10,
    )
    assert r.status_code == 422

    # Verify failed validation was still logged with schema_valid = false
    with psycopg.connect(APP_DSN) as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT set_config('app.current_tenant_id', 'tenant-alpha', true)")
            cur.execute(
                "SELECT schema_valid FROM ai_compliance_audit_log WHERE workflow_name = 'schema_fail_test'"
            )
            rows = cur.fetchall()
            assert len(rows) >= 1
            assert rows[-1][0] is False


def test_postgres_immutability_rls_and_least_privilege():
    # 1. RLS isolation: tenant-beta cannot see tenant-alpha's audit rows
    with psycopg.connect(APP_DSN) as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT set_config('app.current_tenant_id', 'tenant-alpha', true)")
            cur.execute("SELECT count(*) FROM ai_compliance_audit_log")
            alpha_count = cur.fetchone()[0]
            assert alpha_count >= 1

        with conn.cursor() as cur:
            cur.execute("SELECT set_config('app.current_tenant_id', 'tenant-beta', true)")
            cur.execute("SELECT count(*) FROM ai_compliance_audit_log")
            beta_count = cur.fetchone()[0]
            assert beta_count == 0

    # 2. hccs_app cannot UPDATE, DELETE, TRUNCATE, or DROP TRIGGER
    for stmt in [
        "UPDATE ai_compliance_audit_log SET workflow_name = 'tampered'",
        "DELETE FROM ai_compliance_audit_log",
        "TRUNCATE TABLE ai_compliance_audit_log",
        "DROP TRIGGER trg_no_audit_update ON ai_compliance_audit_log",
        "TRUNCATE TABLE ai_human_signoffs",
    ]:
        with psycopg.connect(APP_DSN) as conn:
            with conn.cursor() as cur:
                cur.execute("SELECT set_config('app.current_tenant_id', 'tenant-alpha', true)")
                with pytest.raises(psycopg.Error):
                    cur.execute(stmt)
                conn.rollback()

    # 3. Even hccs_admin is blocked on UPDATE, DELETE, TRUNCATE by triggers
    for stmt in [
        "UPDATE ai_compliance_audit_log SET workflow_name = 'tampered'",
        "DELETE FROM ai_compliance_audit_log",
        "TRUNCATE TABLE ai_compliance_audit_log",
    ]:
        with psycopg.connect(ADMIN_DSN) as conn:
            with conn.cursor() as cur:
                cur.execute("SELECT set_config('app.current_tenant_id', 'tenant-alpha', true)")
                with pytest.raises(psycopg.Error):
                    cur.execute(stmt)
                conn.rollback()
