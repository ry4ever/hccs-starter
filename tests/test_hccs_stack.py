"""
End-to-end runtime verification suite for HCCS Starter (requires live Docker + Postgres).

Tests:
  1. Gateway HTTP flows (JWT auth, 7 starter regex redactors on BOTH prompt & system_prompt,
     canonical input_sha256 including system_prompt, Ollama /api/tags digest lookup + 409/404,
     JSON schema validation 422, fail-closed Postgres persistence).
  2. Cross-tenant signoff prevention at BOTH gateway (404) and PostgreSQL composite FK layer.
  3. Separation of duties (self-approval rejection) at BOTH gateway (403) and PostgreSQL trigger layer.
  4. Custom HCCS_APP_DB_PASSWORD working automatically without manual ALTER ROLE.
  5. Live PostgreSQL audit_schema.sql controls (hccs_app least-privilege grants,
     UPDATE/DELETE/TRUNCATE immutability triggers, FORCE ROW LEVEL SECURITY).
"""

import os
from datetime import datetime, timezone

import httpx
import jwt
import psycopg
import pytest

GATEWAY_URL = os.getenv("TEST_GATEWAY_URL", "http://127.0.0.1:8000")
JWT_SECRET = os.environ["HCCS_JWT_SECRET"]
ADMIN_PASSWORD = os.environ["HCCS_ADMIN_DB_PASSWORD"]
APP_PASSWORD = os.environ["HCCS_APP_DB_PASSWORD"]
MOCK_DIGEST = os.getenv("HCCS_EXPECTED_MODEL_DIGEST", "sha256:" + "a" * 64)


def connect_admin():
    return psycopg.connect(
        host="127.0.0.1",
        port=5432,
        dbname="hccs_compliance",
        user="hccs_admin",
        password=ADMIN_PASSWORD,
    )


def connect_app():
    return psycopg.connect(
        host="127.0.0.1",
        port=5432,
        dbname="hccs_compliance",
        user="hccs_app",
        password=APP_PASSWORD,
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


def test_unauthenticated_and_invalid_jwt_rejected():
    assert httpx.post(f"{GATEWAY_URL}/v1/compliant-chat", json={"prompt": "hi"}, timeout=10).status_code == 401
    assert (
        httpx.post(
            f"{GATEWAY_URL}/v1/compliant-chat",
            headers={"Authorization": "Bearer not-a-valid-token"},
            json={"prompt": "hi"},
            timeout=10,
        ).status_code
        == 401
    )


def test_prompt_and_system_prompt_redaction_hash_and_signoff_controls():
    op_token = make_token("alice", "tenant-alpha", "operator")
    prompt = (
        "Driver SSN 123-45-6789 card 4111111111111111 key sk-1234567890abcdefghijkl "
        "email alice@example.org phone 303-555-0199 dob 04/12/1984 ip 10.20.30.40 "
        "name John Doe"
    )
    sys_prompt = "Context email ops@example.org SSN 987-65-4321"
    schema = {
        "type": "object",
        "required": ["echoed_system", "echoed_prompt", "requires_sap_signoff"],
        "properties": {
            "echoed_system": {"type": "string"},
            "echoed_prompt": {"type": "string"},
            "requires_sap_signoff": {"const": True},
        },
    }
    r = httpx.post(
        f"{GATEWAY_URL}/v1/compliant-chat",
        headers={"Authorization": f"Bearer {op_token}"},
        json={
            "workflow_name": "dot_49cfr40_sap_draft",
            "model": "qwen2.5:32b",
            "prompt_version": "v1.2",
            "system_prompt": sys_prompt,
            "prompt": prompt,
            "response_schema": schema,
        },
        timeout=15,
    )
    assert r.status_code == 200, r.text
    data = r.json()
    assert data["approval_status"] == "pending"
    echoed_prompt = data["response"]["echoed_prompt"]
    echoed_system = data["response"]["echoed_system"]

    for secret in [
        "123-45-6789",
        "4111111111111111",
        "sk-1234567890abcdefghijkl",
        "alice@example.org",
        "303-555-0199",
        "04/12/1984",
        "10.20.30.40",
    ]:
        assert secret not in echoed_prompt
    assert "John Doe" in echoed_prompt
    assert "ops@example.org" not in echoed_system
    assert "987-65-4321" not in echoed_system

    # Changing system_prompt with identical prompt must change input_sha256
    r_alt = httpx.post(
        f"{GATEWAY_URL}/v1/compliant-chat",
        headers={"Authorization": f"Bearer {op_token}"},
        json={
            "workflow_name": "dot_49cfr40_sap_draft",
            "model": "qwen2.5:32b",
            "system_prompt": "Different system context",
            "prompt": prompt,
            "response_schema": schema,
        },
        timeout=15,
    )
    assert r_alt.status_code == 200
    assert r_alt.json()["audit"]["input_sha256"] != data["audit"]["input_sha256"]

    audit = data["audit"]
    assert audit["model_sha256"] == MOCK_DIGEST
    assert audit["pii_redacted"] is True
    audit_id = audit["id"]

    # 1. Operator role cannot approve
    assert (
        httpx.post(
            f"{GATEWAY_URL}/v1/approvals/{audit_id}",
            headers={"Authorization": f"Bearer {op_token}"},
            json={"decision": "approved"},
            timeout=10,
        ).status_code
        == 403
    )

    # 2. Cross-tenant reviewer (tenant-beta) CANNOT sign off tenant-alpha's audit record
    beta_reviewer = make_token("beta-rev", "tenant-beta", "sap_reviewer")
    r_cross = httpx.post(
        f"{GATEWAY_URL}/v1/approvals/{audit_id}",
        headers={"Authorization": f"Bearer {beta_reviewer}"},
        json={"decision": "approved", "rationale": "cross-tenant attempt"},
        timeout=10,
    )
    assert r_cross.status_code == 404

    # 3. Direct DB composite FK ALSO blocks cross-tenant signoff even if bypassing gateway
    with connect_app() as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT set_config('app.current_tenant_id', 'tenant-beta', true)")
            with pytest.raises(psycopg.Error):
                cur.execute(
                    """
                    INSERT INTO ai_human_signoffs (audit_id, tenant_id, reviewer_id, decision)
                    VALUES (%s::uuid, 'tenant-beta', 'beta-rev', 'approved')
                    """,
                    (audit_id,),
                )
            conn.rollback()

    # 4. Distinct same-tenant reviewer CAN sign off
    rev_token = make_token("dr-sap", "tenant-alpha", "sap_reviewer")
    r_ok = httpx.post(
        f"{GATEWAY_URL}/v1/approvals/{audit_id}",
        headers={"Authorization": f"Bearer {rev_token}"},
        json={"decision": "approved", "rationale": "Verified per 49 CFR 40.291"},
        timeout=10,
    )
    assert r_ok.status_code == 200, r_ok.text
    assert r_ok.json()["decision"] == "approved"


def test_self_approval_blocked_by_gateway_and_db_trigger():
    # A requester with reviewer role creates an inference
    self_rev_token = make_token("dr-self", "tenant-alpha", "sap_reviewer")
    r_chat = httpx.post(
        f"{GATEWAY_URL}/v1/compliant-chat",
        headers={"Authorization": f"Bearer {self_rev_token}"},
        json={"workflow_name": "self_approval_test", "model": "qwen2.5:32b", "prompt": "draft"},
        timeout=15,
    )
    assert r_chat.status_code == 200, r_chat.text
    audit_id = r_chat.json()["audit"]["id"]

    # Gateway rejects self-approval with 403
    r_self = httpx.post(
        f"{GATEWAY_URL}/v1/approvals/{audit_id}",
        headers={"Authorization": f"Bearer {self_rev_token}"},
        json={"decision": "approved", "rationale": "self approval attempt"},
        timeout=10,
    )
    assert r_self.status_code == 403

    # Direct DB trigger ALSO blocks self-approval even if bypassing gateway
    with connect_app() as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT set_config('app.current_tenant_id', 'tenant-alpha', true)")
            with pytest.raises(psycopg.Error, match="Self-approval"):
                cur.execute(
                    """
                    INSERT INTO ai_human_signoffs (audit_id, tenant_id, reviewer_id, decision)
                    VALUES (%s::uuid, 'tenant-alpha', 'dr-self', 'approved')
                    """,
                    (audit_id,),
                )
            conn.rollback()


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

    with connect_app() as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT set_config('app.current_tenant_id', 'tenant-alpha', true)")
            cur.execute(
                "SELECT schema_valid FROM ai_compliance_audit_log WHERE workflow_name = 'schema_fail_test'"
            )
            rows = cur.fetchall()
            assert len(rows) >= 1
            assert rows[-1][0] is False


def test_postgres_immutability_rls_and_least_privilege():
    with connect_app() as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT set_config('app.current_tenant_id', 'tenant-alpha', true)")
            cur.execute("SELECT count(*) FROM ai_compliance_audit_log")
            assert cur.fetchone()[0] >= 1

        with conn.cursor() as cur:
            cur.execute("SELECT set_config('app.current_tenant_id', 'tenant-beta', true)")
            cur.execute("SELECT count(*) FROM ai_compliance_audit_log")
            assert cur.fetchone()[0] == 0

    for stmt in [
        "UPDATE ai_compliance_audit_log SET workflow_name = 'tampered'",
        "DELETE FROM ai_compliance_audit_log",
        "TRUNCATE TABLE ai_compliance_audit_log",
        "DROP TRIGGER trg_no_audit_update ON ai_compliance_audit_log",
        "TRUNCATE TABLE ai_human_signoffs",
    ]:
        with connect_app() as conn:
            with conn.cursor() as cur:
                cur.execute("SELECT set_config('app.current_tenant_id', 'tenant-alpha', true)")
                with pytest.raises(psycopg.Error):
                    cur.execute(stmt)
                conn.rollback()

    for stmt in [
        "UPDATE ai_compliance_audit_log SET workflow_name = 'tampered'",
        "DELETE FROM ai_compliance_audit_log",
        "TRUNCATE TABLE ai_compliance_audit_log",
    ]:
        with connect_admin() as conn:
            with conn.cursor() as cur:
                cur.execute("SELECT set_config('app.current_tenant_id', 'tenant-alpha', true)")
                with pytest.raises(psycopg.Error):
                    cur.execute(stmt)
                conn.rollback()
