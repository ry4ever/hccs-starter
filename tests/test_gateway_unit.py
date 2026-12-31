"""
Committed unit & contract tests for gateway/compliance_gateway.py and repo config files.

Runs without Docker or PostgreSQL (uses a live local HTTP mock Ollama server and a
mocked psycopg connection). Full Docker/Postgres/Ollama end-to-end tests live in
tests/test_hccs_stack.py and .github/workflows/ci.yml.
"""

import importlib
import json
import re
import subprocess
import sys
import threading
from http.server import HTTPServer
from pathlib import Path
from unittest.mock import MagicMock, patch

import jwt
import pytest
from fastapi.testclient import TestClient

REPO_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_DIR / "gateway"))
sys.path.insert(0, str(REPO_DIR / "tests"))

from mock_ollama import EXPECTED_DIGEST, MockOllamaHandler  # noqa: E402

JWT_SECRET = "unit-test-jwt-secret-32-bytes-min!"


@pytest.fixture(scope="module")
def mock_ollama_url():
    server = HTTPServer(("127.0.0.1", 0), MockOllamaHandler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield f"http://127.0.0.1:{port}"
    server.shutdown()


@pytest.fixture()
def gateway_module(mock_ollama_url, monkeypatch):
    monkeypatch.setenv("OLLAMA_BASE_URL", mock_ollama_url)
    monkeypatch.setenv("HCCS_MODEL", "qwen2.5:32b")
    monkeypatch.setenv("HCCS_EXPECTED_MODEL_DIGEST", EXPECTED_DIGEST)
    monkeypatch.setenv("HCCS_JWT_SECRET", JWT_SECRET)
    monkeypatch.delenv("HCCS_DB_DSN", raising=False)
    monkeypatch.setenv("HCCS_DB_HOST", "127.0.0.1")
    monkeypatch.setenv("HCCS_DB_PORT", "5432")
    monkeypatch.setenv("HCCS_DB_NAME", "hccs_compliance")
    monkeypatch.setenv("HCCS_DB_USER", "hccs_app")
    monkeypatch.setenv("HCCS_DB_PASSWORD", "custom-p@ss#with/special-chars!")
    monkeypatch.setenv("HCCS_ALLOW_INSECURE_DEV", "false")
    if "compliance_gateway" in sys.modules:
        return importlib.reload(sys.modules["compliance_gateway"])
    return importlib.import_module("compliance_gateway")


def make_jwt(actor_id: str, tenant_id: str, role: str = "operator") -> str:
    return jwt.encode({"sub": actor_id, "tenant_id": tenant_id, "role": role}, JWT_SECRET, algorithm="HS256")


def fake_pg_connect(fetchone_results):
    """Build a mock psycopg connection returning sequential fetchone results."""
    executed = []
    results = list(fetchone_results)
    cur = MagicMock()

    def capture_execute(sql, params=None):
        executed.append((sql.strip(), params))

    def next_fetchone():
        return results.pop(0) if results else None

    cur.execute.side_effect = capture_execute
    cur.fetchone.side_effect = next_fetchone
    cur.__enter__.return_value = cur
    conn = MagicMock()
    conn.cursor.return_value = cur
    conn.__enter__.return_value = conn
    return conn, executed


def test_health(gateway_module):
    client = TestClient(gateway_module.app)
    r = client.get("/health")
    assert r.status_code == 200
    assert r.json() == {"status": "ok", "model": "qwen2.5:32b", "digest_pin_enforced": True}


def test_auth_rejects_missing_and_invalid_jwt(gateway_module):
    client = TestClient(gateway_module.app)
    assert client.post("/v1/compliant-chat", json={"prompt": "hi"}).status_code == 401
    assert (
        client.post(
            "/v1/compliant-chat",
            headers={"Authorization": "Bearer invalid.jwt.token"},
            json={"prompt": "hi"},
        ).status_code
        == 401
    )
    no_tenant = jwt.encode({"sub": "alice"}, JWT_SECRET, algorithm="HS256")
    assert (
        client.post(
            "/v1/compliant-chat",
            headers={"Authorization": f"Bearer {no_tenant}"},
            json={"prompt": "hi"},
        ).status_code
        == 401
    )


def test_redaction_digest_schema_and_audit_call(gateway_module):
    conn, executed = fake_pg_connect([("11111111-1111-1111-1111-111111111111", "2026-12-30T21:30:00+00:00")])
    client = TestClient(gateway_module.app)
    tok = make_jwt("alice", "tenant-alpha", "operator")
    prompt = (
        "SSN 123-45-6789 card 4111111111111111 key sk-1234567890abcdefghijkl "
        "email alice@example.org phone 303-555-0199 dob 04/12/1984 ip 10.20.30.40 "
        "name John Doe"
    )
    with patch.object(gateway_module.psycopg, "connect", return_value=conn) as mock_connect:
        r = client.post(
            "/v1/compliant-chat",
            headers={"Authorization": f"Bearer {tok}"},
            json={
                "workflow_name": "dot_49cfr40_sap_draft",
                "model": "qwen2.5:32b",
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
        )
    assert r.status_code == 200, r.text
    # Verify custom password with special characters passed safely via keyword args
    mock_connect.assert_called_once_with(
        host="127.0.0.1",
        port=5432,
        dbname="hccs_compliance",
        user="hccs_app",
        password="custom-p@ss#with/special-chars!",
    )
    body = r.json()
    assert body["approval_status"] == "pending"
    echoed = body["response"]["echoed_prompt"]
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
    # Honest boundary: free-text names pass through starter regex
    assert "John Doe" in echoed
    assert body["audit"]["model_sha256"] == EXPECTED_DIGEST
    assert body["audit"]["pii_redacted"] is True
    assert any("set_config('app.current_tenant_id'" in sql for sql, _ in executed)
    assert any("INSERT INTO ai_compliance_audit_log" in sql for sql, _ in executed)


def test_system_prompt_is_redacted_and_included_in_input_hash(gateway_module):
    conn1, _ = fake_pg_connect([("11111111-1111-1111-1111-111111111111", "2026-12-30T21:30:00+00:00")])
    conn2, _ = fake_pg_connect([("22222222-2222-2222-2222-222222222222", "2026-12-30T21:30:01+00:00")])
    client = TestClient(gateway_module.app)
    tok = make_jwt("alice", "tenant-alpha", "operator")
    schema = {
        "type": "object",
        "required": ["echoed_system", "echoed_prompt"],
        "properties": {"echoed_system": {"type": "string"}, "echoed_prompt": {"type": "string"}},
    }

    with patch.object(gateway_module.psycopg, "connect", return_value=conn1):
        r1 = client.post(
            "/v1/compliant-chat",
            headers={"Authorization": f"Bearer {tok}"},
            json={
                "model": "qwen2.5:32b",
                "system_prompt": "Caller SSN 123-45-6789 key sk-1234567890abcdefghijkl",
                "prompt": "Summarize status",
                "response_schema": schema,
            },
        )
    assert r1.status_code == 200, r1.text
    b1 = r1.json()
    assert "123-45-6789" not in b1["response"]["echoed_system"]
    assert "sk-1234567890abcdefghijkl" not in b1["response"]["echoed_system"]
    assert "[REDACTED_SSN]" in b1["response"]["echoed_system"]
    assert "[REDACTED_API_KEY]" in b1["response"]["echoed_system"]
    assert b1["audit"]["pii_redacted"] is True

    with patch.object(gateway_module.psycopg, "connect", return_value=conn2):
        r2 = client.post(
            "/v1/compliant-chat",
            headers={"Authorization": f"Bearer {tok}"},
            json={
                "model": "qwen2.5:32b",
                "system_prompt": "Different system instruction",
                "prompt": "Summarize status",
                "response_schema": schema,
            },
        )
    assert r2.status_code == 200, r2.text
    b2 = r2.json()
    # Same user prompt, different system_prompt -> must produce different input_sha256
    assert b1["audit"]["input_sha256"] != b2["audit"]["input_sha256"]


def test_digest_mismatch_returns_409(gateway_module):
    client = TestClient(gateway_module.app)
    tok = make_jwt("alice", "tenant-alpha", "operator")
    r = client.post(
        "/v1/compliant-chat",
        headers={"Authorization": f"Bearer {tok}"},
        json={"model": "wrong-digest-model:latest", "prompt": "hi"},
    )
    assert r.status_code == 409


def test_missing_model_returns_404(gateway_module):
    client = TestClient(gateway_module.app)
    tok = make_jwt("alice", "tenant-alpha", "operator")
    r = client.post(
        "/v1/compliant-chat",
        headers={"Authorization": f"Bearer {tok}"},
        json={"model": "nonexistent:latest", "prompt": "hi"},
    )
    assert r.status_code == 404


def test_schema_violation_returns_422_and_logs_false(gateway_module):
    conn, executed = fake_pg_connect([("11111111-1111-1111-1111-111111111111", "2026-12-30T21:30:00+00:00")])
    client = TestClient(gateway_module.app)
    tok = make_jwt("alice", "tenant-alpha", "operator")
    with patch.object(gateway_module.psycopg, "connect", return_value=conn):
        r = client.post(
            "/v1/compliant-chat",
            headers={"Authorization": f"Bearer {tok}"},
            json={
                "workflow_name": "schema_fail_test",
                "model": "qwen2.5:32b",
                "prompt": "hi",
                "response_schema": {
                    "type": "object",
                    "required": ["missing_field"],
                    "properties": {"missing_field": {"type": "number"}},
                },
            },
        )
    assert r.status_code == 422
    insert_calls = [params for sql, params in executed if "INSERT INTO ai_compliance_audit_log" in sql]
    assert len(insert_calls) == 1
    assert insert_calls[0][7] is False


def test_fail_closed_503_when_db_fails(gateway_module):
    client = TestClient(gateway_module.app)
    tok = make_jwt("alice", "tenant-alpha", "operator")
    with patch.object(gateway_module.psycopg, "connect", side_effect=RuntimeError("db down")):
        r = client.post(
            "/v1/compliant-chat",
            headers={"Authorization": f"Bearer {tok}"},
            json={"model": "qwen2.5:32b", "prompt": "hi"},
        )
    assert r.status_code == 503


def test_signoff_rejects_operator_and_allows_distinct_reviewer(gateway_module):
    conn, executed = fake_pg_connect(
        [
            ("alice",),  # origin actor_id from ai_compliance_audit_log
            ("22222222-2222-2222-2222-222222222222", "2026-12-30T21:31:00+00:00"),
        ]
    )
    client = TestClient(gateway_module.app)
    op_tok = make_jwt("alice", "tenant-alpha", "operator")
    rev_tok = make_jwt("dr-sap", "tenant-alpha", "sap_reviewer")

    r_forbid = client.post(
        "/v1/approvals/11111111-1111-1111-1111-111111111111",
        headers={"Authorization": f"Bearer {op_tok}"},
        json={"decision": "approved"},
    )
    assert r_forbid.status_code == 403

    with patch.object(gateway_module.psycopg, "connect", return_value=conn):
        r_ok = client.post(
            "/v1/approvals/11111111-1111-1111-1111-111111111111",
            headers={"Authorization": f"Bearer {rev_tok}"},
            json={"decision": "approved", "rationale": "Checked"},
        )
    assert r_ok.status_code == 200
    assert r_ok.json()["decision"] == "approved"
    assert any("INSERT INTO ai_human_signoffs" in sql for sql, _ in executed)


def test_signoff_rejects_cross_tenant_reviewer_with_404(gateway_module):
    # Under tenant-beta's RLS context, lookup of tenant-alpha's audit_id returns None
    conn, executed = fake_pg_connect([None])
    client = TestClient(gateway_module.app)
    beta_reviewer = make_jwt("beta-rev", "tenant-beta", "sap_reviewer")

    with patch.object(gateway_module.psycopg, "connect", return_value=conn):
        r = client.post(
            "/v1/approvals/11111111-1111-1111-1111-111111111111",
            headers={"Authorization": f"Bearer {beta_reviewer}"},
            json={"decision": "approved"},
        )
    assert r.status_code == 404
    assert not any("INSERT INTO ai_human_signoffs" in sql for sql, _ in executed)


def test_signoff_rejects_self_approval_with_403(gateway_module):
    # Origin audit row belongs to 'dr-sap', who also holds reviewer role and tries to self-approve
    conn, executed = fake_pg_connect([("dr-sap",)])
    client = TestClient(gateway_module.app)
    self_reviewer = make_jwt("dr-sap", "tenant-alpha", "sap_reviewer")

    with patch.object(gateway_module.psycopg, "connect", return_value=conn):
        r = client.post(
            "/v1/approvals/11111111-1111-1111-1111-111111111111",
            headers={"Authorization": f"Bearer {self_reviewer}"},
            json={"decision": "approved"},
        )
    assert r.status_code == 403
    assert "Self-approval" in r.json()["detail"]
    assert not any("INSERT INTO ai_human_signoffs" in sql for sql, _ in executed)


def test_compose_has_no_default_secrets_and_init_script_valid():
    compose = (REPO_DIR / "docker-compose.yml").read_text()
    assert "change-me" not in compose
    for var in ["HCCS_ADMIN_DB_PASSWORD", "HCCS_APP_DB_PASSWORD", "HCCS_JWT_SECRET"]:
        assert re.search(rf"\$\{{{var}:\?[^}}]+\}}", compose), f"{var} must use required :? syntax"

    init_script = REPO_DIR / "init-db" / "00_init_roles.sh"
    assert init_script.exists()
    res = subprocess.run(["bash", "-n", str(init_script)], capture_output=True, text=True)
    assert res.returncode == 0, res.stderr

    schema = (REPO_DIR / "audit_schema.sql").read_text()
    assert "UNIQUE (id, tenant_id)" in schema
    assert "FOREIGN KEY (audit_id, tenant_id)" in schema
    assert "trg_no_self_approval" in schema
    assert "change-me" not in schema

    # Minimal loopback proxy contract: pinned image, no request-body/access logging,
    # forwards only to compliance_gateway and n8n, and only ingress_proxy attaches edge_ingress.
    assert "image: nginx:1.27.4-alpine" in compose
    assert "edge_ingress:" in compose
    assert compose.count("127.0.0.1:8000:8000") == 1
    assert compose.count("127.0.0.1:5678:5678") == 1
    assert compose.count("- edge_ingress") == 1

    nginx_conf = (REPO_DIR / "proxy" / "nginx.conf").read_text()
    assert "access_log off;" in nginx_conf
    assert "proxy_pass http://compliance_gateway:8000;" in nginx_conf
    assert "proxy_pass http://n8n:5678;" in nginx_conf
    assert "ollama" not in nginx_conf
    assert "postgres_rag" not in nginx_conf


def _eval_n8n_expr(expr: str, webhook_item: dict, env: dict) -> str:
    """Evaluate an n8n `={{ ... }}` JS expression via Node.js."""
    assert expr.startswith("={{") and expr.endswith("}}"), f"Unexpected n8n expr: {expr}"
    js_body = expr[3:-2].strip()
    script = (
        "const $json = JSON.parse(process.argv[1]);\n"
        "const $env = JSON.parse(process.argv[2]);\n"
        f"const out = ({js_body});\n"
        "process.stdout.write(typeof out === 'string' ? out : JSON.stringify(out));\n"
    )
    res = subprocess.run(
        ["node", "-e", script, json.dumps(webhook_item), json.dumps(env)],
        capture_output=True,
        text=True,
        check=True,
    )
    return res.stdout


def test_n8n_workflows_require_caller_jwt_and_read_webhook_body(gateway_module):
    client = TestClient(gateway_module.app)
    caller_jwt = make_jwt("alice", "tenant-alpha", "operator")
    env_with_trap = {"HCCS_SERVICE_BEARER_TOKEN": "Bearer should-never-be-used"}

    cases = [
        (
            "n8n-dot-sap-zero-egress.json",
            {"transcript": "SAP intake SSN 123-45-6789"},
            "123-45-6789",
            "SAP intake SSN [REDACTED_SSN]",
        ),
        (
            "n8n-soc2-audit-logger.json",
            {"prompt": "SOC2 review email ops@example.org"},
            "ops@example.org",
            "SOC2 review email [REDACTED_EMAIL]",
        ),
    ]

    for filename, body_payload, raw_secret, expected_redacted in cases:
        raw_text = (REPO_DIR / "workflows" / filename).read_text()
        assert "HCCS_SERVICE_BEARER_TOKEN" not in raw_text

        wf = json.loads(raw_text)
        http_node = next(n for n in wf["nodes"] if n["type"] == "n8n-nodes-base.httpRequest")
        respond_node = next(n for n in wf["nodes"] if n["type"] == "n8n-nodes-base.respondToWebhook")
        auth_expr = http_node["parameters"]["headerParameters"]["parameters"][0]["value"]
        body_expr = http_node["parameters"]["jsonBody"]
        resp_expr = respond_node["parameters"]["responseBody"]

        # 1. Missing caller Authorization header MUST NOT fall back to env service token -> 401
        unauth_item = {"headers": {}, "body": body_payload}
        unauth_header = _eval_n8n_expr(auth_expr, unauth_item, env_with_trap)
        assert unauth_header == ""
        unauth_body = json.loads(_eval_n8n_expr(body_expr, unauth_item, env_with_trap))
        unauth_body["model"] = "qwen2.5:32b"
        r_unauth = client.post(
            "/v1/compliant-chat",
            headers={"Authorization": unauth_header} if unauth_header else {},
            json=unauth_body,
        )
        assert r_unauth.status_code == 401

        # 2. Top-level non-body fields MUST NOT substitute for webhook body
        wrong_place_item = {"headers": {"authorization": f"Bearer {caller_jwt}"}, **body_payload}
        wrong_body = json.loads(_eval_n8n_expr(body_expr, wrong_place_item, env_with_trap))
        assert wrong_body["prompt"] == ""

        # 3. Valid webhook body + caller JWT forwards prompt from $json.body and produces valid JSON response
        valid_item = {"headers": {"authorization": f"Bearer {caller_jwt}"}, "body": body_payload}
        auth_header = _eval_n8n_expr(auth_expr, valid_item, env_with_trap)
        assert auth_header == f"Bearer {caller_jwt}"
        gw_req = json.loads(_eval_n8n_expr(body_expr, valid_item, env_with_trap))
        assert gw_req["prompt"] == next(iter(body_payload.values()))
        # Point model & schema to mock Ollama for gateway round-trip verification
        gw_req["model"] = "qwen2.5:32b"
        gw_req.pop("response_schema", None)

        conn, _ = fake_pg_connect([("33333333-3333-3333-3333-333333333333", "2026-12-30T22:00:00+00:00")])
        with patch.object(gateway_module.psycopg, "connect", return_value=conn):
            r_ok = client.post(
                "/v1/compliant-chat",
                headers={"Authorization": auth_header},
                json=gw_req,
            )
        assert r_ok.status_code == 200, r_ok.text
        gw_resp = r_ok.json()
        assert raw_secret not in gw_resp["response"]
        assert expected_redacted in gw_resp["response"]

        # Verify respondToWebhook expression produces valid JSON with signoff_endpoint
        webhook_reply = json.loads(_eval_n8n_expr(resp_expr, gw_resp, env_with_trap))
        assert webhook_reply["approval_status"] == "pending"
        assert webhook_reply["signoff_endpoint"] == "/v1/approvals/33333333-3333-3333-3333-333333333333"

