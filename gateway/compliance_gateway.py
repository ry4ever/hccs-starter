"""
AIScale.pro HCCS v1.0 — Layer 2 Compliance Gateway (Reference Implementation)

Capabilities implemented directly in this file:
  1. Bearer JWT (HS256) authentication binding actor_id, tenant_id, and role.
  2. Deterministic regex redaction starter applied to BOTH `system_prompt` and
     `prompt` (SSN, PAN, API keys, email, US phone, numeric MM/DD/YYYY DOB,
     IPv4). NOTE: Regex alone does NOT cover unstructured free-text names or
     street addresses required for full HIPAA Safe Harbor 18-identifier
     de-identification; pair with Microsoft Presidio NER in clinical production.
  3. Canonical SHA-256 input hashing covering BOTH `system_prompt` and `prompt`.
  4. Real Ollama model SHA-256 digest lookup via `/api/tags` and optional strict
     enforcement against `HCCS_EXPECTED_MODEL_DIGEST`.
  5. Optional JSON Schema validation of model outputs (`response_schema`).
  6. Fail-closed PostgreSQL persistence into append-only `ai_compliance_audit_log`
     and `ai_human_signoffs` under PostgreSQL Row-Level Security (`app.current_tenant_id`)
     using the least-privilege `hccs_app` DB role, with tenant-scoped audit lookup
     and separation-of-duties enforcement (blocking self-approval).

Docs: https://aiscale.pro/framework/hccs
"""

import hashlib
import json
import os
import re
from typing import Any, Literal

import httpx
import jsonschema
import jwt
import psycopg
from fastapi import Depends, FastAPI, Header, HTTPException
from pydantic import BaseModel, Field

OLLAMA_BASE_URL = os.getenv("OLLAMA_BASE_URL", "http://ollama:11434").rstrip("/")
DEFAULT_MODEL = os.getenv("HCCS_MODEL", "qwen2.5:32b")
EXPECTED_MODEL_DIGEST = os.getenv("HCCS_EXPECTED_MODEL_DIGEST", "").strip()
DB_DSN = os.getenv("HCCS_DB_DSN", "").strip()
DB_HOST = os.getenv("HCCS_DB_HOST", "").strip()
DB_PORT = os.getenv("HCCS_DB_PORT", "5432").strip()
DB_NAME = os.getenv("HCCS_DB_NAME", "hccs_compliance").strip()
DB_USER = os.getenv("HCCS_DB_USER", "hccs_app").strip()
DB_PASSWORD = os.getenv("HCCS_DB_PASSWORD", "").strip()
JWT_SECRET = os.getenv("HCCS_JWT_SECRET", "").strip()
ALLOW_INSECURE_DEV = os.getenv("HCCS_ALLOW_INSECURE_DEV", "false").lower() == "true"

# Deterministic starter regex patterns (does not cover free-text person names/addresses)
PII_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"\b\d{3}-\d{2}-\d{4}\b"), "[REDACTED_SSN]"),
    (re.compile(r"\b(?:4[0-9]{12}(?:[0-9]{3})?|5[1-5][0-9]{14})\b"), "[REDACTED_PAN]"),
    (re.compile(r"\bsk-[a-zA-Z0-9]{20,}\b"), "[REDACTED_API_KEY]"),
    (re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"), "[REDACTED_EMAIL]"),
    (re.compile(r"\b(?:\+1[-.\s]?)?\(?\d{3}\)?[-.\s]\d{3}[-.\s]\d{4}\b"), "[REDACTED_PHONE]"),
    (re.compile(r"\b(?:0?[1-9]|1[0-2])/(?:0?[1-9]|[12]\d|3[01])/(?:19|20)\d{2}\b"), "[REDACTED_DOB]"),
    (re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b"), "[REDACTED_IP]"),
]

app = FastAPI(title="AIScale HCCS Compliance Gateway", version="1.2.0")


class AuthContext(BaseModel):
    actor_id: str
    tenant_id: str
    role: str = "operator"


class InferenceRequest(BaseModel):
    workflow_name: str = Field(default="general_compliance", min_length=1, max_length=120)
    prompt: str = Field(..., min_length=1, max_length=32000)
    system_prompt: str | None = Field(default=None, max_length=8000)
    model: str = Field(default=DEFAULT_MODEL, max_length=120)
    prompt_version: str = Field(default="v1.0", max_length=64)
    response_schema: dict[str, Any] | None = Field(default=None)


class SignoffRequest(BaseModel):
    decision: Literal["approved", "rejected"]
    rationale: str | None = Field(default=None, max_length=2000)


def open_db_connection() -> psycopg.Connection[Any]:
    if DB_DSN:
        return psycopg.connect(DB_DSN)
    if DB_HOST and DB_PASSWORD:
        return psycopg.connect(
            host=DB_HOST,
            port=int(DB_PORT),
            dbname=DB_NAME,
            user=DB_USER,
            password=DB_PASSWORD,
        )
    raise HTTPException(
        status_code=503,
        detail="Database credentials are not configured; refusing unlogged inference",
    )


def authenticate(
    authorization: str | None = Header(default=None),
    x_dev_actor: str | None = Header(default=None),
    x_dev_tenant: str | None = Header(default=None),
    x_dev_role: str | None = Header(default=None),
) -> AuthContext:
    if authorization and authorization.lower().startswith("bearer "):
        if not JWT_SECRET:
            raise HTTPException(status_code=500, detail="HCCS_JWT_SECRET is not configured")
        token = authorization.split(" ", 1)[1].strip()
        try:
            claims = jwt.decode(token, JWT_SECRET, algorithms=["HS256"])
        except jwt.PyJWTError as exc:
            raise HTTPException(status_code=401, detail=f"Invalid JWT: {exc}") from exc
        actor_id = str(claims.get("sub") or claims.get("actor_id") or "").strip()
        tenant_id = str(claims.get("tenant_id") or "").strip()
        role = str(claims.get("role") or "operator").strip()
        if not actor_id or not tenant_id:
            raise HTTPException(status_code=401, detail="JWT must include sub/actor_id and tenant_id")
        return AuthContext(actor_id=actor_id, tenant_id=tenant_id, role=role)

    if ALLOW_INSECURE_DEV and x_dev_actor and x_dev_tenant:
        return AuthContext(
            actor_id=x_dev_actor.strip(),
            tenant_id=x_dev_tenant.strip(),
            role=(x_dev_role or "operator").strip(),
        )

    raise HTTPException(status_code=401, detail="Missing Bearer JWT authorization")


def redact_pii(text: str) -> tuple[str, bool]:
    redacted = text
    changed = False
    for pattern, token in PII_PATTERNS:
        next_text = pattern.sub(token, redacted)
        if next_text != redacted:
            changed = True
            redacted = next_text
    return redacted, changed


def sha256_hex(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def hash_canonical_input(system_prompt: str | None, prompt: str) -> str:
    canonical = json.dumps(
        {"prompt": prompt, "system_prompt": system_prompt or ""},
        sort_keys=True,
        separators=(",", ":"),
    )
    return sha256_hex(canonical)


async def resolve_model_digest(client: httpx.AsyncClient, model_name: str) -> str:
    resp = await client.get(f"{OLLAMA_BASE_URL}/api/tags")
    resp.raise_for_status()
    models = resp.json().get("models", [])
    target = model_name if ":" in model_name else f"{model_name}:latest"
    for item in models:
        name = str(item.get("name") or "")
        if name == model_name or name == target:
            raw_digest = str(item.get("digest") or "").strip()
            if raw_digest:
                digest = raw_digest if raw_digest.startswith("sha256:") else f"sha256:{raw_digest}"
                if EXPECTED_MODEL_DIGEST and digest != EXPECTED_MODEL_DIGEST:
                    raise HTTPException(
                        status_code=409,
                        detail=f"Model digest mismatch: expected {EXPECTED_MODEL_DIGEST}, loaded {digest}",
                    )
                return digest
    raise HTTPException(
        status_code=404,
        detail=f"Model '{model_name}' not found in local Ollama registry (stage weights before starting enclave)",
    )


def persist_audit_row(
    tenant_id: str,
    actor_id: str,
    workflow_name: str,
    model_name: str,
    model_sha256: str,
    prompt_version: str,
    pii_redacted: bool,
    schema_valid: bool,
    input_sha256: str,
    output_sha256: str,
) -> tuple[str, str]:
    try:
        with open_db_connection() as conn:
            with conn.cursor() as cur:
                cur.execute("SELECT set_config('app.current_tenant_id', %s, true)", (tenant_id,))
                cur.execute(
                    """
                    INSERT INTO ai_compliance_audit_log (
                      actor_id, tenant_id, workflow_name, model_name, model_sha256,
                      prompt_version, pii_redacted, schema_valid, input_sha256,
                      output_sha256, approval_status
                    )
                    VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, 'pending')
                    RETURNING id::text, occurred_at::text
                    """,
                    (
                        actor_id,
                        tenant_id,
                        workflow_name,
                        model_name,
                        model_sha256,
                        prompt_version,
                        pii_redacted,
                        schema_valid,
                        input_sha256,
                        output_sha256,
                    ),
                )
                row = cur.fetchone()
                conn.commit()
                if not row:
                    raise RuntimeError("Audit insert returned no row")
                return row[0], row[1]
    except HTTPException:
        raise
    except Exception as exc:
        raise HTTPException(status_code=503, detail=f"Audit persistence failed (fail-closed): {exc}") from exc


@app.get("/health")
def health() -> dict[str, Any]:
    return {"status": "ok", "model": DEFAULT_MODEL, "digest_pin_enforced": bool(EXPECTED_MODEL_DIGEST)}


@app.post("/v1/compliant-chat")
async def compliant_chat(
    req: InferenceRequest,
    auth: AuthContext = Depends(authenticate),
) -> dict[str, Any]:
    clean_prompt, prompt_redacted = redact_pii(req.prompt)
    clean_system_prompt: str | None = None
    system_redacted = False
    if req.system_prompt is not None:
        clean_system_prompt, system_redacted = redact_pii(req.system_prompt)

    pii_redacted = prompt_redacted or system_redacted
    input_hash = hash_canonical_input(req.system_prompt, req.prompt)

    messages: list[dict[str, str]] = []
    if clean_system_prompt:
        messages.append({"role": "system", "content": clean_system_prompt})
    messages.append({"role": "user", "content": clean_prompt})

    ollama_body: dict[str, Any] = {
        "model": req.model,
        "stream": False,
        "messages": messages,
    }
    if req.response_schema is not None:
        ollama_body["format"] = "json"

    try:
        async with httpx.AsyncClient(timeout=120.0) as client:
            model_sha256 = await resolve_model_digest(client, req.model)
            upstream = await client.post(f"{OLLAMA_BASE_URL}/api/chat", json=ollama_body)
            upstream.raise_for_status()
            payload = upstream.json()
    except HTTPException:
        raise
    except Exception as exc:
        raise HTTPException(status_code=502, detail=f"Local inference error: {exc}") from exc

    reply = str(payload.get("message", {}).get("content", ""))
    parsed_json: Any = None
    schema_valid = True
    if req.response_schema is not None:
        try:
            parsed_json = json.loads(reply)
            jsonschema.validate(instance=parsed_json, schema=req.response_schema)
        except Exception as exc:
            schema_valid = False
            persist_audit_row(
                tenant_id=auth.tenant_id,
                actor_id=auth.actor_id,
                workflow_name=req.workflow_name,
                model_name=req.model,
                model_sha256=model_sha256,
                prompt_version=req.prompt_version,
                pii_redacted=pii_redacted,
                schema_valid=False,
                input_sha256=input_hash,
                output_sha256=sha256_hex(reply),
            )
            raise HTTPException(status_code=422, detail=f"Model output failed JSON schema validation: {exc}") from exc

    output_hash = sha256_hex(reply)
    audit_id, occurred_at = persist_audit_row(
        tenant_id=auth.tenant_id,
        actor_id=auth.actor_id,
        workflow_name=req.workflow_name,
        model_name=req.model,
        model_sha256=model_sha256,
        prompt_version=req.prompt_version,
        pii_redacted=pii_redacted,
        schema_valid=schema_valid,
        input_sha256=input_hash,
        output_sha256=output_hash,
    )

    return {
        "response": parsed_json if parsed_json is not None else reply,
        "approval_status": "pending",
        "audit": {
            "id": audit_id,
            "occurred_at": occurred_at,
            "actor_id": auth.actor_id,
            "tenant_id": auth.tenant_id,
            "workflow_name": req.workflow_name,
            "model_name": req.model,
            "model_sha256": model_sha256,
            "prompt_version": req.prompt_version,
            "pii_redacted": pii_redacted,
            "schema_valid": schema_valid,
            "input_sha256": input_hash,
            "output_sha256": output_hash,
        },
    }


@app.post("/v1/approvals/{audit_id}")
def record_human_signoff(
    audit_id: str,
    req: SignoffRequest,
    auth: AuthContext = Depends(authenticate),
) -> dict[str, Any]:
    if auth.role not in ("reviewer", "sap_reviewer", "admin"):
        raise HTTPException(status_code=403, detail="Reviewer role required for human-in-the-loop signoff")

    try:
        with open_db_connection() as conn:
            with conn.cursor() as cur:
                cur.execute("SELECT set_config('app.current_tenant_id', %s, true)", (auth.tenant_id,))
                cur.execute(
                    """
                    SELECT actor_id
                    FROM ai_compliance_audit_log
                    WHERE id = %s::uuid AND tenant_id = %s
                    """,
                    (audit_id, auth.tenant_id),
                )
                origin = cur.fetchone()
                if not origin:
                    raise HTTPException(status_code=404, detail="Audit record not found for tenant")
                if origin[0] == auth.actor_id:
                    raise HTTPException(
                        status_code=403,
                        detail="Self-approval is prohibited: reviewer cannot approve own inference",
                    )
                cur.execute(
                    """
                    INSERT INTO ai_human_signoffs (audit_id, tenant_id, reviewer_id, decision, rationale)
                    VALUES (%s::uuid, %s, %s, %s, %s)
                    RETURNING id::text, signed_at::text
                    """,
                    (audit_id, auth.tenant_id, auth.actor_id, req.decision, req.rationale),
                )
                row = cur.fetchone()
                conn.commit()
                if not row:
                    raise RuntimeError("Signoff insert returned no row")
                return {
                    "signoff_id": row[0],
                    "audit_id": audit_id,
                    "reviewer_id": auth.actor_id,
                    "decision": req.decision,
                    "signed_at": row[1],
                }
    except HTTPException:
        raise
    except Exception as exc:
        raise HTTPException(status_code=400, detail=f"Failed to record signoff: {exc}") from exc
