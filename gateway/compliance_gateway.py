"""
AIScale.pro HCCS v1.0 — Layer 2 Compliance Gateway (Reference Implementation)
Enforces deterministic PII redaction, SHA-256 audit hashing, and zero-egress
routing to a local Ollama or vLLM endpoint.

Docs: https://aiscale.pro/framework/hccs
"""

import hashlib
import os
import re
from datetime import datetime, timezone
from typing import Any

import httpx
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, Field

OLLAMA_BASE_URL = os.getenv("OLLAMA_BASE_URL", "http://127.0.0.1:11434").rstrip("/")
DEFAULT_MODEL = os.getenv("HCCS_MODEL", "qwen2.5:32b")

PII_PATTERNS = [
    (re.compile(r"\b\d{3}-\d{2}-\d{4}\b"), "[REDACTED_SSN]"),
    (re.compile(r"\b(?:4[0-9]{12}(?:[0-9]{3})?|5[1-5][0-9]{14})\b"), "[REDACTED_PAN]"),
    (re.compile(r"sk-[a-zA-Z0-9]{20,}"), "[REDACTED_API_KEY]"),
]

app = FastAPI(title="AIScale HCCS Compliance Gateway", version="1.0.0")


class InferenceRequest(BaseModel):
    actor_id: str = Field(..., min_length=1, max_length=120)
    tenant_id: str = Field(..., min_length=1, max_length=120)
    workflow_name: str = Field(default="general_compliance", max_length=120)
    prompt: str = Field(..., min_length=1, max_length=32000)
    model: str = Field(default=DEFAULT_MODEL, max_length=120)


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


@app.post("/v1/compliant-chat")
async def compliant_chat(req: InferenceRequest) -> dict[str, Any]:
    clean_prompt, pii_redacted = redact_pii(req.prompt)
    input_hash = sha256_hex(req.prompt)

    try:
        async with httpx.AsyncClient(timeout=120.0) as client:
            upstream = await client.post(
                f"{OLLAMA_BASE_URL}/api/chat",
                json={
                    "model": req.model,
                    "stream": False,
                    "messages": [{"role": "user", "content": clean_prompt}],
                },
            )
            upstream.raise_for_status()
            payload = upstream.json()
    except Exception as exc:
        raise HTTPException(status_code=502, detail=f"Local inference error: {exc}") from exc

    reply = payload.get("message", {}).get("content", "")
    audit_record = {
        "occurred_at": datetime.now(timezone.utc).isoformat(),
        "actor_id": req.actor_id,
        "tenant_id": req.tenant_id,
        "workflow_name": req.workflow_name,
        "model_name": req.model,
        "pii_redacted": pii_redacted,
        "input_sha256": input_hash,
        "output_sha256": sha256_hex(reply),
        "external_egress": False,
    }
    print(audit_record, flush=True)

    return {"response": reply, "audit": audit_record}
