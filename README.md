# HCCS Starter — Hybrid-Cloud Compliance Stack (v1.0)

Zero-egress local LLM reference stack mapped to **DOT 49 CFR Part 40**, **SOC 2 Type II**, **HIPAA**, **GLBA**, **GDPR**, and **Singapore PDPA** technical controls.

Maintained by **[AIScale.pro](https://aiscale.pro)** — [HCCS v1.0 Full Specification & Threat Model](https://aiscale.pro/framework/hccs) · [Machine-Readable HCCS Spec JSON](https://aiscale.pro/api/v1/hccs-spec) · [2026 Hardware Sizing & Evaluation Matrix](https://aiscale.pro/benchmarks) · [GPU Sizing & Risk Calculators](https://aiscale.pro/tools).

> **Testing status:** GitHub Actions CI run [`52897375681`](https://github.com/ry4ever/hccs-starter/actions/runs/52897375681) (`fc38e8d`) passed: `13/13` unit/contract tests (`tests/test_gateway_unit.py`), `7/7` end-to-end tests (`tests/test_hccs_stack.py`, using `tests/mock_ollama.py` for Ollama against live PostgreSQL 16 and `ingress_proxy`), missing-secret refusal, Quick Start model staging (`all-minilm:22m`) served offline from the `:ro` mount, loopback proxy health checks (`127.0.0.1:8000/health`, `127.0.0.1:5678/healthz`), and blocked outbound egress from `hccs-gateway`, `hccs-n8n`, and `hccs-pgvector`. **Untested in CI:** live `n8n` workflow execution and real-model inference quality.

## Architecture (Internal Network + Minimal Loopback Proxy)

```text
Host Loopback (127.0.0.1:8000 / 127.0.0.1:5678)
        │
        ▼
[ Minimal Loopback Proxy: ingress_proxy ]  ──► Pinned `nginx:1.27.4-alpine` (`edge_ingress` + `internal_no_egress`)
        │                                      Forwards ONLY to `compliance_gateway:8000` & `n8n:5678` (`access_log off`)
        │                                      NOTE: NOT egress-isolated; request/response data passes through it
        │
        ▼  (The 4 services below sit ONLY on `internal_no_egress`: `internal: true`)
[ Layer 2: FastAPI Compliance Gateway ] ──► HS256 JWT Auth + Starter Regex PII Redaction
        │                                   (prompt + system_prompt) + Canonical Input Hash
        │                                   + Real Ollama SHA-256 Digest Verification
        │                                   + JSON Schema Validation + Fail-Closed Postgres Audit
        ▼
[ Layer 1: Local Ollama (./models:ro) ] ──► Pre-staged open-weights models mounted read-only
        │
        ▼
[ Layer 3: PostgreSQL pgvector (RLS)  ] ──► Least-privilege `hccs_app` role (INSERT/SELECT only)
        │                                   + UPDATE/DELETE/TRUNCATE immutability triggers
        │                                   + Composite FK (audit_id, tenant_id) + no self-approval
        ▼
[ Layer 4: Human-in-the-Loop Signoff  ] ──► All inferences start `pending`; distinct same-tenant
                                            reviewer posts to `/v1/approvals/{audit_id}`
```

## What's Included

| Path | Description |
| --- | --- |
| [`docker-compose.yml`](./docker-compose.yml) | Runs `ollama` (`./models:/root/.ollama:ro`), `postgres_rag`, `compliance_gateway`, and `n8n` ONLY on `internal_no_egress` (`internal: true`); adds pinned `ingress_proxy` (`nginx:1.27.4-alpine`) on `edge_ingress` + `internal_no_egress` to publish `127.0.0.1:8000` and `127.0.0.1:5678`; refuses to start if `HCCS_ADMIN_DB_PASSWORD`, `HCCS_APP_DB_PASSWORD`, or `HCCS_JWT_SECRET` is unset |
| [`proxy/nginx.conf`](./proxy/nginx.conf) | Minimal read-only reverse-proxy config (`access_log off`, no request-body logging) forwarding loopback ports `8000` and `5678` solely to `compliance_gateway:8000` and `n8n:5678` |
| [`init-db/00_init_roles.sh`](./init-db/00_init_roles.sh) | PostgreSQL entrypoint init script creating/updating least-privilege `hccs_app` directly from `HCCS_APP_DB_PASSWORD` (no manual `ALTER ROLE` needed) |
| [`audit_schema.sql`](./audit_schema.sql) | Creates `ai_compliance_audit_log` (`UNIQUE (id, tenant_id)`), `ai_human_signoffs` (composite `FOREIGN KEY (audit_id, tenant_id)` + `trg_no_self_approval`), and `rag_documents`; enforces `BEFORE UPDATE OR DELETE` + `BEFORE TRUNCATE` triggers and `FORCE ROW LEVEL SECURITY` |
| [`gateway/compliance_gateway.py`](./gateway/compliance_gateway.py) | FastAPI proxy enforcing HS256 Bearer JWT auth, starter regex redaction on both `system_prompt` and `prompt`, canonical SHA-256 hashing of both inputs, Ollama `/api/tags` digest pinning, JSON Schema validation, fail-closed Postgres writes, tenant-scoped signoff lookup, and separation-of-duties (`reviewer_id != actor_id`) |
| [`workflows/n8n-dot-sap-zero-egress.json`](./workflows/n8n-dot-sap-zero-egress.json) | Importable n8n workflow calling `compliance_gateway` with a strict DOT SAP JSON schema and returning `pending_sap_clinical_signoff` |
| [`workflows/n8n-soc2-audit-logger.json`](./workflows/n8n-soc2-audit-logger.json) | Importable n8n workflow routing internal LLM calls through `compliance_gateway` (logs real model digest, starts `pending`) |
| [`tests/test_gateway_unit.py`](./tests/test_gateway_unit.py) | Unit & contract tests for gateway auth, redaction, canonical input hashing, digest pinning, schema validation, cross-tenant signoff, self-approval, and config checks |
| [`tests/test_hccs_stack.py`](./tests/test_hccs_stack.py) | End-to-end runtime tests against live PostgreSQL 16 + gateway container |
| [`server.json`](./server.json) | Official MCP Registry manifest (`pro.aiscale/compliance-mcp`, published at `registry.modelcontextprotocol.io`) |

## Honest Scope & Compliance Boundaries

- **Ingress Proxy Boundary:** On Linux Docker, containers attached only to an `internal: true` network cannot publish host ports. Therefore `ingress_proxy` (`nginx:1.27.4-alpine`) attaches to both `edge_ingress` and `internal_no_egress` to expose `127.0.0.1:8000` and `127.0.0.1:5678`. **`ingress_proxy` is NOT egress-isolated and HTTP request/response data passes through it** (it is configured with `access_log off` and no request-body logging, and forwards only to `compliance_gateway:8000` and `n8n:5678`). In production, enforce host firewall / VPC egress rules on the proxy host or replace it with your hardened ingress controller.
- **PII Redaction Coverage:** The built-in regex filter in `gateway/compliance_gateway.py` catches **common formats** of 7 structured patterns (SSN, unspaced Visa/Mastercard PAN, `sk-` API keys, email, US phone, `MM/DD/YYYY` DOB, IPv4) across both `system_prompt` and `prompt`. A **spaced card number**, a **`YYYY-MM-DD` birth date**, **free-text person names**, and **street addresses** pass through—pair with Microsoft Presidio NER and stricter normalization for HIPAA Safe Harbor de-identification (45 CFR §164.514(b)).
- **Digest Pinning Default:** The gateway always logs the loaded Ollama model digest from `/api/tags`, but strict `409` mismatch enforcement is **optional and off by default** (only active when `HCCS_EXPECTED_MODEL_DIGEST` is set).
- **Hash-Only Logs vs. Record Retention:** `ai_compliance_audit_log` stores cryptographic hashes and metadata for tamper-evident traceability (SOC 2 CC7.2 / HIPAA 45 CFR §164.312(b)). **Hash-only logs do not satisfy DOT 49 CFR §40.333 record-retention mandates**, which require retaining the actual signed SAP and testing records for 5 years in secure, access-controlled archival storage.
- **GDPR Pseudonymization Note:** Even without raw prompts, cryptographic hashes of personal data combined with `actor_id` remain pseudonymous personal data under GDPR and require a documented retention schedule.
- **Reference Implementation, Not an Attestation:** Running this repository does not by itself confer SOC 2, HIPAA, or DOT compliance; an independent auditor must evaluate your full organizational controls, key management, host hardening, and access reviews.

## Quick Start (Container-Staged Weights + Read-Only Offline Enclave)

Because `hccs-ollama` runs on an `internal: true` network with `./models` mounted `:ro`, stage model weights first using the **same `ollama/ollama:0.5.7` container image** mounting `./models:/root/.ollama` (so file layout and permissions match the read-only mount):

```bash
git clone https://github.com/ry4ever/hccs-starter.git
cd hccs-starter

# 1. Stage model weights using an ephemeral Ollama container (internet needed during staging only)
mkdir -p ./models
docker run --rm -d --name hccs-ollama-stage \
  -p 127.0.0.1:11435:11434 \
  -v "$(pwd)/models:/root/.ollama" \
  ollama/ollama:0.5.7

docker exec hccs-ollama-stage ollama pull qwen2.5:32b

# 2. Record the exact sha256 digest from the staged Ollama instance, then stop staging
curl -sf http://127.0.0.1:11435/api/tags
docker stop hccs-ollama-stage

# 3. Export required secrets (docker compose refuses to start if any are unset)
export HCCS_ADMIN_DB_PASSWORD="replace-with-strong-admin-password"
export HCCS_APP_DB_PASSWORD="replace-with-strong-app-password"
export HCCS_JWT_SECRET="replace-with-32-byte-random-secret"
# Optional strict weight pin from step 2:
# export HCCS_EXPECTED_MODEL_DIGEST="sha256:<digest-from-api-tags>"

# 4. Build and start the offline stack (init-db/00_init_roles.sh configures hccs_app automatically)
docker compose up -d --build
```

## 2026 Local LLM Hardware Sizing Reference

From [aiscale.pro/benchmarks](https://aiscale.pro/benchmarks) ([JSON API](https://aiscale.pro/api/v1/benchmarks?format=json) · [CSV](https://aiscale.pro/api/v1/benchmarks?format=csv), CC-BY-4.0):

| Model (Open Weights) | Quantization | Est. Weights | Min VRAM | Context | GPU Tier |
| --- | --- | --- | --- | --- | --- |
| **Llama 3.3 70B Instruct** | Q4_K_M / AWQ (4-bit) | ~42 GB | 48 GB | 128K | 1x L40S 48 GB / 2x 4090 *(FP8 requires 80 GB+)* |
| **Qwen 2.5 72B Instruct** | Q4_K_M / AWQ (4-bit) | ~44 GB | 48 GB | 32K base (128K w/ YaRN) | 1x L40S 48 GB / A100 80 GB *(FP8 requires 80 GB+)* |
| **Qwen 2.5 32B Instruct** | Q4_K_M (4-bit) | ~19 GB | 24 GB | 32K base (128K w/ YaRN) | 1x RTX 4090 / L4 (24 GB) |
| **DeepSeek-R1-Distill-Qwen-32B** | Q4_K_M (4-bit) | ~19 GB | 24 GB | 32K base (128K w/ YaRN) | 1x RTX 4090 / L4 (24 GB) |
| **Mistral Small 24B (2501)** | Q4_K_M (4-bit) | ~14 GB | 16 GB | 32K | 1x L4 (24 GB) / RTX 4080 (16 GB) |
| **Llama 3.1 8B Instruct** | Q8_0 (8-bit) | ~8.5 GB | 12 GB | 128K | 1x RTX 4060 Ti (16 GB) / Mac Studio |
| **Mistral 7B Instruct v0.3** | Q8_0 (8-bit) | ~7.7 GB | 10 GB | 32K | 1x RTX 4060 Ti (16 GB) / Mac Studio |

*Unattributed cloud GPU prices and generic accuracy percentages are omitted—price against your own hardware or IaaS provider quotes and run deterministic evals on your own de-identified golden dataset before production.*

## Connect Your AI Agent via AIScale Public MCP Server

Published in the **Official MCP Registry** as `pro.aiscale/compliance-mcp` (`https://aiscale.pro/api/mcp`):

```json
{
  "mcpServers": {
    "aiscale-compliance": {
      "url": "https://aiscale.pro/api/mcp"
    }
  }
}
```

## License

MIT — see [LICENSE](./LICENSE).
