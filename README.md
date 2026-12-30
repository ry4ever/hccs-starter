# HCCS Starter — Hybrid-Cloud Compliance Stack (v1.0)

Zero-egress local LLM reference stack mapped to **DOT 49 CFR Part 40**, **SOC 2 Type II**, **HIPAA**, **GLBA**, **GDPR**, and **Singapore PDPA** technical controls.

Maintained by **[AIScale.pro](https://aiscale.pro)** — [HCCS v1.0 Full Specification & Threat Model](https://aiscale.pro/framework/hccs) · [Machine-Readable HCCS Spec JSON](https://aiscale.pro/api/v1/hccs-spec) · [2026 Hardware Sizing & Evaluation Matrix](https://aiscale.pro/benchmarks) · [TCO & Risk Calculators](https://aiscale.pro/tools).

## Architecture (All Sensitive Containers on `internal: true`)

```text
Host Loopback (127.0.0.1:8000 / 127.0.0.1:5678)
        │
        ▼  (ALL containers below sit exclusively on `internal_no_egress`: `internal: true`)
[ Layer 2: FastAPI Compliance Gateway ] ──► HS256 JWT Auth + Starter Regex PII Redaction
        │                                   + Real Ollama SHA-256 Digest Verification
        │                                   + JSON Schema Validation + Fail-Closed Postgres Audit
        ▼
[ Layer 1: Local Ollama (./models:ro) ] ──► Pre-staged open-weights models mounted read-only
        │
        ▼
[ Layer 3: PostgreSQL pgvector (RLS)  ] ──► Least-privilege `hccs_app` role (INSERT/SELECT only)
        │                                   + UPDATE/DELETE/TRUNCATE immutability triggers
        ▼
[ Layer 4: Human-in-the-Loop Signoff  ] ──► All inferences start `pending`; reviewer posts
                                            to `/v1/approvals/{audit_id}` (`ai_human_signoffs`)
```

## What's Included (Verified 1:1 Against Code)

| Path | What It Actually Does |
| --- | --- |
| [`docker-compose.yml`](./docker-compose.yml) | Runs `ollama` (`./models:/root/.ollama:ro`), `postgres_rag`, `compliance_gateway`, and `n8n` exclusively on `internal_no_egress` (`internal: true`) with zero outbound container internet egress |
| [`audit_schema.sql`](./audit_schema.sql) | Creates `hccs_app` (least-privilege `SELECT`/`INSERT` role, not table owner), `ai_compliance_audit_log`, `ai_human_signoffs`, and `rag_documents`; enforces `BEFORE UPDATE OR DELETE` + `BEFORE TRUNCATE` triggers and PostgreSQL Row-Level Security (`FORCE ROW LEVEL SECURITY`) |
| [`gateway/compliance_gateway.py`](./gateway/compliance_gateway.py) | FastAPI proxy enforcing HS256 Bearer JWT auth, starter regex redaction (SSN, PAN, API keys, email, phone, numeric DOB, IPv4), live Ollama `/api/tags` SHA-256 digest lookup & optional `HCCS_EXPECTED_MODEL_DIGEST` pinning, optional JSON Schema validation, fail-closed Postgres audit writes under RLS, and `/v1/approvals/{audit_id}` reviewer signoff |
| [`workflows/n8n-dot-sap-zero-egress.json`](./workflows/n8n-dot-sap-zero-egress.json) | Importable n8n workflow calling `compliance_gateway` with a strict DOT SAP JSON schema and returning `pending_sap_clinical_signoff` |
| [`workflows/n8n-soc2-audit-logger.json`](./workflows/n8n-soc2-audit-logger.json) | Importable n8n workflow routing internal LLM calls through `compliance_gateway` (logs real model digest, starts `pending`) |
| [`server.json`](./server.json) | Official MCP Registry manifest (`pro.aiscale/compliance-mcp`, published at `registry.modelcontextprotocol.io`) |

## Honest Scope & Compliance Boundaries

- **PII Redaction Coverage:** The built-in regex filter in `gateway/compliance_gateway.py` catches structured patterns (SSN, credit card PAN, `sk-` API keys, email, US phone, numeric `MM/DD/YYYY` DOB, IPv4). **Regex alone cannot reliably catch free-text person names or street addresses** required for full HIPAA Safe Harbor 18-identifier de-identification—pair it with Microsoft Presidio NER in clinical production deployments.
- **Hash-Only Logs vs. Record Retention:** `ai_compliance_audit_log` stores cryptographic hashes and metadata for tamper-evident traceability (SOC 2 CC7.2 / HIPAA §164.312(b)). **Hash-only logs do not satisfy DOT 49 CFR §40.333 record-retention mandates**, which require retaining the actual signed SAP and testing records in encrypted, access-controlled archival storage.
- **GDPR Pseudonymization Note:** Even without raw prompts, cryptographic hashes of personal data combined with `actor_id` remain pseudonymous personal data under GDPR and require a documented retention schedule.
- **Reference Implementation, Not an Attestation:** Running this repository does not by itself confer SOC 2 or HIPAA compliance; auditors evaluate your full organizational controls, key management, host hardening, and access reviews.

## Quick Start (Host-Staged Weights + Read-Only Offline Enclave)

Because `hccs-ollama` runs on an `internal: true` network with `./models` mounted `:ro`, **`ollama pull` cannot run inside the production container**. Stage weights on the host first, record the real digest, then bring up the offline stack:

```bash
git clone https://github.com/ry4ever/hccs-starter.git
cd hccs-starter

# 1. Stage model weights on the host (requires internet during staging only)
mkdir -p ./models
OLLAMA_MODELS=./models ollama pull qwen2.5:32b

# 2. Inspect the staged manifest digest (for strict digest pinning)
#    Or start the stack first and query Ollama /api/tags via the gateway.
ls -la ./models/manifests/registry.ollama.ai/library/qwen2.5/

# 3. Configure secrets & optional digest pin (copy/export before starting)
export HCCS_ADMIN_DB_PASSWORD="replace-with-strong-admin-password"
export HCCS_APP_DB_PASSWORD="replace-with-strong-app-password"
export HCCS_JWT_SECRET="replace-with-32-byte-random-secret"
# export HCCS_EXPECTED_MODEL_DIGEST="sha256:<digest-from-ollama-api-tags>"

# 4. Build and start the offline stack (all 4 containers on internal: true)
docker compose up -d --build
```

> **Note on `hccs_app` DB password:** `audit_schema.sql` initializes `hccs_app` with a placeholder password on first boot; immediately rotate it in production via `ALTER ROLE hccs_app WITH PASSWORD '...'` as `hccs_admin` to match `HCCS_APP_DB_PASSWORD`.

## 2026 Local LLM Hardware Sizing Reference

From [aiscale.pro/benchmarks](https://aiscale.pro/benchmarks) ([JSON API](https://aiscale.pro/api/v1/benchmarks?format=json) · [CSV](https://aiscale.pro/api/v1/benchmarks?format=csv), CC-BY-4.0):

| Model (Open Weights) | Quantization | Est. Weights | Min VRAM | GPU Tier | Est. Monthly GPU |
| --- | --- | --- | --- | --- | --- |
| **Llama 3.3 70B Instruct** | Q4_K_M / AWQ (4-bit) | ~42 GB | 48 GB | 1x L40S 48 GB / 2x 4090 *(FP8 requires 80 GB+)* | ~$680/mo |
| **Qwen 2.5 72B Instruct** | Q4_K_M / AWQ (4-bit) | ~44 GB | 48 GB | 1x L40S 48 GB / A100 80 GB *(FP8 requires 80 GB+)* | ~$680/mo |
| **Qwen 2.5 32B Instruct** | Q4_K_M (4-bit) | ~19 GB | 24 GB | 1x RTX 4090 / L4 (24 GB) | ~$320/mo |
| **DeepSeek-R1-Distill-Qwen-32B** | Q4_K_M (4-bit) | ~19 GB | 24 GB | 1x RTX 4090 / L4 (24 GB) | ~$320/mo |
| **Mistral Small 24B (2501)** | Q4_K_M (4-bit) | ~14 GB | 16 GB | 1x L4 (24 GB) / RTX 4080 (16 GB) | ~$240/mo |
| **Llama 3.1 8B Instruct** | Q8_0 (8-bit) | ~8.5 GB | 12 GB | 1x RTX 4060 Ti (16 GB) / Mac Studio | ~$110/mo |
| **Mistral 7B Instruct v0.3** | Q8_0 (8-bit) | ~7.7 GB | 10 GB | 1x RTX 4060 Ti (16 GB) / Mac Studio | ~$110/mo |

*Task-specific extraction accuracy depends heavily on your document format and prompt schema—always run deterministic evals on your own de-identified golden dataset before locking production weights.*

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

### Machine-Readable Specs & Agent Discovery

- **HCCS v1.0 Compliance Spec (JSON, CC-BY-4.0):** https://aiscale.pro/api/v1/hccs-spec
- **2026 Local LLM Hardware Sizing (JSON / CSV):** https://aiscale.pro/api/v1/benchmarks?format=json
- **MCP Registry Manifest (`server.json`):** https://aiscale.pro/.well-known/mcp-registry.json
- **Agent Card (A2A):** https://aiscale.pro/.well-known/agent.json
- **OpenAPI Spec:** https://aiscale.pro/openapi.json
- **llms.txt / llms-full.txt:** https://aiscale.pro/llms.txt · https://aiscale.pro/llms-full.txt
- **Clean Markdown Mirrors:** https://aiscale.pro/framework/hccs.md · https://aiscale.pro/benchmarks.md

## Need Production Deployment or an AI Compliance Readiness Audit?

- **Fixed-Fee AI Compliance Readiness Audits ($1,500–$2,500):** https://aiscale.pro/store
- **Free 30-Minute AI Audit Call:** https://cal.com/roue-yecpot/ai-audit

## License

MIT — see [LICENSE](./LICENSE).
