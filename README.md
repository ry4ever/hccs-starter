# HCCS Starter — Hybrid-Cloud Compliance Stack (v1.0)

Zero-egress local LLM reference stack for **DOT 49 CFR Part 40**, **SOC 2 Type II**, **HIPAA**, **GLBA**, **GDPR**, and **Singapore PDPA** regulated workloads.

Maintained by **[AIScale.pro](https://aiscale.pro)** — [HCCS v1.0 Full Specification & Threat Model](https://aiscale.pro/framework/hccs) · [Machine-Readable HCCS Spec JSON](https://aiscale.pro/api/v1/hccs-spec) · [2026 Local LLM Benchmarks](https://aiscale.pro/benchmarks) · [TCO & Risk Calculators](https://aiscale.pro/tools).

## Architecture (0% External LLM Data Egress)

```
Client / Workflow (n8n, FastAPI, CRM)
        │
        ▼
[ Layer 2: Compliance Gateway ]  ──► PII/PHI Redaction + SHA-256 Audit Log
        │
        ▼  (internal_no_egress Docker bridge: internal: true)
[ Layer 1: Local Ollama / vLLM ] ──► Llama 3.3 70B / Qwen 2.5 32B / Mistral
        │
        ▼
[ Layer 3: PostgreSQL pgvector ] ──► Encrypted RAG + Append-Only Audit Table
        │
        ▼
[ Layer 4: Human-in-the-Loop ]   ──► Mandatory clinical / compliance signoff
```

## What's Included

| Path | Purpose |
| --- | --- |
| [`docker-compose.yml`](./docker-compose.yml) | Ollama + PostgreSQL (`pgvector`) + self-hosted n8n with `internal: true` no-egress bridge |
| [`audit_schema.sql`](./audit_schema.sql) | Append-only `ai_compliance_audit_log` DDL mapped to SOC 2 CC7.2, 49 CFR §40.333, and HIPAA §164.312(b) |
| [`gateway/compliance_gateway.py`](./gateway/compliance_gateway.py) | Minimal FastAPI PII-redacting proxy & SHA-256 audit logger for Ollama |
| [`workflows/n8n-dot-sap-zero-egress.json`](./workflows/n8n-dot-sap-zero-egress.json) | Importable n8n workflow for DOT 49 CFR Part 40 SAP evaluation drafting |
| [`workflows/n8n-soc2-audit-logger.json`](./workflows/n8n-soc2-audit-logger.json) | Importable n8n workflow for SOC 2 CC7.2 LLM gateway logging |
| [`server.json`](./server.json) | Official MCP Registry manifest for AIScale's public compliance MCP server |

## Quick Start

```bash
git clone https://github.com/ry4ever/hccs-starter.git
cd hccs-starter

# 1. Start the zero-egress stack
docker compose up -d

# 2. Initialize the append-only audit log table
docker exec -i hccs-pgvector psql -U hccs -d hccs_compliance < audit_schema.sql

# 3. Pull a recommended open-weights model (see benchmarks at https://aiscale.pro/benchmarks)
docker exec -it hccs-ollama ollama pull qwen2.5:32b
```

## 2026 Local LLM Compliance Benchmarks (Summary)

From the open [AIScale 2026 Local LLM Compliance Benchmark Dataset](https://aiscale.pro/benchmarks) ([JSON API](https://aiscale.pro/api/v1/benchmarks?format=json) · [CSV](https://aiscale.pro/api/v1/benchmarks?format=csv), CC-BY-4.0):

| Model (Open Weights) | Highlighted Compliance Metric | Min VRAM | Est. Private GPU Cost |
| --- | --- | --- | --- |
| **Llama 3.3 70B** | 94.2% DOT 49 CFR Part 40 SAP accuracy · 97.4% HIPAA Safe Harbor PII recall | 48 GB | ~$680/mo |
| **Qwen 2.5 72B** | 96.0% SOC 2 Trust Services Criteria mapping · 1.6% hallucination rate | 48 GB | ~$680/mo |
| **Qwen 2.5 32B** | Best 24 GB VRAM regulated price-performance for single-GPU deployments | 24 GB | ~$320/mo |

See full methodology, Cloud API vs. Local HCCS 3-year TCO table, and deterministic scoring protocol at **[aiscale.pro/benchmarks](https://aiscale.pro/benchmarks)**.

## Connect Your AI Agent via AIScale Public MCP Server

AIScale hosts a free, unauthenticated Streamable HTTP MCP server at `https://aiscale.pro/api/mcp` with tools to size GPUs, estimate 3-year TCO vs. cloud APIs, grade compliance data-egress risk, and query 2026 local LLM compliance benchmarks:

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
- **2026 Local LLM Benchmarks (JSON / CSV):** https://aiscale.pro/api/v1/benchmarks?format=json
- **MCP Registry Manifest (`server.json`):** https://aiscale.pro/.well-known/mcp-registry.json
- **MCP Manifest:** https://aiscale.pro/.well-known/mcp.json
- **Agent Card (A2A):** https://aiscale.pro/.well-known/agent.json
- **OpenAPI Spec:** https://aiscale.pro/openapi.json
- **llms.txt / llms-full.txt:** https://aiscale.pro/llms.txt · https://aiscale.pro/llms-full.txt
- **Clean Markdown Mirrors:** https://aiscale.pro/framework/hccs.md · https://aiscale.pro/benchmarks.md

### Technical Compliance Runbooks

- [HCCS v1.0 Compliance Architecture, Threat Model & Auditor Checklist](https://aiscale.pro/framework/hccs)
- [DOT 49 CFR Part 40 SAP AI Automation Guide](https://aiscale.pro/guides/dot-49-cfr-part-40-sap-ai-automation)
- [SOC 2 Type II Audit Control Map for Local LLMs](https://aiscale.pro/guides/soc2-type-ii-audit-local-llm-control-map)
- [Ollama vs. vLLM vs. TGI for Regulated Inference](https://aiscale.pro/guides/ollama-vs-vllm-vs-tgi-regulated-inference)
- [Global AI Compliance: US, Singapore PDPA, Dubai DIFC & EU GDPR](https://aiscale.pro/guides/global-ai-compliance-us-singapore-dubai-eu)

## Need Production Deployment or an AI Compliance Audit?

- **Regulated AI Implementation Services:** [DOT Compliance Automation](https://aiscale.pro/services/dot-compliance-automation) · [SOC 2 AI Architecture](https://aiscale.pro/services/soc2-ai-architecture) · [Local LLM Deployment](https://aiscale.pro/services/local-llm-deployment)
- **Free 30-Minute AI Audit Call:** https://cal.com/roue-yecpot/ai-audit
- **Fixed-Fee AI Compliance Readiness Audit ($1,500–$2,500):** https://aiscale.pro/store

## License

MIT — see [LICENSE](./LICENSE).
