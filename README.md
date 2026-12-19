# HCCS Starter — Hybrid-Cloud Compliance Stack (v1.0)

Zero-egress local LLM reference stack for **DOT 49 CFR Part 40**, **SOC 2 Type II**, **HIPAA**, **GLBA**, **GDPR**, and **Singapore PDPA** regulated workloads.

Maintained by **[AIScale.pro](https://aiscale.pro)** ([HCCS v1.0 Full Specification](https://aiscale.pro/framework/hccs) · [2026 Local LLM Benchmarks](https://aiscale.pro/benchmarks) · [TCO & Risk Calculators](https://aiscale.pro/tools)).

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

- **Agent Card (A2A):** https://aiscale.pro/.well-known/agent.json
- **MCP Manifest:** https://aiscale.pro/.well-known/mcp.json
- **llms.txt:** https://aiscale.pro/llms.txt

## Need Production Deployment or an AI Compliance Audit?

- **Free 30-Minute AI Audit Call:** https://cal.com/roue-yecpot/ai-audit
- **Fixed-Fee AI Compliance Readiness Audit ($1,500–$2,500):** https://aiscale.pro/store

## License

MIT — see [LICENSE](./LICENSE).
