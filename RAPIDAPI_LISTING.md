# RapidAPI Hub Listing — NetOps API Gateway

## Product Overview

**NetOps API Gateway** — Unified security audit API for modern infrastructure:
- **Supabase SQL Auditor** — Detects disabled RLS, overly permissive policies, `SECURITY DEFINER` without `search_path`, leaked service_role/JWT keys
- **n8n Workflow Auditor** — Validates `retryOnFail`, webhook DLQ/error handling, hardcoded secrets, self-loops, Error Trigger presence
- **CIDR Plan Analyzer** — Overlap detection, private/public classification, usable host counts, network/broadcast boundaries (IPv4 & IPv6)

Built from battle-tested open-source auditors (`supabase-rls-auditor`, `webhook-dlq-shield`, `mcp-isp-network-auditor`). OpSec-clean — zero private employer/client references.

---

## Pricing Tiers

| Tier | Price | Requests/Month | Rate Limit | Features |
|------|-------|----------------|------------|----------|
| **Free** | $0 | 100 | 10/min | All 3 audit endpoints, OpenAPI spec, community support |
| **Pro** | $19/mo | 5,000 | 60/min | Priority support, webhook callbacks, batch audit (up to 50 items), usage analytics |
| **Ultra** | $79/mo | 25,000 | 300/min | Dedicated support, custom rules, SLA 99.9%, private RapidAPI endpoint, team seats (3) |

**OpSec-0 Compliance**: No data logging, no PII retention, stateless audits. All processing in-memory per request.

---

## API Endpoints

### `GET /health`
Health check — no auth required.

**Response (200)**:
```json
{ "ok": true, "service": "netops-api-gateway", "version": "1.0.0" }
```

### `POST /v1/audit/supabase-sql`
Audit Supabase SQL for security issues.

**Request**:
```json
{ "sql": "CREATE TABLE public.users (id uuid); CREATE POLICY p ON public.users FOR SELECT USING (true);" }
```

**Response (200)**:
```json
{
  "score": 70,
  "findings": [
    { "code": "RLS-001", "severity": "CRITICAL", "message": "Table 'public.users' has RLS disabled", "line": 1, "suggestion": "ALTER TABLE public.users ENABLE ROW LEVEL SECURITY;" },
    { "code": "RLS-002", "severity": "HIGH", "message": "Policy uses USING (true) — unrestricted read access", "line": 1, "suggestion": "Replace with scoped predicate, e.g., USING (user_id = auth.uid())" }
  ],
  "summary": "Supabase SQL audit: 2 findings, score 70/100"
}
```

### `POST /v1/audit/n8n-workflow`
Audit n8n workflow JSON for resilience and security.

**Request**:
```json
{
  "workflow": {
    "nodes": [{"id": "1", "type": "n8n-nodes-base.webhook", "name": "Webhook"}],
    "connections": {}
  }
}
```

**Response (200)**:
```json
{
  "score": 75,
  "findings": [
    { "code": "N8N-001", "severity": "HIGH", "message": "Missing Error Trigger node (n8n-nodes-base.errorTrigger)", "suggestion": "Add an Error Trigger node to catch and handle workflow failures" },
    { "code": "N8N-002", "severity": "MEDIUM", "message": "Node 'Webhook' (n8n-nodes-base.webhook) missing retryOnFail", "suggestion": "Enable retryOnFail in node settings for resilience" },
    { "code": "N8N-003", "severity": "HIGH", "message": "Webhook node 'Webhook' lacks DLQ/error handling downstream", "suggestion": "Connect webhook to Error Trigger or add dedicated error handling path" }
  ],
  "summary": "n8n workflow audit: 3 findings, score 75/100"
}
```

### `POST /v1/audit/cidr-plan`
Analyze CIDR blocks for overlaps and metadata.

**Request**:
```json
{ "cidrs": ["10.0.0.0/24", "10.0.1.0/24", "192.168.1.0/24"] }
```

**Response (200)**:
```json
{
  "score": 100,
  "findings": [
    { "code": "CIDR-003", "severity": "INFO", "message": "10.0.0.0/24 — Private — 254 usable hosts — Net: 10.0.0.0 / Bcast: 10.0.0.255", "line": 1 },
    { "code": "CIDR-003", "severity": "INFO", "message": "10.0.1.0/24 — Private — 254 usable hosts — Net: 10.0.1.0 / Bcast: 10.0.1.255", "line": 2 },
    { "code": "CIDR-003", "severity": "INFO", "message": "192.168.1.0/24 — Private — 254 usable hosts — Net: 192.168.1.0 / Bcast: 192.168.1.255", "line": 3 }
  ],
  "summary": "CIDR plan audit: 0 issues, 3 valid CIDRs, score 100/100"
}
```

---

## Authentication

**RapidAPI Proxy Secret** (optional but recommended for production):

Set `RAPIDAPI_PROXY_SECRET` environment variable on the server. All `/v1/*` requests must include header:
```
X-RapidAPI-Proxy-Secret: <your-secret>
```

Returns `401 Unauthorized` if missing or invalid. When env var is unset, all routes are open (local dev mode).

---

## OpenAPI Spec

Download: `https://api.netops-gateway.example.com/openapi.json` (or generate locally via `python3 scripts/export_openapi.py`)

---

## Deployment

**Docker (Recommended)**:
```bash
docker run -d \
  -p 8000:8000 \
  -e RAPIDAPI_PROXY_SECRET=${RAPIDAPI_PROXY_SECRET} \
  --restart unless-stopped \
  pabloian92/netops-api-gateway:latest
```

**Manual**:
```bash
pip install -r requirements.txt
uvicorn app.main:app --host 0.0.0.0 --port 8000
```

---

## Support & SLA

| Tier | Support Channel | Response Time | SLA |
|------|-----------------|---------------|-----|
| Free | GitHub Issues | Best effort | — |
| Pro | Email + GitHub | 24h business | 99.5% |
| Ultra | Dedicated Slack + Email | 4h business | 99.9% |

**Contact**: `pabloianlaurino@gmail.com` | GitHub: `PabloIan92`

---

## Changelog

- **v1.0.0** (2026-12-05): Initial release — 3 audit endpoints, RapidAPI secret guard, Docker support, 100% test coverage