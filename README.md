# NetOps API Gateway

FastAPI microservice providing stateless security & readiness audit endpoints for:
- **Supabase SQL** — RLS, SECURITY DEFINER, secret leakage
- **n8n Workflows** — retryOnFail, DLQ, hardcoded secrets, self-loops
- **CIDR Plans** — overlap detection, private/public, host counts
- **MCP Server Manifests** — `server.json`, `smithery.yaml`, `glama.json`, `.actor/actor.json`, tool JSON schemas, SSRF, command injection & secret leakage

Built for **RapidAPI Hub** deployment with optional `X-RapidAPI-Proxy-Secret` guard.
**Monetized** with Free/Pro tiers via Gumroad license keys.

## Quick Start

```bash
# Install deps
pip install -r requirements.txt

# Run locally (no auth required)
uvicorn app.main:app --reload

# With RapidAPI secret (production)
RAPIDAPI_PROXY_SECRET=your-secret uvicorn app.main:app --host 0.0.0.0 --port 8000

# With Pro license keys (comma-separated)
NETOPS_PRO_KEYS="key1,key2,key3" uvicorn app.main:app --host 0.0.0.0 --port 8000

# With Gumroad multi-product verification (comma-separated permalinks/IDs)
GUMROAD_PRODUCT_PERMALINKS="loollg,dtczmd,scdaox,anqgmw" uvicorn app.main:app --host 0.0.0.0 --port 8000
```

## Endpoints

| Method | Path | Description |
|--------|------|-------------|
| GET | `/` | Developer landing page (pricing, docs, interactive tester) |
| GET | `/health` | Health check |
| POST | `/v1/audit/supabase-sql` | Audit Supabase SQL migrations |
| POST | `/v1/audit/n8n-workflow` | Audit n8n workflow JSON |
| POST | `/v1/audit/cidr-plan` | Audit CIDR plan for overlaps |
| POST | `/v1/audit/mcp-manifest` | Audit MCP manifests (`server.json`, `smithery.yaml`, `glama.json`, `.actor/actor.json`), tool schemas, SSRF & injection risks |

### Request/Response Examples

**Health Check**
```bash
curl http://localhost:8000/health
# {"ok":true,"service":"netops-api-gateway","version":"1.2.0"}
```

**Supabase SQL Audit (Free Tier)**
```bash
curl -X POST http://localhost:8000/v1/audit/supabase-sql \
  -H "Content-Type: application/json" \
  -d '{"sql": "CREATE TABLE public.users (id uuid); CREATE POLICY p ON public.users FOR SELECT USING (true);"}'
```

**n8n Workflow Audit (Free Tier)**
```bash
curl -X POST http://localhost:8000/v1/audit/n8n-workflow \
  -H "Content-Type: application/json" \
  -d '{"workflow": {"nodes": [{"id": "1", "type": "n8n-nodes-base.webhook", "name": "Webhook"}], "connections": {}}}'
```

**CIDR Plan Audit (Free Tier)**
```bash
curl -X POST http://localhost:8000/v1/audit/cidr-plan \
  -H "Content-Type: application/json" \
  -d '{"cidrs": ["10.0.0.0/24", "10.0.1.0/24", "192.168.1.0/24"]}'
```

**MCP Manifest & Security Audit (Free Tier)**
```bash
curl -X POST http://localhost:8000/v1/audit/mcp-manifest \
  -H "Content-Type: application/json" \
  -d '{"manifest": {"name": "io.github.demo/mcp-server", "version": "1.0.0", "description": "Production MCP server", "tools": [{"name": "ping", "description": "Check server status", "inputSchema": {"type": "object", "properties": {}}}]}}'
```

**Supabase SQL Audit (Pro Tier - X-License-Key)**
```bash
curl -X POST http://localhost:8000/v1/audit/supabase-sql \
  -H "Content-Type: application/json" \
  -H "X-License-Key: your-gumroad-license-key" \
  -d '{"sql": "CREATE TABLE public.users (id uuid); ALTER TABLE public.users ENABLE ROW LEVEL SECURITY; CREATE POLICY p ON public.users FOR SELECT USING (user_id = auth.uid());"}'
```

**Supabase SQL Audit (Pro Tier - Bearer Token)**
```bash
curl -X POST http://localhost:8000/v1/audit/supabase-sql \
  -H "Content-Type: application/json" \
  -H "Authorization: Bearer your-gumroad-license-key" \
  -d '{"sql": "CREATE TABLE public.users (id uuid); ALTER TABLE public.users ENABLE ROW LEVEL SECURITY; CREATE POLICY p ON public.users FOR SELECT USING (user_id = auth.uid());"}'
```

## Monetization & Rate Limiting

### Free Tier
- **Limit**: 15 requests/hour per client IP
- **Identification**: `CF-Connecting-IP` → first IP of `X-Forwarded-For` → `request.client.host`
- **No license key required**
- **Rate limit headers** on all `/v1/*` responses:
  - `X-RateLimit-Tier: free`
  - `X-RateLimit-Limit: 15`
  - `X-RateLimit-Remaining: <remaining>`
  - `X-RateLimit-Reset: <unix epoch seconds>`
- **Exceeded**: Returns HTTP 429 with `upgrade_url: https://pablian.gumroad.com/l/loollg`

### Pro Tier
- **Limit**: 5,000 requests/hour per license key (SHA-256 hashed)
- **Authentication**: `X-License-Key: <key>` **OR** `Authorization: Bearer <key>`
- **Rate limit headers**:
  - `X-RateLimit-Tier: pro`
  - `X-RateLimit-Limit: 5000`
  - `X-RateLimit-Remaining: <remaining>`
  - `X-RateLimit-Reset: <unix epoch seconds>`
- **License verification order**:
  1. **Env var keys**: `NETOPS_PRO_KEYS="key1,key2,key3"` (comma-separated, checked dynamically)
  2. **Gumroad API (Multi-Product)**: `POST https://api.gumroad.com/v2/licenses/verify` across comma-separated `GUMROAD_PRODUCT_PERMALINKS` (default `loollg,dtczmd,scdaox,anqgmw`) and/or `GUMROAD_PRODUCT_IDS`, with `increment_uses_count=false`
  3. **Valid if**: `success=true`, not refunded/chargebacked, `subscription_ended_at`/`subscription_failed_at` are falsy
  4. **Cached** 15 minutes (900s) in SQLite (`NETOPS_CACHE_DB`, default `data/license_cache.db`, WAL mode)
- **Invalid/expired key**: Returns HTTP 401 with `upgrade_url`

### RapidAPI Proxy Secret (Optional)
Set `RAPIDAPI_PROXY_SECRET` to require `X-RapidAPI-Proxy-Secret` header on `/v1/*` routes. Reads dynamically on each request.

## Landing Page

Visit `GET /` for a developer-focused landing page with:
- Live status badge & version
- Free vs Pro pricing cards with Gumroad checkout CTA
- Copyable `curl` examples for all 4 endpoints
- **Interactive tester buttons** that run live `fetch` against endpoints and render JSON + rate-limit headers
- Links to `/docs`, `/openapi.json`, `/health`
- Links to all 3 Apify MCP Actors

## Apify MCP Actors

- [MCP ISP Network Auditor](https://apify.com/pabloian92/mcp-isp-network-auditor)
- [MCP n8n Reliability Auditor](https://apify.com/pabloian92/mcp-n8n-reliability-auditor)
- [MCP Supabase RLS Auditor](https://apify.com/pabloian92/mcp-supabase-rls-auditor)

## Docker

```bash
# Build
docker build -t netops-api-gateway .

# Run
docker run -p 8000:8000 \
  -e RAPIDAPI_PROXY_SECRET=your-secret \
  -e NETOPS_PRO_KEYS="key1,key2" \
  -e GUMROAD_PRODUCT_PERMALINK=dtczmd \
  -e GUMROAD_PRODUCT_ID=123456 \
  netops-api-gateway
```

## Testing

```bash
# Run all tests
pytest -v

# Run with coverage
pytest --cov=app --cov-report=term-missing
```

## Export OpenAPI Spec

```bash
python3 scripts/export_openapi.py
# Outputs openapi.json
```

## Project Structure

```
netops-api-gateway/
├── app/
│   ├── __init__.py
│   ├── main.py              # FastAPI app with all endpoints
│   ├── monetization.py      # Rate limiting, license verification, Gumroad integration
│   └── landing.py           # Developer landing page (GET /)
├── scripts/
│   └── export_openapi.py    # Exports OpenAPI spec
├── tests/
│   └── test_gateway.py      # Pytest suite
├── requirements.txt
├── Dockerfile
├── .gitignore
├── README.md
└── RAPIDAPI_LISTING.md      # RapidAPI Hub listing content
```

## OpSec-Clean

Zero references to private employers, locations, or client names. All audit logic derived from public open-source projects:
- `supabase-rls-auditor` (RLS/SECURITY DEFINER rules)
- `webhook-dlq-shield` (n8n resilience patterns)
- `mcp-isp-network-auditor` (CIDR/IPv4 analysis)

## License

MIT — Part of the NetOps Automation Global portfolio by Pablo Ian Laurino (`PabloIan92`).