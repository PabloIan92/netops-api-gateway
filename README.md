# Secure Your Infrastructure with NetOps API Gateway
## For DevOps, SecOps, and NetOps Teams
### Transparent Pricing: Free (15 req/hour) and Pro (5,000 req/hour) Tiers
[Get Started Now](https://pablian.gumroad.com/l/loollg)

NetOps API Gateway is a FastAPI microservice providing stateless security and readiness audit endpoints for Supabase SQL, n8n Workflows, CIDR Plans, and MCP Server Manifests. Built for RapidAPI Hub deployment with optional `X-RapidAPI-Proxy-Secret` guard.

## Quick Start
```bash
# Install dependencies
pip install -r requirements.txt

# Run locally (no auth required)
uvicorn app.main:app --reload
```
## Endpoints

| Method | Path | Description |
|--------|------|-------------|
| GET | `/` | Developer landing page (pricing, docs, interactive tester) |
| GET | `/health` | Health check |
| POST | `/v1/audit/supabase-sql` | Audit Supabase SQL migrations |
| POST | `/v1/audit/n8n-workflow` | Audit n8n workflow JSON |
| POST | `/v1/audit/cidr-plan` | Audit CIDR plan for overlaps |
| POST | `/v1/audit/mcp-manifest` | Audit MCP manifests, tool schemas, SSRF & injection risks |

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
### JSON Output Sample
```json
{
  "audit": {
    "results": [
      {
        "rule": "rls_enabled",
        "passed": true
      }
    ]
  }
}
```
## Trust & Privacy
NetOps API Gateway stores **zero credentials** and executes **locally**. Our open-source codebase ensures transparency and security.

## Comparison and Use Cases

| Feature | Free Tier | Pro Tier |
|---------|-----------|----------|
| Requests per hour | 15 | 5,000 |
| License required | No | Yes |
| Rate limiting | IP-based | License-based |

### FAQ and Troubleshooting

* Q: What is the difference between Free and Pro tiers?
A: The Free tier has a limit of 15 requests per hour, while the Pro tier has a limit of 5,000 requests per hour.
* Q: How do I authenticate with the Pro tier?
A: You can authenticate using the `X-License-Key` header or the `Authorization` header with a Bearer token.
* Q: What happens if I exceed the rate limit?
A: If you exceed the rate limit, you will receive an HTTP 429 response with an `upgrade_url` to purchase a Pro license.

## Docker and Testing
```bash
# Build and run Docker container
docker build -t netops-api-gateway .
docker run -p 8000:8000 netops-api-gateway

# Run tests
pytest -v
```
## Project Structure
```
netops-api-gateway/
├── app/
│   ├── __init__.py
│   ├── main.py
│   ├── monetization.py
│   └── landing.py
├── scripts/
│   └── export_openapi.py
├── tests/
│   └── test_gateway.py
├── requirements.txt
├── Dockerfile
├── .gitignore
├── README.md
└── RAPIDAPI_LISTING.md
```
## License
MIT — Part of the NetOps Automation Global portfolio by Pablo Ian Laurino (`PabloIan92`).
