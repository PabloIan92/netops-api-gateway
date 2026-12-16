# Secure Your Infrastructure with NetOps API Gateway
## For DevOps, SecOps, and NetOps Teams
NetOps API Gateway is a free, open-source solution with optional Pro tier (5,000 req/hour) for advanced security and readiness audit needs, priced at $29 for a one-time license. [Get Started Now](https://pablian.gumroad.com/l/loollg) with transparent pricing.

## Quick Start
Run NetOps API Gateway locally in under 60 seconds:
```bash
pip install -r requirements.txt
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
| License required | No | Yes ($29 one-time) |
| Rate limiting | IP-based | License-based |

### FAQ and Troubleshooting

* Q: What is the difference between Free and Pro tiers?
A: The Free tier has a limit of 15 requests per hour, while the Pro tier has a limit of 5,000 requests per hour.
* Q: How do I authenticate with the Pro tier?
A: You can authenticate using the `X-License-Key` header or the `Authorization` header with a Bearer token.
* Q: What happens if I exceed the rate limit?
A: If you exceed the rate limit, you will receive an HTTP 429 response with an `upgrade_url` to purchase a Pro license.

## FAQ

### Is NetOps API Gateway free to use?
Yes. The Free tier runs locally with no license required and allows 15 requests per hour; the Pro tier raises that limit to 5,000 requests per hour with a $29 one-time license.

### Does NetOps API Gateway send my SQL or workflow data to external servers?
No. All audits execute locally and the gateway stores zero credentials, so your SQL, workflow JSON, and CIDR plans stay on your machine.

### What can NetOps API Gateway audit?
It audits Supabase SQL migrations (including RLS policies), n8n workflow JSON, CIDR plans for overlaps, and MCP manifests for tool schema, SSRF, and injection risks.

### Where do I get a Pro license?
Buy a one-time $29 license at https://pablian.gumroad.com/l/loollg, then authenticate requests with the `X-License-Key` header or a Bearer token.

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
