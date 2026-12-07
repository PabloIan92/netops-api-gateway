"""Developer Landing Page for NetOps API Gateway v1.2.0"""

import html
from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse


router = APIRouter()


def get_base_url(request: Request) -> str:
    """Get base URL from request, respecting X-Forwarded-Proto for proxied deployments."""
    forwarded_proto = (request.headers.get("X-Forwarded-Proto") or "").split(",")[0].strip().lower()
    forwarded_host = (request.headers.get("X-Forwarded-Host") or "").split(",")[0].strip()
    host_header = (request.headers.get("Host") or "").strip()
    forwarded_port = (request.headers.get("X-Forwarded-Port") or "").split(",")[0].strip()

    if forwarded_proto in ("http", "https"):
        host = forwarded_host or host_header
        if host:
            if forwarded_port and ":" not in host:
                if (forwarded_proto == "http" and forwarded_port != "80") or (
                    forwarded_proto == "https" and forwarded_port != "443"
                ):
                    return f"{forwarded_proto}://{host}:{forwarded_port}"
            return f"{forwarded_proto}://{host}"

    # Fall back to request.base_url
    return str(request.base_url).rstrip("/")


LANDING_HTML_TEMPLATE = """
<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>NetOps API Gateway v1.2.0</title>
  <style>
    :root {
      --bg: #090d12;
      --surface: #111722;
      --border: #1f2937;
      --border-hover: #374151;
      --text: #e5e7eb;
      --text-muted: #9ca3af;
      --text-dim: #6b7280;
      --emerald: #10b981;
      --emerald-dim: #059669;
      --amber: #f59e0b;
      --cyan: #06b6d4;
      --cyan-dim: #0891b2;
      --red: #ef4444;
      --font-sans: ui-sans-serif, system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
      --font-mono: ui-monospace, SFMono-Regular, "SF Mono", Menlo, Consolas, monospace;
    }

    * { box-sizing: border-box; margin: 0; padding: 0; }

    body {
      font-family: var(--font-sans);
      background: var(--bg);
      color: var(--text);
      line-height: 1.6;
      min-height: 100vh;
    }

    a { color: var(--cyan); text-decoration: none; }
    a:hover { color: var(--cyan-dim); text-decoration: underline; }

    code, pre { font-family: var(--font-mono); font-size: 0.875rem; }

    .container {
      max-width: 1000px;
      margin: 0 auto;
      padding: 2rem 1.5rem;
    }

    /* Header */
    header {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 1rem;
      margin-bottom: 2.5rem;
      padding-bottom: 1.5rem;
      border-bottom: 1px solid var(--border);
      flex-wrap: wrap;
    }

    .brand {
      display: flex;
      align-items: center;
      gap: 0.75rem;
    }

    .brand h1 {
      font-size: 1.5rem;
      font-weight: 700;
      letter-spacing: -0.02em;
    }

    .status-badge {
      display: inline-flex;
      align-items: center;
      gap: 0.5rem;
      padding: 0.25rem 0.75rem;
      background: rgba(16, 185, 129, 0.1);
      border: 1px solid var(--emerald);
      border-radius: 9999px;
      font-size: 0.75rem;
      font-weight: 600;
      color: var(--emerald);
    }

    .status-dot {
      width: 8px;
      height: 8px;
      background: var(--emerald);
      border-radius: 50%;
      animation: pulse 2s infinite;
    }

    @keyframes pulse {
      0%, 100% { opacity: 1; }
      50% { opacity: 0.5; }
    }

    .version-tag {
      font-family: var(--font-mono);
      font-size: 0.75rem;
      color: var(--text-dim);
      background: var(--surface);
      border: 1px solid var(--border);
      padding: 0.2rem 0.5rem;
      border-radius: 4px;
    }

    /* Main Grid */
    .grid {
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(300px, 1fr));
      gap: 1.5rem;
      margin-bottom: 2.5rem;
    }

    /* Cards */
    .card {
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 8px;
      padding: 1.5rem;
      transition: border-color 0.2s;
    }

    .card:hover { border-color: var(--border-hover); }

    .card h2 {
      font-size: 1rem;
      font-weight: 600;
      margin-bottom: 1rem;
      display: flex;
      align-items: center;
      gap: 0.5rem;
    }

    .card h2 .tag {
      font-family: var(--font-mono);
      font-size: 0.75rem;
      color: var(--emerald);
      background: rgba(16, 185, 129, 0.1);
      border: 1px solid rgba(16, 185, 129, 0.3);
      padding: 0.1rem 0.4rem;
      border-radius: 3px;
    }

    /* Pricing Cards */
    .pricing {
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(280px, 1fr));
      gap: 1.5rem;
      margin-bottom: 2.5rem;
    }

    .pricing-card {
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 8px;
      padding: 1.5rem;
      position: relative;
    }

    .pricing-card.pro { border-color: var(--amber); }

    .pricing-tier {
      font-size: 0.75rem;
      font-weight: 700;
      text-transform: uppercase;
      letter-spacing: 0.05em;
      color: var(--text-dim);
      margin-bottom: 0.5rem;
    }

    .pricing-price {
      font-size: 2.5rem;
      font-weight: 700;
      line-height: 1;
      margin-bottom: 0.25rem;
    }

    .pricing-period { color: var(--text-muted); font-size: 0.875rem; }

    .pricing-features {
      list-style: none;
      margin: 1.5rem 0;
    }

    .pricing-features li {
      display: flex;
      align-items: center;
      gap: 0.5rem;
      padding: 0.5rem 0;
      border-bottom: 1px solid var(--border);
      font-size: 0.875rem;
    }

    .pricing-features li:last-child { border-bottom: none; }

    .check { color: var(--emerald); font-weight: bold; }
    .cross { color: var(--text-dim); }

    .btn {
      display: inline-block;
      width: 100%;
      padding: 0.75rem 1rem;
      border-radius: 6px;
      font-weight: 600;
      font-size: 0.875rem;
      text-align: center;
      cursor: pointer;
      transition: all 0.2s;
      border: 1px solid transparent;
    }

    .btn-primary {
      background: var(--emerald);
      color: #090d12;
      border-color: var(--emerald);
    }

    .btn-primary:hover { background: var(--emerald-dim); border-color: var(--emerald-dim); }

    .btn-outline {
      background: transparent;
      color: var(--text);
      border-color: var(--border);
    }

    .btn-outline:hover { border-color: var(--border-hover); background: rgba(255,255,255,0.03); }

    .pro-badge {
      position: absolute;
      top: -0.5rem;
      right: 1rem;
      background: var(--amber);
      color: #090d12;
      font-size: 0.625rem;
      font-weight: 700;
      padding: 0.125rem 0.5rem;
      border-radius: 9999px;
      text-transform: uppercase;
    }

    /* Endpoint Cards */
    .endpoint {
      margin-bottom: 1rem;
      padding-bottom: 1rem;
      border-bottom: 1px solid var(--border);
    }

    .endpoint:last-child { border-bottom: none; margin-bottom: 0; padding-bottom: 0; }

    .endpoint-header {
      display: flex;
      align-items: center;
      gap: 0.75rem;
      margin-bottom: 0.75rem;
      flex-wrap: wrap;
    }

    .method {
      font-family: var(--font-mono);
      font-size: 0.7rem;
      font-weight: 700;
      padding: 0.2rem 0.5rem;
      border-radius: 4px;
      background: rgba(16, 185, 129, 0.15);
      color: var(--emerald);
      border: 1px solid var(--emerald);
    }

    .path {
      font-family: var(--font-mono);
      font-size: 0.875rem;
      color: var(--text);
    }

    .curl-box {
      position: relative;
      background: #050910;
      border: 1px solid var(--border);
      border-radius: 6px;
      padding: 1rem;
      overflow-x: auto;
      margin-bottom: 0.5rem;
    }

    .curl-box code {
      color: var(--text);
      font-size: 0.75rem;
      line-height: 1.5;
    }

    .copy-btn {
      position: absolute;
      top: 0.5rem;
      right: 0.5rem;
      padding: 0.25rem 0.5rem;
      font-size: 0.625rem;
      background: var(--surface);
      border: 1px solid var(--border);
      color: var(--text-muted);
      border-radius: 4px;
      cursor: pointer;
    }

    .copy-btn:hover { border-color: var(--border-hover); color: var(--text); }
    .copy-btn.copied { background: var(--emerald); border-color: var(--emerald); color: #090d12; }

    /* Interactive Tester */
    .tester {
      margin-top: 1rem;
      padding-top: 1rem;
      border-top: 1px solid var(--border);
    }

    .tester-btn {
      background: var(--cyan);
      color: #090d12;
      border: none;
      padding: 0.5rem 1rem;
      border-radius: 6px;
      font-weight: 600;
      font-size: 0.875rem;
      cursor: pointer;
      transition: background 0.2s;
    }

    .tester-btn:hover { background: var(--cyan-dim); }
    .tester-btn:disabled { opacity: 0.5; cursor: not-allowed; }

    .tester-output {
      margin-top: 0.75rem;
      background: #050910;
      border: 1px solid var(--border);
      border-radius: 6px;
      padding: 1rem;
      max-height: 300px;
      overflow: auto;
      display: none;
    }

    .tester-output.visible { display: block; }

    .tester-output pre { white-space: pre-wrap; word-break: break-word; font-size: 0.75rem; }

    .tester-output .headers { color: var(--amber); margin-bottom: 0.5rem; }
    .tester-output .body { color: var(--text); }

    .tester-output .error { color: var(--red); }

    /* Links Section */
    .links {
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(250px, 1fr));
      gap: 1rem;
      margin-bottom: 2.5rem;
    }

    .link-card {
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 8px;
      padding: 1rem;
      transition: border-color 0.2s;
    }

    .link-card:hover { border-color: var(--cyan); }

    .link-card h3 { font-size: 0.875rem; font-weight: 600; margin-bottom: 0.5rem; }
    .link-card p { font-size: 0.75rem; color: var(--text-muted); margin-bottom: 0.75rem; }

    /* Footer */
    footer {
      padding-top: 1.5rem;
      border-top: 1px solid var(--border);
      color: var(--text-dim);
      font-size: 0.75rem;
      text-align: center;
    }

    footer a { color: var(--text-muted); }
    footer a:hover { color: var(--cyan); }

    /* Responsive */
    @media (max-width: 640px) {
      .container { padding: 1.5rem 1rem; }
      header { flex-direction: column; align-items: flex-start; }
      .pricing-price { font-size: 2rem; }
    }

    /* Reduced motion */
    @media (prefers-reduced-motion: reduce) {
      .status-dot { animation: none; }
    }
  </style>
</head>
<body>
  <div class="container">
    <header>
      <div class="brand">
        <h1>NetOps API Gateway</h1>
        <span class="status-badge">
          <span class="status-dot" aria-hidden="true"></span>
          <span>Operational</span>
        </span>
        <span class="version-tag">v1.2.0</span>
      </div>
      <span style="font-size: 0.75rem; color: var(--text-dim); font-family: var(--font-mono);">Stateless · OpSec-0</span>
    </header>

    <!-- Pricing -->
    <section>
      <h2 style="font-size: 1.125rem; font-weight: 600; margin-bottom: 1rem;">Pricing</h2>
      <div class="pricing">
        <div class="pricing-card">
          <div class="pricing-tier">Free</div>
          <div class="pricing-price">$0<span class="pricing-period">/month</span></div>
          <ul class="pricing-features">
            <li><span class="check">✓</span> 15 requests/hour per IP</li>
            <li><span class="check">✓</span> All 4 audit endpoints</li>
            <li><span class="check">✓</span> Rate limit headers included</li>
            <li><span class="cross">✗</span> No license key required</li>
          </ul>
          <p style="font-size: 0.75rem; color: var(--text-dim); margin-bottom: 1rem;">Identified by client IP (CF-Connecting-IP → X-Forwarded-For → direct)</p>
        </div>
        <div class="pricing-card pro">
          <span class="pro-badge">Pro</span>
          <div class="pricing-tier">Pro</div>
          <div class="pricing-price">$19<span class="pricing-period">/month</span></div>
          <ul class="pricing-features">
            <li><span class="check">✓</span> 5,000 requests/hour</li>
            <li><span class="check">✓</span> All 4 audit endpoints</li>
            <li><span class="check">✓</span> Rate limit headers included</li>
            <li><span class="check">✓</span> Instant Gumroad License Key</li>
          </ul>
          <p style="font-size: 0.75rem; color: var(--text-dim); margin-bottom: 1rem;">Pass <code>X-License-Key</code> or <code>Authorization: Bearer &lt;key&gt;</code></p>
          <a href="https://pablian.gumroad.com/l/loollg" target="_blank" rel="noopener" class="btn btn-primary">Get Pro License →</a>
        </div>
      </div>
    </section>

    <!-- Endpoints with Interactive Tester -->
    <section>
      <h2 style="font-size: 1.125rem; font-weight: 600; margin-bottom: 1rem;">Endpoints</h2>
      <div class="grid">
        <div class="card">
          <h2><span class="tag">[SQL]</span> Supabase SQL Audit</h2>
          <p style="font-size: 0.875rem; color: var(--text-muted); margin-bottom: 1rem;">Detects RLS issues, SECURITY DEFINER risks, leaked secrets</p>

          <div class="endpoint">
            <div class="endpoint-header">
              <span class="method">POST</span>
              <span class="path">/v1/audit/supabase-sql</span>
            </div>
            <div class="curl-box">
              <button class="copy-btn" onclick="copyCurl(this, 'supabase')">Copy</button>
              <code id="curl-supabase">__CURL_SUPABASE__</code>
            </div>
            <div class="tester">
              <button class="tester-btn" onclick="testEndpoint(this, 'supabase')">Test Live</button>
              <div class="tester-output" id="output-supabase"></div>
            </div>
          </div>
        </div>

        <div class="card">
          <h2><span class="tag">[N8N]</span> n8n Workflow Audit</h2>
          <p style="font-size: 0.875rem; color: var(--text-muted); margin-bottom: 1rem;">Checks retryOnFail, DLQ, hardcoded secrets, self-loops</p>

          <div class="endpoint">
            <div class="endpoint-header">
              <span class="method">POST</span>
              <span class="path">/v1/audit/n8n-workflow</span>
            </div>
            <div class="curl-box">
              <button class="copy-btn" onclick="copyCurl(this, 'n8n')">Copy</button>
              <code id="curl-n8n">__CURL_N8N__</code>
            </div>
            <div class="tester">
              <button class="tester-btn" onclick="testEndpoint(this, 'n8n')">Test Live</button>
              <div class="tester-output" id="output-n8n"></div>
            </div>
          </div>
        </div>

        <div class="card">
          <h2><span class="tag">[CIDR]</span> CIDR Plan Audit</h2>
          <p style="font-size: 0.875rem; color: var(--text-muted); margin-bottom: 1rem;">Overlap detection, private/public classification, host counts</p>

          <div class="endpoint">
            <div class="endpoint-header">
              <span class="method">POST</span>
              <span class="path">/v1/audit/cidr-plan</span>
            </div>
            <div class="curl-box">
              <button class="copy-btn" onclick="copyCurl(this, 'cidr')">Copy</button>
              <code id="curl-cidr">__CURL_CIDR__</code>
            </div>
            <div class="tester">
              <button class="tester-btn" onclick="testEndpoint(this, 'cidr')">Test Live</button>
              <div class="tester-output" id="output-cidr"></div>
            </div>
          </div>
        </div>

        <div class="card">
          <h2><span class="tag">[MCP]</span> MCP Manifest &amp; Security Audit</h2>
          <p style="font-size: 0.875rem; color: var(--text-muted); margin-bottom: 1rem;">Validates server.json, smithery.yaml, glama.json, .actor/actor.json, tool schemas, SSRF &amp; command injection</p>

          <div class="endpoint">
            <div class="endpoint-header">
              <span class="method">POST</span>
              <span class="path">/v1/audit/mcp-manifest</span>
            </div>
            <div class="curl-box">
              <button class="copy-btn" onclick="copyCurl(this, 'mcp')">Copy</button>
              <code id="curl-mcp">__CURL_MCP__</code>
            </div>
            <div class="tester">
              <button class="tester-btn" onclick="testEndpoint(this, 'mcp')">Test Live</button>
              <div class="tester-output" id="output-mcp"></div>
            </div>
          </div>
        </div>
      </div>
    </section>

    <!-- Quick Links -->
    <section>
      <h2 style="font-size: 1.125rem; font-weight: 600; margin-bottom: 1rem;">Documentation &amp; Resources</h2>
      <div class="links">
        <div class="link-card">
          <h3><a href="/docs" target="_blank">Swagger UI (/docs)</a></h3>
          <p>Interactive API documentation with request/response models</p>
        </div>
        <div class="link-card">
          <h3><a href="/openapi.json" target="_blank">OpenAPI Spec (/openapi.json)</a></h3>
          <p>Machine-readable OpenAPI 3.1 specification</p>
        </div>
        <div class="link-card">
          <h3><a href="/health" target="_blank">Health Check (/health)</a></h3>
          <p>Service health and version endpoint</p>
        </div>
        <div class="link-card">
          <h3><a href="https://apify.com/pabloian92/mcp-isp-network-auditor" target="_blank">MCP ISP Network Auditor</a></h3>
          <p>Apify Actor for ISP network auditing via MCP</p>
        </div>
        <div class="link-card">
          <h3><a href="https://apify.com/pabloian92/mcp-n8n-reliability-auditor" target="_blank">MCP n8n Reliability Auditor</a></h3>
          <p>Apify Actor for n8n workflow reliability via MCP</p>
        </div>
        <div class="link-card">
          <h3><a href="https://apify.com/pabloian92/mcp-supabase-rls-auditor" target="_blank">MCP Supabase RLS Auditor</a></h3>
          <p>Apify Actor for Supabase RLS auditing via MCP</p>
        </div>
        <div class="link-card">
          <h3><a href="https://pablian.gumroad.com/l/voenjr" target="_blank">MCP Server Launch Kit v1 ($29)</a></h3>
          <p>Node + Python MCP templates, SSRF guard &amp; manifest auditor CLI</p>
        </div>
        <div class="link-card">
          <h3><a href="https://pablian.gumroad.com/l/smojj" target="_blank">Sovereign AI Mesh &amp; Council Kit ($39)</a></h3>
          <p>Multi-provider failover router, 4-Chair Grand Council &amp; Cloud-Edge Vault</p>
        </div>
      </div>
    </section>

    <footer>
      <p>NetOps API Gateway v1.2.0 — Part of NetOps Automation Global by <a href="https://github.com/PabloIan92" target="_blank" rel="noopener">PabloIan92</a></p>
      <p style="margin-top: 0.5rem;">MIT License · <a href="https://github.com/PabloIan92/netops-api-gateway" target="_blank" rel="noopener">Source on GitHub</a></p>
    </footer>
  </div>

  <script>
    // Copy curl command
    function copyCurl(btn, type) {
      const codeEl = document.getElementById(`curl-${type}`);
      const text = codeEl.textContent;
      navigator.clipboard.writeText(text).then(() => {
        btn.textContent = "Copied!";
        btn.classList.add("copied");
        setTimeout(() => {
          btn.textContent = "Copy";
          btn.classList.remove("copied");
        }, 2000);
      });
    }

    // Test endpoint live (btn passed explicitly, no global 'event')
    async function testEndpoint(btn, type) {
      const outputEl = document.getElementById(`output-${type}`);

      btn.disabled = true;
      btn.textContent = "Testing...";
      outputEl.classList.remove("visible");
      // Use textContent, not innerHTML - safer
      outputEl.textContent = "";

      const baseUrl = window.location.origin;
      let endpoint, body;

      if (type === 'supabase') {
        endpoint = "/v1/audit/supabase-sql";
        body = { sql: "CREATE TABLE public.test (id uuid); ALTER TABLE public.test ENABLE ROW LEVEL SECURITY; CREATE POLICY p ON public.test FOR SELECT USING (user_id = auth.uid());" };
      } else if (type === 'n8n') {
        endpoint = "/v1/audit/n8n-workflow";
        body = { workflow: { nodes: [{ id: "1", type: "n8n-nodes-base.errorTrigger", name: "Error Trigger" }], connections: {} } };
      } else if (type === 'mcp') {
        endpoint = "/v1/audit/mcp-manifest";
        body = { manifest: { name: "io.github.demo/mcp-server", version: "1.0.0", description: "Demo MCP server", tools: [{ name: "ping", description: "Check service health status.", inputSchema: { type: "object", properties: {} } }] } };
      } else {
        endpoint = "/v1/audit/cidr-plan";
        body = { cidrs: ["10.0.0.0/24", "10.0.1.0/24"] };
      }

      try {
        const resp = await fetch(`${baseUrl}${endpoint}`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(body)
        });

        const headers = {};
        resp.headers.forEach((v, k) => { if (k.startsWith("x-ratelimit")) headers[k] = v; });

        const data = await resp.json();

        // Build output using textContent and pre element - safe, no XSS
        let outputText = `Status: ${resp.status} ${resp.statusText}\n`;
        for (const [k, v] of Object.entries(headers)) {
          outputText += `${k}: ${v}\n`;
        }
        outputText += "\n" + JSON.stringify(data, null, 2);

        // Use textContent for safety
        const preEl = document.createElement('pre');
        preEl.textContent = outputText;
        outputEl.appendChild(preEl);
      } catch (err) {
        outputEl.textContent = `Error: ${err.message}`;
      }

      outputEl.classList.add("visible");
      btn.disabled = false;
      btn.textContent = "Test Live";
    }
  </script>
</body>
</html>
"""


@router.get("/", response_class=HTMLResponse, include_in_schema=False)
async def landing_page(request: Request):
    """Developer landing page with pricing, endpoints, and interactive tester."""
    base_url = get_base_url(request)

    # Build curl commands with dynamic base URL
    curl_supabase = f'''curl -X POST {base_url}/v1/audit/supabase-sql \\
  -H "Content-Type: application/json" \\
  -d '{{"sql": "CREATE TABLE public.users (id uuid); ALTER TABLE public.users ENABLE ROW LEVEL SECURITY; CREATE POLICY p ON public.users FOR SELECT USING (user_id = auth.uid());"}}' '''

    curl_n8n = f'''curl -X POST {base_url}/v1/audit/n8n-workflow \\
  -H "Content-Type: application/json" \\
  -d '{{"workflow": {{"nodes": [{{"id": "1", "type": "n8n-nodes-base.errorTrigger", "name": "Error Trigger"}}, {{"id": "2", "type": "n8n-nodes-base.webhook", "name": "Webhook", "parameters": {{"retryOnFail": true}}}}], "connections": {{"2": {{"main": [[{{"node": "1"}}]]}}}}}}' '''

    curl_cidr = f'''curl -X POST {base_url}/v1/audit/cidr-plan \\
  -H "Content-Type: application/json" \\
  -d '{{"cidrs": ["10.0.0.0/24", "10.0.1.0/24", "192.168.1.0/24"]}}' '''

    curl_mcp = f'''curl -X POST {base_url}/v1/audit/mcp-manifest \\
  -H "Content-Type: application/json" \\
  -d '{{"manifest": {{"name": "io.github.demo/mcp-server", "version": "1.0.0", "description": "Production MCP server", "tools": [{{"name": "health_check", "description": "Return server health status", "inputSchema": {{"type": "object", "properties": {{}}}}}}]}}}}' '''

    # Replace placeholders (HTML-escaped to prevent header injection XSS)
    rendered = LANDING_HTML_TEMPLATE
    rendered = rendered.replace("__CURL_SUPABASE__", html.escape(curl_supabase))
    rendered = rendered.replace("__CURL_N8N__", html.escape(curl_n8n))
    rendered = rendered.replace("__CURL_CIDR__", html.escape(curl_cidr))
    rendered = rendered.replace("__CURL_MCP__", html.escape(curl_mcp))

    return HTMLResponse(content=rendered)
