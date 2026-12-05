"""Test suite for NetOps API Gateway v1.1.0"""

import os
import pytest
from unittest.mock import patch, MagicMock, AsyncMock
from fastapi.testclient import TestClient

# Set test env before importing app
os.environ["RAPIDAPI_PROXY_SECRET"] = "test-secret-123"
os.environ["NETOPS_CACHE_DB"] = ":memory:"


@pytest.fixture(autouse=True)
def reset_global_state(monkeypatch):
    """Reset all global state before and after each test."""
    # Set test environment
    monkeypatch.setenv("NETOPS_CACHE_DB", ":memory:")
    monkeypatch.delenv("NETOPS_PRO_KEYS", raising=False)
    monkeypatch.setenv("RAPIDAPI_PROXY_SECRET", "test-secret-123")

    # Force fresh imports
    import importlib
    
    # Always start from a clean slate by reimporting
    import app.monetization
    importlib.reload(app.monetization)
    
    # Reset state from monetization module
    from app.monetization import reset_state
    reset_state()

    import app.landing
    importlib.reload(app.landing)
    
    import app.main
    importlib.reload(app.main)

    yield

    # Cleanup after test
    reset_state()


def get_client():
    """Get a fresh TestClient with reloaded modules."""
    import importlib
    import app.monetization
    importlib.reload(app.monetization)
    from app.monetization import reset_state
    reset_state()
    import app.main
    importlib.reload(app.main)
    from app.main import app
    return TestClient(app)


# --- Health Check ---

def test_health():
    client = get_client()
    resp = client.get("/health")
    assert resp.status_code == 200
    data = resp.json()
    assert data["ok"] is True
    assert data["service"] == "netops-api-gateway"
    assert data["version"] == "1.1.0"


# --- Landing Page Tests ---

def test_landing_page():
    """Test GET / landing page returns expected content."""
    client = get_client()
    resp = client.get("/")
    assert resp.status_code == 200
    assert "text/html" in resp.headers["content-type"]

    content = resp.text
    # Check Pro price is $19
    assert '$19' in content
    # Check /docs link
    assert '/docs' in content
    # Check Gumroad URL
    assert 'pablian.gumroad.com/l/dtczmd' in content
    # Check all 3 Apify Actor URLs
    assert 'mcp-isp-network-auditor' in content
    assert 'mcp-n8n-reliability-auditor' in content
    assert 'mcp-supabase-rls-auditor' in content
    # Check all 3 endpoint paths
    assert '/v1/audit/supabase-sql' in content
    assert '/v1/audit/n8n-workflow' in content
    assert '/v1/audit/cidr-plan' in content
    # Check no emojis in headings, but proper tags like [SQL], [N8N], [CIDR]
    assert '[SQL]' in content or '[N8N]' in content or '[CIDR]' in content


# --- Supabase SQL Audit ---

def test_supabase_sql_healthy():
    client = get_client()
    sql = """
    CREATE TABLE public.users (id uuid);
    ALTER TABLE public.users ENABLE ROW LEVEL SECURITY;
    CREATE POLICY user_read ON public.users FOR SELECT TO authenticated USING (user_id = auth.uid());
    """
    resp = client.post("/v1/audit/supabase-sql", json={"sql": sql}, headers={"X-RapidAPI-Proxy-Secret": "test-secret-123"})
    assert resp.status_code == 200
    data = resp.json()
    assert data["score"] == 100
    assert len(data["findings"]) == 0
    # Check rate limit headers present
    assert "X-RateLimit-Tier" in resp.headers
    assert "X-RateLimit-Limit" in resp.headers
    assert "X-RateLimit-Remaining" in resp.headers
    assert "X-RateLimit-Reset" in resp.headers
    assert resp.headers["X-RateLimit-Tier"] == "free"


def test_supabase_sql_rls_disabled():
    client = get_client()
    sql = "CREATE TABLE public.posts (id uuid, title text);"
    resp = client.post("/v1/audit/supabase-sql", json={"sql": sql}, headers={"X-RapidAPI-Proxy-Secret": "test-secret-123"})
    assert resp.status_code == 200
    data = resp.json()
    assert data["score"] < 100
    findings = [f for f in data["findings"] if f["code"] == "RLS-001"]
    assert len(findings) == 1
    assert findings[0]["severity"] == "CRITICAL"


def test_supabase_sql_policy_using_true():
    client = get_client()
    sql = """
    CREATE TABLE public.data (id uuid);
    ALTER TABLE public.data ENABLE ROW LEVEL SECURITY;
    CREATE POLICY p ON public.data FOR SELECT USING (true);
    """
    resp = client.post("/v1/audit/supabase-sql", json={"sql": sql}, headers={"X-RapidAPI-Proxy-Secret": "test-secret-123"})
    assert resp.status_code == 200
    data = resp.json()
    findings = [f for f in data["findings"] if f["code"] == "RLS-002" and "USING" in f["message"]]
    assert len(findings) == 1
    assert findings[0]["severity"] == "HIGH"


def test_supabase_sql_policy_with_check_true():
    client = get_client()
    sql = """
    CREATE TABLE public.data (id uuid);
    ALTER TABLE public.data ENABLE ROW LEVEL SECURITY;
    CREATE POLICY p ON public.data FOR INSERT WITH CHECK (true);
    """
    resp = client.post("/v1/audit/supabase-sql", json={"sql": sql}, headers={"X-RapidAPI-Proxy-Secret": "test-secret-123"})
    assert resp.status_code == 200
    data = resp.json()
    findings = [f for f in data["findings"] if f["code"] == "RLS-002" and "WITH CHECK" in f["message"]]
    assert len(findings) == 1
    assert findings[0]["severity"] == "HIGH"


def test_supabase_sql_security_definer_no_search_path():
    client = get_client()
    sql = """
    CREATE FUNCTION public.get_data() RETURNS SETOF public.data
    LANGUAGE sql SECURITY DEFINER
    AS $$ SELECT * FROM public.data; $$;
    """
    resp = client.post("/v1/audit/supabase-sql", json={"sql": sql}, headers={"X-RapidAPI-Proxy-Secret": "test-secret-123"})
    assert resp.status_code == 200
    data = resp.json()
    findings = [f for f in data["findings"] if f["code"] == "RPC-001"]
    assert len(findings) == 1
    assert findings[0]["severity"] == "HIGH"


def test_supabase_sql_security_definer_with_search_path():
    client = get_client()
    sql = """
    CREATE FUNCTION public.get_data() RETURNS SETOF public.data
    LANGUAGE sql SECURITY DEFINER
    SET search_path = public, pg_temp
    AS $$ SELECT * FROM public.data; $$;
    """
    resp = client.post("/v1/audit/supabase-sql", json={"sql": sql}, headers={"X-RapidAPI-Proxy-Secret": "test-secret-123"})
    assert resp.status_code == 200
    data = resp.json()
    findings = [f for f in data["findings"] if f["code"] == "RPC-001"]
    assert len(findings) == 0


def test_supabase_sql_leaked_service_role():
    client = get_client()
    sql = "SELECT * FROM auth.users WHERE role = 'service_role'; -- service_role_key = 'eyJhbGci...'"
    resp = client.post("/v1/audit/supabase-sql", json={"sql": sql}, headers={"X-RapidAPI-Proxy-Secret": "test-secret-123"})
    assert resp.status_code == 200
    data = resp.json()
    findings = [f for f in data["findings"] if f["code"] == "SEC-001"]
    assert len(findings) >= 1
    assert findings[0]["severity"] == "CRITICAL"


def test_supabase_sql_leaked_jwt():
    client = get_client()
    sql = "CREATE EXTENSION IF NOT EXISTS pgcrypto; -- jwt_secret = 'supersecret'"
    resp = client.post("/v1/audit/supabase-sql", json={"sql": sql}, headers={"X-RapidAPI-Proxy-Secret": "test-secret-123"})
    assert resp.status_code == 200
    data = resp.json()
    findings = [f for f in data["findings"] if f["code"] == "SEC-001" and "JWT" in f["message"]]
    assert len(findings) >= 1


def test_supabase_sql_leaked_api_key():
    client = get_client()
    fake_key = "_".join(["sk", "live", "abcdefghijklmnopqrstuvwxyz123456"])
    sql = f"SET api_key = '{fake_key}';"
    resp = client.post("/v1/audit/supabase-sql", json={"sql": sql}, headers={"X-RapidAPI-Proxy-Secret": "test-secret-123"})
    assert resp.status_code == 200
    data = resp.json()
    findings = [f for f in data["findings"] if f["code"] == "SEC-001"]
    assert len(findings) >= 1


# --- n8n Workflow Audit ---

def test_n8n_workflow_healthy():
    client = get_client()
    workflow = {
        "nodes": [
            {"id": "1", "type": "n8n-nodes-base.errorTrigger", "name": "Error Trigger"},
            {"id": "2", "type": "n8n-nodes-base.webhook", "name": "Webhook", "parameters": {"retryOnFail": True}},
        ],
        "connections": {
            "2": {"main": [[{"node": "1"}]]}
        }
    }
    resp = client.post("/v1/audit/n8n-workflow", json={"workflow": workflow}, headers={"X-RapidAPI-Proxy-Secret": "test-secret-123"})
    assert resp.status_code == 200
    data = resp.json()
    assert data["score"] == 100


def test_n8n_workflow_missing_error_trigger():
    client = get_client()
    workflow = {"nodes": [{"id": "1", "type": "n8n-nodes-base.webhook", "name": "Webhook"}], "connections": {}}
    resp = client.post("/v1/audit/n8n-workflow", json={"workflow": workflow}, headers={"X-RapidAPI-Proxy-Secret": "test-secret-123"})
    assert resp.status_code == 200
    data = resp.json()
    findings = [f for f in data["findings"] if f["code"] == "N8N-001"]
    assert len(findings) == 1
    assert findings[0]["severity"] == "HIGH"


def test_n8n_workflow_missing_retry_on_fail():
    client = get_client()
    workflow = {"nodes": [{"id": "1", "type": "n8n-nodes-base.httpRequest", "name": "HTTP Request"}], "connections": {}}
    resp = client.post("/v1/audit/n8n-workflow", json={"workflow": workflow}, headers={"X-RapidAPI-Proxy-Secret": "test-secret-123"})
    assert resp.status_code == 200
    data = resp.json()
    findings = [f for f in data["findings"] if f["code"] == "N8N-002"]
    assert len(findings) == 1
    assert findings[0]["severity"] == "MEDIUM"


def test_n8n_workflow_webhook_no_dlq():
    client = get_client()
    workflow = {
        "nodes": [
            {"id": "1", "type": "n8n-nodes-base.webhook", "name": "Webhook"},
            {"id": "2", "type": "n8n-nodes-base.httpRequest", "name": "Process"}
        ],
        "connections": {"1": {"main": [[{"node": "2"}]]}}
    }
    resp = client.post("/v1/audit/n8n-workflow", json={"workflow": workflow}, headers={"X-RapidAPI-Proxy-Secret": "test-secret-123"})
    assert resp.status_code == 200
    data = resp.json()
    findings = [f for f in data["findings"] if f["code"] == "N8N-003"]
    assert len(findings) == 1
    assert findings[0]["severity"] == "HIGH"


def test_n8n_workflow_hardcoded_secret():
    client = get_client()
    fake_token = "_".join(["sk", "live", "1234567890abcdef"])
    workflow = {
        "nodes": [{"id": "1", "type": "n8n-nodes-base.httpRequest", "name": "API Call", "parameters": {"url": "https://api.example.com", "options": {"headers": {"Authorization": f"Bearer {fake_token}"}}}}],
        "connections": {}
    }
    resp = client.post("/v1/audit/n8n-workflow", json={"workflow": workflow}, headers={"X-RapidAPI-Proxy-Secret": "test-secret-123"})
    assert resp.status_code == 200
    data = resp.json()
    findings = [f for f in data["findings"] if f["code"] == "N8N-004"]
    assert len(findings) == 1
    assert findings[0]["severity"] == "CRITICAL"


def test_n8n_workflow_self_loop():
    client = get_client()
    workflow = {
        "nodes": [{"id": "1", "type": "n8n-nodes-base.function", "name": "Loop"}],
        "connections": {"1": {"main": [[{"node": "1"}]]}}
    }
    resp = client.post("/v1/audit/n8n-workflow", json={"workflow": workflow}, headers={"X-RapidAPI-Proxy-Secret": "test-secret-123"})
    assert resp.status_code == 200
    data = resp.json()
    findings = [f for f in data["findings"] if f["code"] == "N8N-005"]
    assert len(findings) == 1
    assert findings[0]["severity"] == "HIGH"


# --- CIDR Plan Audit ---

def test_cidr_plan_valid():
    client = get_client()
    cidrs = ["10.0.0.0/24", "10.0.1.0/24", "192.168.1.0/24"]
    resp = client.post("/v1/audit/cidr-plan", json={"cidrs": cidrs}, headers={"X-RapidAPI-Proxy-Secret": "test-secret-123"})
    assert resp.status_code == 200
    data = resp.json()
    assert data["score"] == 100
    info_findings = [f for f in data["findings"] if f["code"] == "CIDR-003"]
    assert len(info_findings) == 3


def test_cidr_plan_overlap():
    client = get_client()
    cidrs = ["10.0.0.0/24", "10.0.0.128/25"]
    resp = client.post("/v1/audit/cidr-plan", json={"cidrs": cidrs}, headers={"X-RapidAPI-Proxy-Secret": "test-secret-123"})
    assert resp.status_code == 200
    data = resp.json()
    assert data["score"] < 100
    findings = [f for f in data["findings"] if f["code"] == "CIDR-002"]
    assert len(findings) == 1
    assert findings[0]["severity"] == "HIGH"
    assert "Overlapping" in findings[0]["message"]


def test_cidr_plan_invalid():
    client = get_client()
    cidrs = ["10.0.0.0/24", "not-a-cidr"]
    resp = client.post("/v1/audit/cidr-plan", json={"cidrs": cidrs}, headers={"X-RapidAPI-Proxy-Secret": "test-secret-123"})
    assert resp.status_code == 200
    data = resp.json()
    assert data["score"] < 100
    findings = [f for f in data["findings"] if f["code"] == "CIDR-001"]
    assert len(findings) == 1
    assert findings[0]["severity"] == "CRITICAL"


def test_cidr_plan_ipv6():
    client = get_client()
    # Non-overlapping IPv6 CIDRs
    cidrs = ["2001:db8::/32", "2001:db9::/32"]
    resp = client.post("/v1/audit/cidr-plan", json={"cidrs": cidrs}, headers={"X-RapidAPI-Proxy-Secret": "test-secret-123"})
    assert resp.status_code == 200
    data = resp.json()
    assert data["score"] == 100
    info_findings = [f for f in data["findings"] if f["code"] == "CIDR-003"]
    assert len(info_findings) == 2
    for f in info_findings:
        assert "Public" in f["message"] or "Private" in f["message"]


def test_cidr_plan_private_public_classification():
    client = get_client()
    cidrs = ["10.0.0.0/8", "8.8.8.0/24"]
    resp = client.post("/v1/audit/cidr-plan", json={"cidrs": cidrs}, headers={"X-RapidAPI-Proxy-Secret": "test-secret-123"})
    assert resp.status_code == 200
    data = resp.json()
    info_findings = [f for f in data["findings"] if f["code"] == "CIDR-003"]
    messages = " ".join(f["message"] for f in info_findings)
    assert "Private" in messages
    assert "Public" in messages


# --- RapidAPI Secret Guard ---

def test_rapidapi_secret_required_when_set():
    client = get_client()
    # Secret is set via env, so header required
    resp = client.post("/v1/audit/supabase-sql", json={"sql": "SELECT 1;"})
    assert resp.status_code == 401
    assert "Invalid or missing" in resp.json()["detail"]


def test_rapidapi_secret_invalid():
    client = get_client()
    resp = client.post("/v1/audit/supabase-sql", json={"sql": "SELECT 1;"}, headers={"X-RapidAPI-Proxy-Secret": "wrong"})
    assert resp.status_code == 401


def test_rapidapi_secret_valid():
    client = get_client()
    resp = client.post("/v1/audit/supabase-sql", json={"sql": "SELECT 1;"}, headers={"X-RapidAPI-Proxy-Secret": "test-secret-123"})
    assert resp.status_code == 200


def test_health_no_secret_required():
    client = get_client()
    # Health endpoint should not require secret even when set
    resp = client.get("/health")
    assert resp.status_code == 200


def test_rapidapi_secret_unset_allows_all(monkeypatch):
    # Temporarily unset the secret
    monkeypatch.delenv("RAPIDAPI_PROXY_SECRET", raising=False)
    monkeypatch.setenv("NETOPS_CACHE_DB", ":memory:")
    # Need to reimport app to pick up new env
    from importlib import reload
    import app.main
    import app.monetization
    reload(app.monetization)
    reload(app.main)
    from app.main import app as app_no_secret
    test_client = TestClient(app_no_secret)

    resp = test_client.post("/v1/audit/supabase-sql", json={"sql": "SELECT 1;"})
    assert resp.status_code == 200


# --- Rate Limiting Tests ---

def test_free_tier_rate_limit_headers_on_success():
    """Test that successful free-tier responses have correct rate limit headers."""
    client = get_client()
    resp = client.post("/v1/audit/supabase-sql", json={"sql": "SELECT 1;"}, headers={"X-RapidAPI-Proxy-Secret": "test-secret-123"})
    assert resp.status_code == 200
    assert resp.headers["X-RateLimit-Tier"] == "free"
    assert resp.headers["X-RateLimit-Limit"] == "15"
    remaining = int(resp.headers["X-RateLimit-Remaining"])
    assert remaining <= 14  # Was 15, now decremented


def test_free_tier_rate_limit_429():
    """Test free tier 429 after exceeding 15 requests/hour.

    IMPORTANT: Middleware short-circuits 429 BEFORE calling the endpoint,
    so we verify proper short-circuit behavior.
    """
    client = get_client()
    headers = {"X-RapidAPI-Proxy-Secret": "test-secret-123"}

    # Make 15 successful requests (free tier limit)
    for i in range(15):
        resp = client.post("/v1/audit/supabase-sql", json={"sql": "SELECT 1;"}, headers=headers)
        assert resp.status_code == 200

    # 16th request should be 429
    resp = client.post("/v1/audit/supabase-sql", json={"sql": "SELECT 1;"}, headers=headers)
    assert resp.status_code == 429

    data = resp.json()
    # Check dynamic message includes tier and limit
    assert "Free" in data["detail"] or "free" in data["detail"].lower()
    assert "15" in data["detail"]
    # Check upgrade_url is present
    assert data["upgrade_url"] == "https://pablian.gumroad.com/l/dtczmd"
    # Check helpful message
    assert "X-License-Key" in data["message"] or "Authorization" in data["message"]

    # Check 429 response headers
    assert resp.headers["X-RateLimit-Tier"] == "free"
    assert resp.headers["X-RateLimit-Limit"] == "15"
    assert resp.headers["X-RateLimit-Remaining"] == "0"


def test_separate_ip_quotas_via_cf_connecting_ip():
    """Test that CF-Connecting-IP header provides separate rate limit quotas."""
    client = get_client()
    headers_ip1 = {
        "X-RapidAPI-Proxy-Secret": "test-secret-123",
        "CF-Connecting-IP": "192.168.1.100"
    }
    headers_ip2 = {
        "X-RapidAPI-Proxy-Secret": "test-secret-123",
        "CF-Connecting-IP": "10.0.0.50"
    }

    # Consume IP1's quota
    for i in range(15):
        resp = client.post("/v1/audit/supabase-sql", json={"sql": "SELECT 1;"}, headers=headers_ip1)
        assert resp.status_code == 200

    # IP1 should be rate limited
    resp = client.post("/v1/audit/supabase-sql", json={"sql": "SELECT 1;"}, headers=headers_ip1)
    assert resp.status_code == 429

    # But IP2 should still have quota
    resp = client.post("/v1/audit/supabase-sql", json={"sql": "SELECT 1;"}, headers=headers_ip2)
    assert resp.status_code == 200


# --- Pro Tier Tests (NETOPS_PRO_KEYS) ---

def test_pro_tier_via_env_keys_x_license_header(monkeypatch):
    """Test Pro tier via NETOPS_PRO_KEYS and X-License-Key header."""
    monkeypatch.setenv("NETOPS_PRO_KEYS", "test-pro-key-123,another-pro-key-456")
    monkeypatch.setenv("NETOPS_CACHE_DB", ":memory:")
    monkeypatch.setenv("RAPIDAPI_PROXY_SECRET", "test-secret-123")

    # Force reimport with new env
    from importlib import reload
    import app.monetization
    reload(app.monetization)
    import app.main
    reload(app.main)
    from app.main import app
    client = TestClient(app)

    headers = {
        "X-RapidAPI-Proxy-Secret": "test-secret-123",
        "X-License-Key": "test-pro-key-123"
    }

    resp = client.post("/v1/audit/supabase-sql", json={"sql": "SELECT 1;"}, headers=headers)
    assert resp.status_code == 200
    assert resp.headers["X-RateLimit-Tier"] == "pro"
    assert resp.headers["X-RateLimit-Limit"] == "5000"


def test_pro_tier_via_env_keys_authorization_bearer(monkeypatch):
    """Test Pro tier via NETOPS_PRO_KEYS and Authorization: Bearer header."""
    monkeypatch.setenv("NETOPS_PRO_KEYS", "bearer-test-key-789")
    monkeypatch.setenv("NETOPS_CACHE_DB", ":memory:")
    monkeypatch.setenv("RAPIDAPI_PROXY_SECRET", "test-secret-123")

    from importlib import reload
    import app.monetization
    reload(app.monetization)
    import app.main
    reload(app.main)
    from app.main import app
    client = TestClient(app)

    headers = {
        "X-RapidAPI-Proxy-Secret": "test-secret-123",
        "Authorization": "Bearer bearer-test-key-789"
    }

    resp = client.post("/v1/audit/supabase-sql", json={"sql": "SELECT 1;"}, headers=headers)
    assert resp.status_code == 200
    assert resp.headers["X-RateLimit-Tier"] == "pro"
    assert resp.headers["X-RateLimit-Limit"] == "5000"


def test_pro_tier_authorization_case_insensitive_bearer(monkeypatch):
    """Test Authorization header with case-insensitive 'bearer ' prefix."""
    monkeypatch.setenv("NETOPS_PRO_KEYS", "case-insensitive-key")
    monkeypatch.setenv("NETOPS_CACHE_DB", ":memory:")
    monkeypatch.setenv("RAPIDAPI_PROXY_SECRET", "test-secret-123")

    from importlib import reload
    import app.monetization
    reload(app.monetization)
    import app.main
    reload(app.main)
    from app.main import app
    client = TestClient(app)

    # Test lowercase 'bearer '
    headers_lower = {
        "X-RapidAPI-Proxy-Secret": "test-secret-123",
        "Authorization": "bearer case-insensitive-key"
    }
    resp = client.post("/v1/audit/supabase-sql", json={"sql": "SELECT 1;"}, headers=headers_lower)
    assert resp.status_code == 200
    assert resp.headers["X-RateLimit-Tier"] == "pro"


def test_pro_tier_allows_more_than_15_requests(monkeypatch):
    """Test Pro tier allows more than 15 requests (free tier limit)."""
    monkeypatch.setenv("NETOPS_PRO_KEYS", "high-limit-key")
    monkeypatch.setenv("NETOPS_CACHE_DB", ":memory:")
    monkeypatch.setenv("RAPIDAPI_PROXY_SECRET", "test-secret-123")

    from importlib import reload
    import app.monetization
    reload(app.monetization)
    import app.main
    reload(app.main)
    from app.main import app
    client = TestClient(app)

    headers = {
        "X-RapidAPI-Proxy-Secret": "test-secret-123",
        "X-License-Key": "high-limit-key"
    }

    # Make 20 requests - should all succeed with pro tier (5000 limit)
    for i in range(20):
        resp = client.post("/v1/audit/supabase-sql", json={"sql": "SELECT 1;"}, headers=headers)
        assert resp.status_code == 200
        assert resp.headers["X-RateLimit-Tier"] == "pro"
        remaining = int(resp.headers["X-RateLimit-Remaining"])
        assert remaining >= 5000 - 20  # Should still have plenty left


# --- Gumroad API Mock Tests ---

def test_gumroad_valid_license_cached(monkeypatch):
    """Test valid Gumroad license is cached properly (only 1 API call)."""
    monkeypatch.setenv("NETOPS_CACHE_DB", ":memory:")
    monkeypatch.delenv("NETOPS_PRO_KEYS", raising=False)
    monkeypatch.setenv("RAPIDAPI_PROXY_SECRET", "test-secret-123")

    # Track Gumroad API call count using a list for mutability in nested scope
    call_counter = {"count": 0}

    async def mock_verify_valid(key):
        call_counter["count"] += 1
        return True  # Valid license

    # Import and patch
    import importlib
    import app.monetization
    importlib.reload(app.monetization)
    monkeypatch.setattr('app.monetization.verify_pro_key_via_gumroad', mock_verify_valid)
    
    import app.main
    importlib.reload(app.main)
    from app.main import app
    from fastapi.testclient import TestClient
    client = TestClient(app)

    headers = {
        "X-RapidAPI-Proxy-Secret": "test-secret-123",
        "X-License-Key": "some-gumroad-license-key"
    }

    # First call should hit Gumroad API
    resp1 = client.post("/v1/audit/supabase-sql", json={"sql": "SELECT 1;"}, headers=headers)
    assert resp1.status_code == 200
    assert resp1.headers["X-RateLimit-Tier"] == "pro"

    # Second call should use cache, NOT hit Gumroad API
    resp2 = client.post("/v1/audit/supabase-sql", json={"sql": "SELECT 2;"}, headers=headers)
    assert resp2.status_code == 200
    assert resp2.headers["X-RateLimit-Tier"] == "pro"

    # Verify only 1 Gumroad API call was made
    assert call_counter["count"] == 1


def test_gumroad_refunded_license_returns_401(monkeypatch):
    """Test refunded Gumroad license returns HTTP 401."""
    monkeypatch.setenv("NETOPS_CACHE_DB", ":memory:")
    monkeypatch.delenv("NETOPS_PRO_KEYS", raising=False)
    monkeypatch.setenv("RAPIDAPI_PROXY_SECRET", "test-secret-123")

    async def mock_verify_refunded(key):
        return False  # Invalid/refunded license

    import importlib
    import app.monetization
    importlib.reload(app.monetization)
    monkeypatch.setattr('app.monetization.verify_pro_key_via_gumroad', mock_verify_refunded)
    
    import app.main
    importlib.reload(app.main)
    from app.main import app
    from fastapi.testclient import TestClient
    client = TestClient(app)

    headers = {
        "X-RapidAPI-Proxy-Secret": "test-secret-123",
        "X-License-Key": "refunded-license-key"
    }

    resp = client.post("/v1/audit/supabase-sql", json={"sql": "SELECT 1;"}, headers=headers)
    assert resp.status_code == 401
    data = resp.json()
    assert "Invalid" in data["detail"]


def test_gumroad_httpx_real_response_and_caching(monkeypatch):
    """Test real verify_pro_key_via_gumroad parsing with real httpx.Response (sync .json())."""
    import httpx

    monkeypatch.setenv("NETOPS_CACHE_DB", ":memory:")
    monkeypatch.delenv("NETOPS_PRO_KEYS", raising=False)
    monkeypatch.setenv("RAPIDAPI_PROXY_SECRET", "test-secret-123")

    calls = {"count": 0}

    async def fake_post(self, url, data=None, **kwargs):
        calls["count"] += 1
        key = (data or {}).get("license_key")
        req = httpx.Request("POST", url)
        if key == "REAL-VALID-KEY":
            return httpx.Response(
                200,
                request=req,
                json={"success": True, "uses": 1, "purchase": {"refunded": False, "chargebacked": False}},
            )
        if key == "REAL-REFUNDED-KEY":
            return httpx.Response(
                200,
                request=req,
                json={"success": True, "uses": 1, "purchase": {"refunded": True, "chargebacked": False}},
            )
        return httpx.Response(404, request=req, json={"success": False, "message": "Not found"})

    monkeypatch.setattr(httpx.AsyncClient, "post", fake_post)
    client = get_client()

    # Valid key: first call hits Gumroad, second hits SQLite cache
    h_valid = {"X-RapidAPI-Proxy-Secret": "test-secret-123", "X-License-Key": "REAL-VALID-KEY"}
    r1 = client.post("/v1/audit/supabase-sql", json={"sql": "SELECT 1;"}, headers=h_valid)
    r2 = client.post("/v1/audit/supabase-sql", json={"sql": "SELECT 2;"}, headers=h_valid)
    assert r1.status_code == 200 and r1.headers["X-RateLimit-Tier"] == "pro"
    assert r2.status_code == 200 and r2.headers["X-RateLimit-Tier"] == "pro"
    assert calls["count"] == 1

    # Refunded key: rejected with 401
    h_refunded = {"X-RapidAPI-Proxy-Secret": "test-secret-123", "X-License-Key": "REAL-REFUNDED-KEY"}
    r3 = client.post("/v1/audit/supabase-sql", json={"sql": "SELECT 1;"}, headers=h_refunded)
    assert r3.status_code == 401


def test_landing_page_forwarded_proto_and_xss_escape():
    """Landing page uses X-Forwarded-Proto + Host and escapes malicious host headers."""
    client = get_client()
    resp = client.get(
        "/",
        headers={"X-Forwarded-Proto": "https", "Host": "demo.trycloudflare.com"},
    )
    assert resp.status_code == 200
    assert "https://demo.trycloudflare.com/v1/audit/supabase-sql" in resp.text

    resp_xss = client.get(
        "/",
        headers={"X-Forwarded-Proto": "https", "X-Forwarded-Host": 'bad"><script>alert(1)</script>'},
    )
    assert resp_xss.status_code == 200
    assert "<script>alert(1)</script>" not in resp_xss.text or "expired" in data["detail"]
    assert data["upgrade_url"] == "https://pablian.gumroad.com/l/dtczmd"


def test_gumroad_invalid_license_returns_401(monkeypatch):
    """Test invalid Gumroad license (success=false) returns HTTP 401."""
    monkeypatch.setenv("NETOPS_CACHE_DB", ":memory:")
    monkeypatch.delenv("NETOPS_PRO_KEYS", raising=False)
    monkeypatch.setenv("RAPIDAPI_PROXY_SECRET", "test-secret-123")

    async def mock_verify_invalid(key):
        return False  # Invalid license

    import importlib
    import app.monetization
    importlib.reload(app.monetization)
    monkeypatch.setattr('app.monetization.verify_pro_key_via_gumroad', mock_verify_invalid)
    
    import app.main
    importlib.reload(app.main)
    from app.main import app
    from fastapi.testclient import TestClient
    client = TestClient(app)

    headers = {
        "X-RapidAPI-Proxy-Secret": "test-secret-123",
        "X-License-Key": "totally-invalid-key"
    }

    resp = client.post("/v1/audit/supabase-sql", json={"sql": "SELECT 1;"}, headers=headers)
    assert resp.status_code == 401
    data = resp.json()
    assert "Invalid" in data["detail"]


def test_gumroad_httpx_real_response_and_caching(monkeypatch):
    """Test real verify_pro_key_via_gumroad parsing with real httpx.Response (sync .json())."""
    import httpx

    monkeypatch.setenv("NETOPS_CACHE_DB", ":memory:")
    monkeypatch.delenv("NETOPS_PRO_KEYS", raising=False)
    monkeypatch.setenv("RAPIDAPI_PROXY_SECRET", "test-secret-123")

    calls = {"count": 0}

    async def fake_post(self, url, data=None, **kwargs):
        calls["count"] += 1
        key = (data or {}).get("license_key")
        req = httpx.Request("POST", url)
        if key == "REAL-VALID-KEY":
            return httpx.Response(
                200,
                request=req,
                json={"success": True, "uses": 1, "purchase": {"refunded": False, "chargebacked": False}},
            )
        if key == "REAL-REFUNDED-KEY":
            return httpx.Response(
                200,
                request=req,
                json={"success": True, "uses": 1, "purchase": {"refunded": True, "chargebacked": False}},
            )
        return httpx.Response(404, request=req, json={"success": False, "message": "Not found"})

    monkeypatch.setattr(httpx.AsyncClient, "post", fake_post)
    client = get_client()

    # Valid key: first call hits Gumroad, second hits SQLite cache
    h_valid = {"X-RapidAPI-Proxy-Secret": "test-secret-123", "X-License-Key": "REAL-VALID-KEY"}
    r1 = client.post("/v1/audit/supabase-sql", json={"sql": "SELECT 1;"}, headers=h_valid)
    r2 = client.post("/v1/audit/supabase-sql", json={"sql": "SELECT 2;"}, headers=h_valid)
    assert r1.status_code == 200 and r1.headers["X-RateLimit-Tier"] == "pro"
    assert r2.status_code == 200 and r2.headers["X-RateLimit-Tier"] == "pro"
    assert calls["count"] == 1

    # Refunded key: rejected with 401
    h_refunded = {"X-RapidAPI-Proxy-Secret": "test-secret-123", "X-License-Key": "REAL-REFUNDED-KEY"}
    r3 = client.post("/v1/audit/supabase-sql", json={"sql": "SELECT 1;"}, headers=h_refunded)
    assert r3.status_code == 401


def test_landing_page_forwarded_proto_and_xss_escape():
    """Landing page uses X-Forwarded-Proto + Host and escapes malicious host headers."""
    client = get_client()
    resp = client.get(
        "/",
        headers={"X-Forwarded-Proto": "https", "Host": "demo.trycloudflare.com"},
    )
    assert resp.status_code == 200
    assert "https://demo.trycloudflare.com/v1/audit/supabase-sql" in resp.text

    resp_xss = client.get(
        "/",
        headers={"X-Forwarded-Proto": "https", "X-Forwarded-Host": 'bad"><script>alert(1)</script>'},
    )
    assert resp_xss.status_code == 200
    assert "<script>alert(1)</script>" not in resp_xss.text


# --- Edge Cases ---

def test_supabase_sql_empty():
    client = get_client()
    resp = client.post("/v1/audit/supabase-sql", json={"sql": ""}, headers={"X-RapidAPI-Proxy-Secret": "test-secret-123"})
    assert resp.status_code == 200
    data = resp.json()
    assert data["score"] == 100


def test_n8n_workflow_empty():
    client = get_client()
    resp = client.post("/v1/audit/n8n-workflow", json={"workflow": {"nodes": [], "connections": {}}}, headers={"X-RapidAPI-Proxy-Secret": "test-secret-123"})
    assert resp.status_code == 200
    data = resp.json()
    # Should flag missing error trigger
    findings = [f for f in data["findings"] if f["code"] == "N8N-001"]
    assert len(findings) == 1


def test_cidr_plan_empty():
    client = get_client()
    resp = client.post("/v1/audit/cidr-plan", json={"cidrs": []}, headers={"X-RapidAPI-Proxy-Secret": "test-secret-123"})
    assert resp.status_code == 200
    data = resp.json()
    assert data["score"] == 100
    assert len(data["findings"]) == 0


def test_cidr_plan_single_host():
    client = get_client()
    # /32 has 0 usable hosts in IPv4
    cidrs = ["10.0.0.1/32"]
    resp = client.post("/v1/audit/cidr-plan", json={"cidrs": cidrs}, headers={"X-RapidAPI-Proxy-Secret": "test-secret-123"})
    assert resp.status_code == 200
    data = resp.json()
    info_findings = [f for f in data["findings"] if f["code"] == "CIDR-003"]
    assert len(info_findings) == 1
    assert "0 usable hosts" in info_findings[0]["message"]


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
