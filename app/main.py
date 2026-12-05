"""NetOps API Gateway — FastAPI microservice for security audits."""

import os
import re
import ipaddress
from typing import Any
from dataclasses import dataclass, field
from fastapi import FastAPI, Header, HTTPException, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field

# --- Local imports ---
from app.monetization import monetization_middleware, reset_state
from app.landing import router as landing_router


# --- Models ---


class SupabaseSQLRequest(BaseModel):
    sql: str = Field(..., description="Raw SQL to audit")


class N8nWorkflowRequest(BaseModel):
    workflow: dict = Field(..., description="n8n workflow JSON")


class CIDRPlanRequest(BaseModel):
    cidrs: list[str] = Field(..., description="List of CIDR blocks")


class Finding(BaseModel):
    code: str
    severity: str
    message: str
    line: int | None = None
    suggestion: str | None = None


class AuditResponse(BaseModel):
    score: int = Field(..., ge=0, le=100)
    findings: list[Finding]
    summary: str


class HealthResponse(BaseModel):
    ok: bool
    service: str
    version: str


# --- Supabase SQL Audit Rules (from supabase-rls-auditor) ---

SUPABASE_RULES = {
    "RLS-001": ("CRITICAL", "Public table has RLS disabled", "ALTER TABLE public.{table} ENABLE ROW LEVEL SECURITY;"),
    "RLS-002": ("HIGH", "Policy grants unrestricted access (USING true / WITH CHECK true)", "Replace with scoped predicate, e.g., USING (user_id = auth.uid())"),
    "RPC-001": ("HIGH", "SECURITY DEFINER function lacks SET search_path", "Add: SET search_path = public, pg_temp; add authorization guard"),
    "SEC-001": ("CRITICAL", "Potential secret exposed (service_role / JWT / API key)", "Move to server-only env var, never VITE_ or client code; rotate leaked keys"),
}

# Regex patterns for detection
PATTERN_RLS_DISABLED = re.compile(r"CREATE\s+TABLE\s+(?:public\.)?(\w+)\s*\([^)]*\);", re.IGNORECASE)
PATTERN_RLS_ENABLE = re.compile(r"ENABLE\s+ROW\s+LEVEL\s+SECURITY", re.IGNORECASE)
PATTERN_POLICY_USING_TRUE = re.compile(r"USING\s*\(\s*true\s*\)", re.IGNORECASE)
PATTERN_POLICY_WITH_CHECK_TRUE = re.compile(r"WITH\s+CHECK\s*\(\s*true\s*\)", re.IGNORECASE)
PATTERN_SECURITY_DEFINER = re.compile(r"SECURITY\s+DEFINER", re.IGNORECASE)
PATTERN_SET_SEARCH_PATH = re.compile(r"SET\s+search_path\s*=", re.IGNORECASE)
PATTERN_SERVICE_ROLE = re.compile(r"(service_role|service_role_key|SERVICE_ROLE)", re.IGNORECASE)
PATTERN_JWT_SECRET = re.compile(r"(jwt_secret|JWT_SECRET|supabase_jwt)", re.IGNORECASE)
PATTERN_API_KEY = re.compile(r"(api_key|API_KEY|apikey)\s*[:=]\s*['\"]?[a-zA-Z0-9_\-]{20,}['\"]?", re.IGNORECASE)
PATTERN_ANON_KEY = re.compile(r"(anon_key|ANON_KEY|supabase_anon)\s*[:=]\s*['\"]?[a-zA-Z0-9_\-]{20,}['\"]?", re.IGNORECASE)
# Generic hardcoded secret patterns (Stripe-style keys, Bearer tokens, long opaque values)
PATTERN_STRIPE_KEY = re.compile(r"(sk|rk|pk)_(live|test)_[A-Za-z0-9]{20,}", re.IGNORECASE)
PATTERN_BEARER_TOKEN = re.compile(r"Bearer\s+[A-Za-z0-9_\-\.]{20,}", re.IGNORECASE)
PATTERN_SECRET_LIKE = re.compile(r"['\"][A-Za-z0-9_\-\.\+\/]{30,}['\"]", re.IGNORECASE)

# --- n8n Workflow Audit ---

N8N_REQUIRED_ERROR_TRIGGER = "n8n-nodes-base.errorTrigger"


def audit_supabase_sql(sql: str) -> AuditResponse:
    findings = []
    lines = sql.split("\n")

    # Track tables with RLS enabled
    tables_with_rls = set()
    current_table = None

    for i, line in enumerate(lines, 1):
        # Detect CREATE TABLE
        table_match = PATTERN_RLS_DISABLED.search(line)
        if table_match:
            current_table = table_match.group(1)

        # Detect ENABLE RLS
        if PATTERN_RLS_ENABLE.search(line) and current_table:
            tables_with_rls.add(current_table)
            current_table = None

        # Policy USING (true)
        if PATTERN_POLICY_USING_TRUE.search(line):
            findings.append(Finding(
                code="RLS-002",
                severity="HIGH",
                message="Policy uses USING (true) — unrestricted read access",
                line=i,
                suggestion=SUPABASE_RULES["RLS-002"][2],
            ))

        # Policy WITH CHECK (true)
        if PATTERN_POLICY_WITH_CHECK_TRUE.search(line):
            findings.append(Finding(
                code="RLS-002",
                severity="HIGH",
                message="Policy uses WITH CHECK (true) — unrestricted write access",
                line=i,
                suggestion=SUPABASE_RULES["RLS-002"][2],
            ))

        # SECURITY DEFINER without SET search_path
        if PATTERN_SECURITY_DEFINER.search(line):
            # Check next few lines for SET search_path
            has_search_path = False
            for j in range(i, min(i + 10, len(lines))):
                if PATTERN_SET_SEARCH_PATH.search(lines[j]):
                    has_search_path = True
                    break
            if not has_search_path:
                findings.append(Finding(
                    code="RPC-001",
                    severity="HIGH",
                    message="SECURITY DEFINER function missing SET search_path",
                    line=i,
                    suggestion=SUPABASE_RULES["RPC-001"][2],
                ))

        # Leaked secrets
        if PATTERN_SERVICE_ROLE.search(line):
            findings.append(Finding(
                code="SEC-001",
                severity="CRITICAL",
                message="Potential service_role key exposed in SQL",
                line=i,
                suggestion=SUPABASE_RULES["SEC-001"][2],
            ))
        if PATTERN_JWT_SECRET.search(line):
            findings.append(Finding(
                code="SEC-001",
                severity="CRITICAL",
                message="Potential JWT secret exposed in SQL",
                line=i,
                suggestion=SUPABASE_RULES["SEC-001"][2],
            ))
        if PATTERN_API_KEY.search(line) or PATTERN_ANON_KEY.search(line):
            findings.append(Finding(
                code="SEC-001",
                severity="CRITICAL",
                message="Potential API/anon key exposed in SQL",
                line=i,
                suggestion=SUPABASE_RULES["SEC-001"][2],
            ))
        if PATTERN_STRIPE_KEY.search(line) or PATTERN_BEARER_TOKEN.search(line) or PATTERN_SECRET_LIKE.search(line):
            findings.append(Finding(
                code="SEC-001",
                severity="CRITICAL",
                message="Potential hardcoded secret exposed in SQL",
                line=i,
                suggestion=SUPABASE_RULES["SEC-001"][2],
            ))

    # Check tables without RLS
    # Re-scan for CREATE TABLE to find all tables
    for i, line in enumerate(lines, 1):
        table_match = PATTERN_RLS_DISABLED.search(line)
        if table_match:
            table_name = table_match.group(1)
            if table_name not in tables_with_rls:
                findings.append(Finding(
                    code="RLS-001",
                    severity="CRITICAL",
                    message=f"Table 'public.{table_name}' has RLS disabled",
                    line=i,
                    suggestion=SUPABASE_RULES["RLS-001"][2].format(table=table_name),
                ))

    # Calculate score
    severity_weights = {"CRITICAL": 25, "HIGH": 15, "MEDIUM": 10, "LOW": 5}
    total_deduction = sum(severity_weights.get(f.severity, 5) for f in findings)
    score = max(0, 100 - total_deduction)

    summary = f"Supabase SQL audit: {len(findings)} findings, score {score}/100"

    return AuditResponse(score=score, findings=findings, summary=summary)


def _flatten_params(obj: Any) -> str:
    """Recursively flatten params dict to string for secret detection."""
    if isinstance(obj, dict):
        return " ".join(_flatten_params(v) for v in obj.values())
    elif isinstance(obj, list):
        return " ".join(_flatten_params(v) for v in obj)
    else:
        return str(obj)


def audit_n8n_workflow(workflow: dict) -> AuditResponse:
    findings = []
    nodes = workflow.get("nodes", [])
    connections = workflow.get("connections", {})

    node_types = {n.get("id"): n.get("type", "") for n in nodes}
    node_names = {n.get("id"): n.get("name", "") for n in nodes}

    # Check for Error Trigger node
    has_error_trigger = any(N8N_REQUIRED_ERROR_TRIGGER in n.get("type", "") for n in nodes)
    if not has_error_trigger:
        findings.append(Finding(
            code="N8N-001",
            severity="HIGH",
            message="Missing Error Trigger node (n8n-nodes-base.errorTrigger)",
            suggestion="Add an Error Trigger node to catch and handle workflow failures",
        ))

    for node in nodes:
        node_id = node.get("id", "")
        node_type = node.get("type", "")
        node_name = node.get("name", node_id)
        params = node.get("parameters", {})

        # Check retryOnFail
        if node_type not in [N8N_REQUIRED_ERROR_TRIGGER] and not params.get("retryOnFail"):
            findings.append(Finding(
                code="N8N-002",
                severity="MEDIUM",
                message=f"Node '{node_name}' ({node_type}) missing retryOnFail",
                suggestion="Enable retryOnFail in node settings for resilience",
            ))

        # Webhook nodes without DLQ/error handling
        if "webhook" in node_type.lower():
            # Check if this webhook has error handling downstream
            has_error_handler = False
            for conn_source, targets in connections.items():
                if conn_source == node_id:
                    for target_list in targets.values():  # target_list is list of lists
                        for target_group in target_list:  # each group is a list of targets
                            for target in target_group:  # target is dict with "node" key
                                target_type = node_types.get(target.get("node", ""), "")
                                if "error" in target_type.lower() or "dlq" in target_type.lower():
                                    has_error_handler = True
            if not has_error_handler:
                findings.append(Finding(
                    code="N8N-003",
                    severity="HIGH",
                    message=f"Webhook node '{node_name}' lacks DLQ/error handling downstream",
                    suggestion="Connect webhook to Error Trigger or add dedicated error handling path",
                ))

        # Hardcoded secrets/API keys in parameters (recursive search)
        param_str = _flatten_params(params)
        if (PATTERN_SERVICE_ROLE.search(param_str) or PATTERN_API_KEY.search(param_str)
                or PATTERN_JWT_SECRET.search(param_str) or PATTERN_STRIPE_KEY.search(param_str)
                or PATTERN_BEARER_TOKEN.search(param_str) or PATTERN_SECRET_LIKE.search(param_str)):
            findings.append(Finding(
                code="N8N-004",
                severity="CRITICAL",
                message=f"Potential hardcoded secret in node '{node_name}' parameters",
                suggestion="Use n8n credentials / environment variables instead of hardcoded values",
            ))

        # Self-loop detection (node connects to itself)
        if node_id in connections:
            for target_list in connections[node_id].values():
                for target_group in target_list:
                    for target in target_group:
                        if target.get("node") == node_id:
                            findings.append(Finding(
                                code="N8N-005",
                                severity="HIGH",
                                message=f"Self-loop detected on node '{node_name}'",
                                suggestion="Remove circular connection or add condition to prevent infinite loop",
                            ))

    severity_weights = {"CRITICAL": 25, "HIGH": 15, "MEDIUM": 10, "LOW": 5}
    total_deduction = sum(severity_weights.get(f.severity, 5) for f in findings)
    score = max(0, 100 - total_deduction)

    summary = f"n8n workflow audit: {len(findings)} findings, score {score}/100"

    return AuditResponse(score=score, findings=findings, summary=summary)


def audit_cidr_plan(cidrs: list[str]) -> AuditResponse:
    findings = []
    networks = []

    for i, cidr in enumerate(cidrs):
        try:
            net = ipaddress.ip_network(cidr, strict=False)
            networks.append((i, net))
        except ValueError as e:
            findings.append(Finding(
                code="CIDR-001",
                severity="CRITICAL",
                message=f"Invalid CIDR: {cidr} — {e}",
                line=i + 1,
                suggestion="Use valid CIDR notation (e.g., 10.0.0.0/24 or 2001:db8::/32)",
            ))

    # Check overlaps
    for i, (idx_a, net_a) in enumerate(networks):
        for idx_b, net_b in networks[i + 1:]:
            if net_a.overlaps(net_b):
                findings.append(Finding(
                    code="CIDR-002",
                    severity="HIGH",
                    message=f"Overlapping subnets: {net_a} overlaps {net_b}",
                    line=idx_a + 1,
                    suggestion="Adjust subnet boundaries to eliminate overlap",
                ))

    # Report details for each valid CIDR
    for idx, net in networks:
        is_private = net.is_private
        num_hosts = net.num_addresses - 2 if net.num_addresses > 2 else 0
        if net.version == 6:
            num_hosts = net.num_addresses  # IPv6 doesn't reserve network/broadcast same way

        findings.append(Finding(
            code="CIDR-003",
            severity="INFO",
            message=f"{net} — {'Private' if is_private else 'Public'} — {num_hosts:,} usable hosts — Net: {net.network_address} / Bcast: {net.broadcast_address}",
            line=idx + 1,
            suggestion=None,
        ))

    # Score: deduct for critical/high, INFO doesn't deduct
    severity_weights = {"CRITICAL": 30, "HIGH": 15, "MEDIUM": 10, "LOW": 5, "INFO": 0}
    total_deduction = sum(severity_weights.get(f.severity, 0) for f in findings if f.severity != "INFO")
    score = max(0, 100 - total_deduction)

    summary = f"CIDR plan audit: {len([f for f in findings if f.severity != 'INFO'])} issues, {len(networks)} valid CIDRs, score {score}/100"

    return AuditResponse(score=score, findings=findings, summary=summary)


# --- FastAPI App ---

app = FastAPI(
    title="NetOps API Gateway",
    version="1.1.0",
    description="Security audit APIs for Supabase SQL, n8n workflows, and CIDR planning",
)

# Include landing page router
app.include_router(landing_router)

# Add monetization middleware
app.middleware("http")(monetization_middleware)


@app.get("/health", response_model=HealthResponse)
async def health():
    return HealthResponse(ok=True, service="netops-api-gateway", version="1.1.0")


@app.post("/v1/audit/supabase-sql", response_model=AuditResponse)
async def audit_supabase(request: Request, body: SupabaseSQLRequest):
    return audit_supabase_sql(body.sql)


@app.post("/v1/audit/n8n-workflow", response_model=AuditResponse)
async def audit_n8n(request: Request, body: N8nWorkflowRequest):
    return audit_n8n_workflow(body.workflow)


@app.post("/v1/audit/cidr-plan", response_model=AuditResponse)
async def audit_cidr(request: Request, body: CIDRPlanRequest):
    return audit_cidr_plan(body.cidrs)


# --- Export OpenAPI ---
if __name__ == "__main__":
    import json
    with open("openapi.json", "w") as f:
        json.dump(app.openapi(), f, indent=2)
    print("openapi.json written")