"""NetOps API Gateway — FastAPI microservice for security audits."""

import os
import re
import json
import ipaddress
from urllib.parse import urlparse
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


class MCPManifestRequest(BaseModel):
    manifest: dict[str, Any] | str | None = Field(
        default=None,
        description="MCP server manifest JSON (object or raw JSON string, e.g. server.json)",
    )
    smithery_yaml: str | dict[str, Any] | None = Field(
        default=None,
        description="Optional smithery.yaml content (YAML string or parsed object)",
    )
    glama_json: dict[str, Any] | str | None = Field(
        default=None,
        description="Optional glama.json content (object or raw JSON string)",
    )
    actor_json: dict[str, Any] | str | None = Field(
        default=None,
        description="Optional .actor/actor.json content (object or raw JSON string)",
    )
    tools: list[dict[str, Any]] | None = Field(
        default=None,
        description="Optional explicit list of MCP tool definitions to audit",
    )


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
PATTERN_RLS_DISABLED = re.compile(r"CREATE\s+TABLE\s+(?:public\.)?(\w+)\s*\([^)]*\)\s*;", re.IGNORECASE | re.DOTALL)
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
            for j in range(i - 1, min(i - 1 + 10, len(lines))):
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
    nodes = workflow.get("nodes") or []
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


# --- MCP Manifest & Registry Audit ---

MCP_SEMVER_RE = re.compile(r"^\d+\.\d+\.\d+(?:-[A-Za-z0-9.-]+)?(?:\+[A-Za-z0-9.-]+)?$")
MCP_URL_RE = re.compile(r"(?:https?|file|gopher|ftp|dict)://[^\s\"'<>]+", re.IGNORECASE)
MCP_FORBIDDEN_HOSTS = {
    "localhost",
    "metadata.google.internal",
    "metadata.goog",
    "169.254.169.254",
    "0.0.0.0",
}
MCP_FORBIDDEN_SUFFIXES = (".localhost", ".local", ".internal")
MCP_CMD_INJECTION_PATTERNS = [
    ("shell=True execution", re.compile(r"\bshell\s*=\s*True\b", re.IGNORECASE)),
    ("unsafe eval/exec call", re.compile(r"\b(?:eval|exec)\s*\(", re.IGNORECASE)),
    ("os.system / child_process.exec", re.compile(r"\b(?:os\.system|child_process\.exec|execSync)\s*\(", re.IGNORECASE)),
    ("shell command chaining / substitution", re.compile(r"(?:&&|\|\||;\s*\w|`[^`]+`|\$\([^)]+\))")),
]
MCP_SECRET_PATTERNS = [
    ("OpenAI/Stripe-style secret key", re.compile(r"\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}\b|\bsk-[A-Za-z0-9_-]{20,}\b")),
    ("GitHub personal access token", re.compile(r"\bgh[opusr]_[A-Za-z0-9_]{20,}\b")),
    ("NVIDIA NIM API key", re.compile(r"\bnvapi-[A-Za-z0-9_-]{16,}\b")),
    ("Bearer token literal", re.compile(r"\bBearer\s+[A-Za-z0-9_\-.]{20,}\b")),
    ("Hardcoded secret assignment", re.compile(r"(?:api[_-]?key|secret|token|password)\s*[:=]\s*['\"][A-Za-z0-9_\-.+/=]{16,}['\"]", re.IGNORECASE)),
]


def _parse_mcp_yaml(text: str) -> dict[str, Any]:
    """Parse YAML safely using PyYAML if available, or minimal fallback parser."""
    try:
        import yaml  # type: ignore

        loaded = yaml.safe_load(text)
        if isinstance(loaded, dict):
            return loaded
        raise ValueError("YAML root must be a mapping/object")
    except ImportError:
        pass

    root: dict[str, Any] = {}
    stack: list[tuple[int, dict[str, Any]]] = [(-1, root)]
    for raw_line in text.splitlines():
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#") or ":" not in stripped:
            continue
        indent = len(raw_line) - len(raw_line.lstrip(" "))
        key, _, val = stripped.partition(":")
        key = key.strip().strip("'\"")
        val = val.strip()
        while len(stack) > 1 and indent <= stack[-1][0]:
            stack.pop()
        parent = stack[-1][1]
        if val == "" or val in ("|", ">"):
            child: dict[str, Any] = {}
            parent[key] = child
            stack.append((indent, child))
        elif val == "{}":
            parent[key] = {}
        elif val == "[]":
            parent[key] = []
        elif val.lower() in ("true", "false"):
            parent[key] = val.lower() == "true"
        else:
            parent[key] = val.strip("'\"")
    return root


def _walk_mcp_strings(obj: Any, path: str = "$") -> list[tuple[str, str]]:
    out: list[tuple[str, str]] = []
    if isinstance(obj, str):
        out.append((path, obj))
    elif isinstance(obj, dict):
        for k, v in obj.items():
            out.extend(_walk_mcp_strings(v, f"{path}.{k}"))
    elif isinstance(obj, list):
        for idx, item in enumerate(obj):
            out.extend(_walk_mcp_strings(item, f"{path}[{idx}]"))
    return out


def _check_mcp_ssrf_url(url_str: str) -> tuple[bool, str | None]:
    parsed = urlparse(url_str)
    scheme = (parsed.scheme or "").lower()
    if scheme in ("file", "gopher", "dict", "ftp"):
        return True, f"Unsafe URL scheme '{scheme}://' in '{url_str}'"
    if parsed.username or parsed.password:
        return True, f"Embedded credentials detected in URL '{parsed.scheme}://***@{parsed.hostname}'"
    host = (parsed.hostname or "").lower().strip("[]")
    if not host:
        return False, None
    if host in MCP_FORBIDDEN_HOSTS or any(host.endswith(suf) for suf in MCP_FORBIDDEN_SUFFIXES):
        return True, f"SSRF risk: internal/forbidden host '{host}' in '{url_str}'"
    try:
        ip = ipaddress.ip_address(host)
        if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_multicast or ip.is_unspecified:
            return True, f"SSRF risk: private/reserved IP '{host}' in '{url_str}'"
    except ValueError:
        pass
    return False, None


def _audit_mcp_tools(tools: Any, findings: list[Finding], source: str = "manifest") -> None:
    if not isinstance(tools, list):
        findings.append(Finding(
            code="MCP-003",
            severity="HIGH",
            message=f"{source}: 'tools' must be a JSON array",
            suggestion="Define 'tools' as a list of tool objects with name, description, and inputSchema",
        ))
        return

    if len(tools) == 0:
        findings.append(Finding(
            code="MCP-010",
            severity="LOW",
            message=f"{source}: 'tools' array is empty",
            suggestion="Expose at least one documented MCP tool before submitting to public directories",
        ))
        return

    seen_names: set[str] = set()
    for idx, tool in enumerate(tools):
        if not isinstance(tool, dict):
            findings.append(Finding(
                code="MCP-003",
                severity="HIGH",
                message=f"{source}.tools[{idx}] must be an object",
                suggestion="Ensure every entry in 'tools' is a valid tool definition object",
            ))
            continue

        t_name = tool.get("name") or tool.get("tool_name")
        if not isinstance(t_name, str) or not t_name.strip():
            findings.append(Finding(
                code="MCP-003",
                severity="HIGH",
                message=f"{source}.tools[{idx}] is missing 'name'",
                suggestion="Add a unique snake_case 'name' to every MCP tool",
            ))
        else:
            if t_name in seen_names:
                findings.append(Finding(
                    code="MCP-003",
                    severity="HIGH",
                    message=f"Duplicate MCP tool name '{t_name}' at {source}.tools[{idx}]",
                    suggestion="Give every tool a unique name",
                ))
            seen_names.add(t_name)

        desc = tool.get("description")
        if not isinstance(desc, str) or len(desc.strip()) < 10:
            findings.append(Finding(
                code="MCP-003",
                severity="MEDIUM",
                message=f"Tool '{t_name or idx}' has missing or overly short description",
                suggestion="Provide a clear description (>=10 chars) explaining inputs, behavior, and side effects",
            ))

        schema = tool.get("inputSchema") if "inputSchema" in tool else tool.get("schema")
        if schema is None:
            findings.append(Finding(
                code="MCP-003",
                severity="HIGH",
                message=f"Tool '{t_name or idx}' is missing 'inputSchema' (or 'schema')",
                suggestion="Add a JSON Schema object with type='object' and explicit 'properties'",
            ))
        elif not isinstance(schema, dict):
            findings.append(Finding(
                code="MCP-003",
                severity="HIGH",
                message=f"Tool '{t_name or idx}' inputSchema must be a JSON object",
                suggestion="Set inputSchema to a valid JSON Schema object",
            ))
        else:
            if schema.get("type") and schema.get("type") != "object":
                findings.append(Finding(
                    code="MCP-003",
                    severity="HIGH",
                    message=f"Tool '{t_name or idx}' inputSchema.type must be 'object' (got '{schema.get('type')}')",
                    suggestion="MCP tool inputSchema root type must be 'object'",
                ))
            props = schema.get("properties")
            if props is not None and not isinstance(props, dict):
                findings.append(Finding(
                    code="MCP-003",
                    severity="HIGH",
                    message=f"Tool '{t_name or idx}' inputSchema.properties must be an object",
                    suggestion="Map each parameter name to its JSON Schema definition inside 'properties'",
                ))
            req = schema.get("required")
            if req is not None:
                if not isinstance(req, list):
                    findings.append(Finding(
                        code="MCP-003",
                        severity="MEDIUM",
                        message=f"Tool '{t_name or idx}' inputSchema.required must be an array",
                        suggestion="Provide 'required' as a list of property names",
                    ))
                elif isinstance(props, dict):
                    missing_req = [r for r in req if r not in props]
                    if missing_req:
                        findings.append(Finding(
                            code="MCP-003",
                            severity="MEDIUM",
                            message=f"Tool '{t_name or idx}' lists required fields not defined in properties: {missing_req}",
                            suggestion="Declare every required parameter under inputSchema.properties",
                        ))


def audit_mcp_manifest(body: MCPManifestRequest) -> AuditResponse:
    findings: list[Finding] = []
    strings_to_scan: list[tuple[str, str]] = []

    if (
        body.manifest is None
        and body.smithery_yaml is None
        and body.glama_json is None
        and body.actor_json is None
        and body.tools is None
    ):
        findings.append(Finding(
            code="MCP-001",
            severity="CRITICAL",
            message="No MCP manifest, registry config, or tools provided",
            suggestion="Supply at least one of: manifest, smithery_yaml, glama_json, actor_json, or tools",
        ))
        return AuditResponse(score=0, findings=findings, summary="MCP manifest audit: 1 findings, score 0/100")

    # 1. Core MCP manifest (server.json / generic manifest)
    if body.manifest is not None:
        parsed_manifest: Any = body.manifest
        if isinstance(body.manifest, str):
            try:
                parsed_manifest = json.loads(body.manifest)
            except json.JSONDecodeError as exc:
                findings.append(Finding(
                    code="MCP-001",
                    severity="CRITICAL",
                    message=f"Malformed manifest JSON: {exc.msg}",
                    line=exc.lineno,
                    suggestion="Fix JSON syntax errors before submitting to MCP registries",
                ))
                parsed_manifest = None

        if parsed_manifest is not None:
            if not isinstance(parsed_manifest, dict):
                findings.append(Finding(
                    code="MCP-001",
                    severity="CRITICAL",
                    message="Manifest root must be a JSON object",
                    suggestion="Wrap manifest fields in a top-level JSON object {}",
                ))
            else:
                strings_to_scan.extend(_walk_mcp_strings(parsed_manifest, "manifest"))
                server_name = parsed_manifest.get("name") or parsed_manifest.get("server_name")
                if not isinstance(server_name, str) or not server_name.strip():
                    findings.append(Finding(
                        code="MCP-002",
                        severity="HIGH",
                        message="Manifest missing required 'name' (or 'server_name')",
                        suggestion="Add a canonical identifier such as 'io.github.your-org/your-mcp-server'",
                    ))
                version = parsed_manifest.get("version")
                if not isinstance(version, str) or not version.strip():
                    findings.append(Finding(
                        code="MCP-002",
                        severity="HIGH",
                        message="Manifest missing required 'version'",
                        suggestion="Add a SemVer version string, e.g. '1.0.0'",
                    ))
                elif not MCP_SEMVER_RE.match(version.strip()):
                    findings.append(Finding(
                        code="MCP-010",
                        severity="LOW",
                        message=f"Manifest version '{version}' is not strict SemVer (X.Y.Z)",
                        suggestion="Use Semantic Versioning (e.g. '1.0.0')",
                    ))
                if "description" not in parsed_manifest or not str(parsed_manifest.get("description", "")).strip():
                    findings.append(Finding(
                        code="MCP-002",
                        severity="MEDIUM",
                        message="Manifest missing 'description'",
                        suggestion="Include a concise description of what the MCP server does",
                    ))
                if "tools" in parsed_manifest:
                    _audit_mcp_tools(parsed_manifest["tools"], findings, source="manifest")

    # 2. Explicit tools list
    if body.tools is not None:
        strings_to_scan.extend(_walk_mcp_strings(body.tools, "tools"))
        _audit_mcp_tools(body.tools, findings, source="tools")

    # 3. smithery.yaml
    if body.smithery_yaml is not None:
        parsed_smithery: Any = body.smithery_yaml
        if isinstance(body.smithery_yaml, str):
            strings_to_scan.append(("smithery_yaml.raw", body.smithery_yaml))
            try:
                parsed_smithery = _parse_mcp_yaml(body.smithery_yaml)
            except Exception as exc:
                findings.append(Finding(
                    code="MCP-001",
                    severity="CRITICAL",
                    message=f"Malformed smithery.yaml: {exc}",
                    suggestion="Validate smithery.yaml syntax against Smithery registry schema",
                ))
                parsed_smithery = None

        if isinstance(parsed_smithery, dict):
            strings_to_scan.extend(_walk_mcp_strings(parsed_smithery, "smithery_yaml"))
            start_cmd = parsed_smithery.get("startCommand")
            if not isinstance(start_cmd, dict):
                findings.append(Finding(
                    code="MCP-007",
                    severity="HIGH",
                    message="smithery.yaml missing 'startCommand' object",
                    suggestion="Define startCommand with type ('http' or 'stdio'), configSchema, and url/commandFunction",
                ))
            else:
                cmd_type = str(start_cmd.get("type", "")).lower()
                if cmd_type not in ("http", "stdio"):
                    findings.append(Finding(
                        code="MCP-007",
                        severity="HIGH",
                        message=f"smithery.yaml startCommand.type must be 'http' or 'stdio' (got '{cmd_type or 'missing'}')",
                        suggestion="Set startCommand.type to 'http' (remote) or 'stdio' (local)",
                    ))
                if cmd_type == "http" and not start_cmd.get("url"):
                    findings.append(Finding(
                        code="MCP-007",
                        severity="HIGH",
                        message="smithery.yaml HTTP transport missing 'startCommand.url'",
                        suggestion="Add your deployed HTTPS MCP URL under startCommand.url",
                    ))
                if cmd_type == "stdio" and not start_cmd.get("commandFunction"):
                    findings.append(Finding(
                        code="MCP-007",
                        severity="HIGH",
                        message="smithery.yaml stdio transport missing 'startCommand.commandFunction'",
                        suggestion="Provide a safe commandFunction returning { command, args }",
                    ))
                if "configSchema" not in start_cmd:
                    findings.append(Finding(
                        code="MCP-007",
                        severity="MEDIUM",
                        message="smithery.yaml missing 'startCommand.configSchema'",
                        suggestion="Define configSchema (at minimum: type: object, properties: {})",
                    ))

    # 4. glama.json
    if body.glama_json is not None:
        parsed_glama: Any = body.glama_json
        if isinstance(body.glama_json, str):
            try:
                parsed_glama = json.loads(body.glama_json)
            except json.JSONDecodeError as exc:
                findings.append(Finding(
                    code="MCP-001",
                    severity="CRITICAL",
                    message=f"Malformed glama.json: {exc.msg}",
                    line=exc.lineno,
                    suggestion="Ensure glama.json is valid JSON",
                ))
                parsed_glama = None

        if isinstance(parsed_glama, dict):
            strings_to_scan.extend(_walk_mcp_strings(parsed_glama, "glama_json"))
            if not parsed_glama.get("$schema"):
                findings.append(Finding(
                    code="MCP-008",
                    severity="MEDIUM",
                    message="glama.json missing '$schema'",
                    suggestion="Add '\"$schema\": \"https://glama.ai/mcp/schemas/server.json\"'",
                ))
            maintainers = parsed_glama.get("maintainers")
            if not isinstance(maintainers, list) or len(maintainers) == 0:
                findings.append(Finding(
                    code="MCP-008",
                    severity="MEDIUM",
                    message="glama.json missing non-empty 'maintainers' array",
                    suggestion="Add at least one maintainer GitHub handle to glama.json",
                ))

    # 5. .actor/actor.json (Apify Standby MCP)
    if body.actor_json is not None:
        parsed_actor: Any = body.actor_json
        if isinstance(body.actor_json, str):
            try:
                parsed_actor = json.loads(body.actor_json)
            except json.JSONDecodeError as exc:
                findings.append(Finding(
                    code="MCP-001",
                    severity="CRITICAL",
                    message=f"Malformed .actor/actor.json: {exc.msg}",
                    line=exc.lineno,
                    suggestion="Ensure .actor/actor.json is valid JSON",
                ))
                parsed_actor = None

        if isinstance(parsed_actor, dict):
            strings_to_scan.extend(_walk_mcp_strings(parsed_actor, "actor_json"))
            if parsed_actor.get("actorSpecification") != 1:
                findings.append(Finding(
                    code="MCP-009",
                    severity="HIGH",
                    message=".actor/actor.json must set 'actorSpecification': 1",
                    suggestion="Set '\"actorSpecification\": 1' at the root of .actor/actor.json",
                ))
            if not parsed_actor.get("name"):
                findings.append(Finding(
                    code="MCP-009",
                    severity="HIGH",
                    message=".actor/actor.json missing 'name'",
                    suggestion="Add a URL-safe slug under 'name'",
                ))
            if parsed_actor.get("usesStandbyMode") is not True:
                findings.append(Finding(
                    code="MCP-009",
                    severity="HIGH",
                    message=".actor/actor.json missing 'usesStandbyMode': true for remote MCP hosting",
                    suggestion="Enable '\"usesStandbyMode\": true' for Standby MCP actors",
                ))
            if not parsed_actor.get("webServerMcpPath"):
                findings.append(Finding(
                    code="MCP-009",
                    severity="MEDIUM",
                    message=".actor/actor.json missing 'webServerMcpPath'",
                    suggestion="Set '\"webServerMcpPath\": \"/mcp\"' so clients can auto-discover the MCP route",
                ))
            if not parsed_actor.get("dockerfile"):
                findings.append(Finding(
                    code="MCP-009",
                    severity="MEDIUM",
                    message=".actor/actor.json missing 'dockerfile' path",
                    suggestion="Point 'dockerfile' to '../Dockerfile'",
                ))

    # 6. Security scan across all extracted strings (SSRF, command injection, secrets)
    seen_keys: set[str] = set()
    for path, value in strings_to_scan:
        for url in MCP_URL_RE.findall(value):
            unsafe, reason = _check_mcp_ssrf_url(url)
            if unsafe and reason:
                key = f"ssrf:{reason}"
                if key not in seen_keys:
                    seen_keys.add(key)
                    findings.append(Finding(
                        code="MCP-004",
                        severity="CRITICAL",
                        message=f"{reason} (at {path})",
                        suggestion="Use public HTTPS endpoints and validate dynamic outbound URLs through a fail-closed SSRF guard",
                    ))
            elif url.lower().startswith("http://") and "schema" not in path.lower():
                key = f"http:{url}"
                if key not in seen_keys:
                    seen_keys.add(key)
                    findings.append(Finding(
                        code="MCP-004",
                        severity="HIGH",
                        message=f"Unencrypted HTTP endpoint '{url}' (at {path})",
                        suggestion="Serve remote MCP endpoints strictly over HTTPS (TLS)",
                    ))

        is_exec_field = any(tok in path.lower() for tok in ("command", "args", "script", "exec", "shell"))
        for label, pattern in MCP_CMD_INJECTION_PATTERNS:
            if label == "shell command chaining / substitution" and not is_exec_field:
                continue
            if pattern.search(value):
                key = f"cmd:{path}:{label}"
                if key not in seen_keys:
                    seen_keys.add(key)
                    findings.append(Finding(
                        code="MCP-005",
                        severity="CRITICAL",
                        message=f"Command injection / unsafe execution risk ({label}) at {path}",
                        suggestion="Pass command arguments as fixed arrays with shell=False and avoid eval/exec/shell chaining",
                    ))

        for label, pattern in MCP_SECRET_PATTERNS:
            if pattern.search(value):
                key = f"sec:{path}:{label}"
                if key not in seen_keys:
                    seen_keys.add(key)
                    findings.append(Finding(
                        code="MCP-006",
                        severity="CRITICAL",
                        message=f"Hardcoded secret detected ({label}) at {path}",
                        suggestion="Remove literal credentials from manifests/configs and inject via runtime environment variables",
                    ))

    severity_weights = {"CRITICAL": 25, "HIGH": 15, "MEDIUM": 10, "LOW": 5, "INFO": 0}
    total_deduction = sum(severity_weights.get(f.severity, 5) for f in findings)
    score = max(0, 100 - total_deduction)
    summary = f"MCP manifest audit: {len(findings)} findings, score {score}/100"
    return AuditResponse(score=score, findings=findings, summary=summary)


# --- FastAPI App ---

app = FastAPI(
    title="NetOps API Gateway",
    version="1.2.0",
    description="Security & readiness audit APIs for Supabase SQL, n8n workflows, CIDR plans, and MCP server manifests",
)

# Include landing page router
app.include_router(landing_router)

# Add monetization middleware
app.middleware("http")(monetization_middleware)


@app.get("/health", response_model=HealthResponse)
async def health():
    return HealthResponse(ok=True, service="netops-api-gateway", version="1.2.0")


@app.post("/v1/audit/supabase-sql", response_model=AuditResponse)
async def audit_supabase(request: Request, body: SupabaseSQLRequest):
    return audit_supabase_sql(body.sql)


@app.post("/v1/audit/n8n-workflow", response_model=AuditResponse)
async def audit_n8n(request: Request, body: N8nWorkflowRequest):
    return audit_n8n_workflow(body.workflow)


@app.post("/v1/audit/cidr-plan", response_model=AuditResponse)
async def audit_cidr(request: Request, body: CIDRPlanRequest):
    return audit_cidr_plan(body.cidrs)


@app.post("/v1/audit/mcp-manifest", response_model=AuditResponse)
async def audit_mcp(request: Request, body: MCPManifestRequest):
    return audit_mcp_manifest(body)


# --- Export OpenAPI ---
if __name__ == "__main__":
    import json
    with open("openapi.json", "w") as f:
        json.dump(app.openapi(), f, indent=2)
    print("openapi.json written")