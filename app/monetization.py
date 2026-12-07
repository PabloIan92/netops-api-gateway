"""Monetization & Rate Limiting for NetOps API Gateway v1.2.0"""

import os
import time
import sqlite3
import hashlib
import threading
import httpx
from typing import Optional, Tuple
from pathlib import Path
from dataclasses import dataclass
from fastapi import Request, HTTPException
from fastapi.responses import JSONResponse


# --- Configuration ---
FREE_LIMIT = 15  # requests per hour
PRO_LIMIT = 5000  # requests per hour
WINDOW_SECONDS = 3600  # 1 hour
GUMROAD_VERIFY_URL = "https://api.gumroad.com/v2/licenses/verify"
GUMROAD_CACHE_TTL = 900  # 15 minutes
DEFAULT_GUMROAD_PRODUCT_PERMALINKS = "loollg,dtczmd,scdaox,anqgmw"
UPGRADE_URL = os.getenv("NETOPS_UPGRADE_URL", "https://pablian.gumroad.com/l/loollg")


@dataclass
class RateLimitInfo:
    tier: str  # "free" or "pro"
    limit: int
    remaining: int
    reset: int  # unix epoch seconds
    identifier: str  # IP or key hash


@dataclass
class LicenseCheckResult:
    valid: bool
    tier: str = "free"
    key_hash: Optional[str] = None
    detail: Optional[str] = None
    upgrade_url: str = UPGRADE_URL


# Global state (reset between tests)
_rate_limit_store: dict[str, list[float]] = {}
_license_cache_db: Optional[str] = None
_cache_conn: Optional[sqlite3.Connection] = None

# Threading locks for concurrency safety
_store_lock = threading.Lock()
_cache_lock = threading.Lock()


def _get_cache_db_path() -> str:
    """Get cache DB path from env, default to data/license_cache.db"""
    global _license_cache_db
    if _license_cache_db is None:
        _license_cache_db = os.getenv("NETOPS_CACHE_DB", "data/license_cache.db")
    return _license_cache_db


def _init_cache_db() -> sqlite3.Connection:
    """Initialize SQLite cache with WAL mode (thread-safe)."""
    global _cache_conn
    with _cache_lock:
        if _cache_conn is not None:
            return _cache_conn

        db_path = _get_cache_db_path()
        if db_path != ":memory:":
            Path(db_path).parent.mkdir(parents=True, exist_ok=True)

        conn = sqlite3.connect(db_path, check_same_thread=False)
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("""
            CREATE TABLE IF NOT EXISTS license_cache (
                key_hash TEXT PRIMARY KEY,
                valid INTEGER NOT NULL,
                verified_at INTEGER NOT NULL
            )
        """)
        conn.commit()
        _cache_conn = conn
        return conn


def _get_cached_license(key_hash: str) -> Optional[bool]:
    """Check if license verification is cached and still valid."""
    conn = _init_cache_db()
    with _cache_lock:
        cursor = conn.execute(
            "SELECT valid, verified_at FROM license_cache WHERE key_hash = ?",
            (key_hash,)
        )
        row = cursor.fetchone()
        if row:
            valid, verified_at = row
            if time.time() - verified_at < GUMROAD_CACHE_TTL:
                return bool(valid)
    return None


def _cache_license_result(key_hash: str, valid: bool) -> None:
    """Cache license verification result."""
    conn = _init_cache_db()
    with _cache_lock:
        conn.execute(
            "INSERT OR REPLACE INTO license_cache (key_hash, valid, verified_at) VALUES (?, ?, ?)",
            (key_hash, int(valid), int(time.time()))
        )
        conn.commit()


def _hash_key(key: str) -> str:
    """SHA-256 hash of license key for rate limiting and caching."""
    return hashlib.sha256(key.encode()).hexdigest()[:32]


def get_client_ip(request: Request) -> str:
    """Extract client IP from headers (Cloudflare-aware)."""
    # 1. CF-Connecting-IP (Cloudflare)
    cf_ip = request.headers.get("CF-Connecting-IP")
    if cf_ip:
        return cf_ip.strip()

    # 2. X-Forwarded-For (first IP)
    xff = request.headers.get("X-Forwarded-For")
    if xff:
        first_ip = xff.split(",")[0].strip()
        if first_ip:
            return first_ip

    # 3. request.client.host
    if request.client:
        return request.client.host

    return "unknown"


def _clean_old_entries(store: dict[str, list[float]], now: float) -> None:
    """Remove entries older than the window."""
    cutoff = now - WINDOW_SECONDS
    for key in list(store.keys()):
        store[key] = [ts for ts in store[key] if ts > cutoff]
        if not store[key]:
            del store[key]


def check_rate_limit(identifier: str, limit: int) -> Tuple[bool, RateLimitInfo]:
    """Check and update rate limit for identifier. Returns (allowed, info)."""
    now = time.time()
    with _store_lock:
        _clean_old_entries(_rate_limit_store, now)

        timestamps = _rate_limit_store.get(identifier, [])
        remaining = max(0, limit - len(timestamps))
        reset = int(now + WINDOW_SECONDS)

        if len(timestamps) >= limit:
            return False, RateLimitInfo(
                tier="pro" if limit == PRO_LIMIT else "free",
                limit=limit,
                remaining=0,
                reset=reset,
                identifier=identifier
            )

        timestamps.append(now)
        _rate_limit_store[identifier] = timestamps

        return True, RateLimitInfo(
            tier="pro" if limit == PRO_LIMIT else "free",
            limit=limit,
            remaining=remaining - 1,
            reset=reset,
            identifier=identifier
        )


def apply_rate_limit_headers(response: JSONResponse, info: RateLimitInfo) -> None:
    """Apply rate limit headers to response."""
    response.headers["X-RateLimit-Tier"] = info.tier
    response.headers["X-RateLimit-Limit"] = str(info.limit)
    response.headers["X-RateLimit-Remaining"] = str(info.remaining)
    response.headers["X-RateLimit-Reset"] = str(info.reset)


def verify_pro_key_via_env(key: str) -> bool:
    """Check key against NETOPS_PRO_KEYS env var (comma-separated)."""
    pro_keys = os.getenv("NETOPS_PRO_KEYS", "")
    if not pro_keys:
        return False
    valid_keys = [k.strip() for k in pro_keys.split(",") if k.strip()]
    return key in valid_keys


def get_gumroad_product_permalinks() -> list[str]:
    """Return ordered list of Gumroad product permalinks accepted for Pro tier."""
    raw = os.getenv("GUMROAD_PRODUCT_PERMALINKS")
    if raw is None or not raw.strip():
        raw = os.getenv("GUMROAD_PRODUCT_PERMALINK")
    if raw is None or not raw.strip():
        raw = DEFAULT_GUMROAD_PRODUCT_PERMALINKS
    return [p.strip() for p in raw.split(",") if p.strip()]


def get_gumroad_product_ids() -> list[str]:
    """Return optional ordered list of Gumroad product IDs accepted for Pro tier."""
    raw = os.getenv("GUMROAD_PRODUCT_IDS")
    if raw is None or not raw.strip():
        raw = os.getenv("GUMROAD_PRODUCT_ID", "")
    return [p.strip() for p in raw.split(",") if p.strip()]


def _is_active_gumroad_purchase(result: dict) -> bool:
    """Return True if Gumroad verify response represents an active, non-refunded purchase."""
    if not result.get("success"):
        return False
    purchase = result.get("purchase", {})
    if purchase.get("refunded") or purchase.get("chargebacked"):
        return False
    if purchase.get("subscription_ended_at") or purchase.get("subscription_failed_at"):
        return False
    return True


async def verify_pro_key_via_gumroad(key: str) -> bool:
    """Verify license key against all configured Gumroad product IDs / permalinks."""
    product_ids = get_gumroad_product_ids()
    permalinks = get_gumroad_product_permalinks()

    # Build verification targets: explicit product_ids first (if configured), then permalinks
    targets: list[dict[str, str]] = []
    for pid in product_ids:
        targets.append({"product_id": pid})
    for permalink in permalinks:
        targets.append({"product_permalink": permalink})

    if not targets:
        return False

    async with httpx.AsyncClient(timeout=5.0) as client:
        for target in targets:
            data = {
                **target,
                "license_key": key,
                "increment_uses_count": "false",
            }
            try:
                resp = await client.post(GUMROAD_VERIFY_URL, data=data)
                if resp.status_code == 404:
                    # Key does not belong to this product; try next product
                    continue
                resp.raise_for_status()
                result = resp.json()
            except Exception:
                continue

            if result.get("success"):
                # Key matched this product: return active status immediately
                return _is_active_gumroad_purchase(result)

    return False


async def check_license(request: Request) -> LicenseCheckResult:
    """Check for Pro license key in headers. Returns LicenseCheckResult.

    Called directly from middleware: reads request.headers directly,
    does NOT use FastAPI Header(...) injection.
    """
    # Extract license key from headers (direct dict access for middleware call)
    license_key = None

    # Check X-License-Key header (case-insensitive key lookup in practice)
    x_license_key = request.headers.get("X-License-Key")
    if x_license_key:
        license_key = x_license_key.strip()
    else:
        # Check Authorization header with Bearer prefix (case-insensitive matching)
        authorization = request.headers.get("Authorization")
        if authorization:
            auth_lower = authorization.strip().lower()
            if auth_lower.startswith("bearer "):
                # Find where "bearer " ends (case-insensitive)
                # Original: authorization[7:] works for exact "Bearer "
                # Handle any case variation by finding first space
                parts = authorization.strip().split(maxsplit=1)
                if len(parts) == 2 and parts[0].lower() == "bearer":
                    license_key = parts[1].strip()

    if not license_key:
        return LicenseCheckResult(valid=True, tier="free")  # Free tier, no key provided

    key_hash = _hash_key(license_key)

    # 1. Check env var keys
    if verify_pro_key_via_env(license_key):
        return LicenseCheckResult(valid=True, tier="pro", key_hash=key_hash)

    # 2. Check cache
    cached = _get_cached_license(key_hash)
    if cached is not None:
        if cached:
            return LicenseCheckResult(valid=True, tier="pro", key_hash=key_hash)
        else:
            return LicenseCheckResult(
                valid=False, tier="free", key_hash=key_hash,
                detail="Invalid or expired license key"
            )

    # 3. Verify via Gumroad
    is_valid = await verify_pro_key_via_gumroad(license_key)
    _cache_license_result(key_hash, is_valid)

    if is_valid:
        return LicenseCheckResult(valid=True, tier="pro", key_hash=key_hash)
    else:
        return LicenseCheckResult(
            valid=False, tier="free", key_hash=key_hash,
            detail="Invalid or expired license key"
        )


def check_rapidapi_secret(request: Request, x_rapidapi_proxy_secret: Optional[str] = None) -> None:
    """Verify RapidAPI proxy secret if configured."""
    rapidapi_secret = os.getenv("RAPIDAPI_PROXY_SECRET")
    if rapidapi_secret and request.url.path.startswith("/v1/"):
        if not x_rapidapi_proxy_secret or x_rapidapi_proxy_secret != rapidapi_secret:
            raise HTTPException(status_code=401, detail="Invalid or missing X-RapidAPI-Proxy-Secret")


async def monetization_middleware(request: Request, call_next):
    """Main monetization middleware for /v1/* routes."""
    # Skip non-/v1/* routes
    if not request.url.path.startswith("/v1/"):
        return await call_next(request)

    # Check RapidAPI secret first
    x_rapidapi_proxy_secret = request.headers.get("X-RapidAPI-Proxy-Secret")
    try:
        check_rapidapi_secret(request, x_rapidapi_proxy_secret)
    except HTTPException as e:
        return JSONResponse(status_code=e.status_code, content={"detail": e.detail})

    # Check license / tier
    license_result = await check_license(request)

    if not license_result.valid:
        # Invalid pro key provided
        return JSONResponse(
            status_code=401,
            content={
                "detail": license_result.detail or "Invalid or expired license key",
                "upgrade_url": UPGRADE_URL,
                "message": "Provide a valid license key via X-License-Key header or Authorization: Bearer <key>"
            },
            headers={
                "X-RateLimit-Tier": "free",
                "X-RateLimit-Limit": str(FREE_LIMIT),
                "X-RateLimit-Remaining": "0",
                "X-RateLimit-Reset": str(int(time.time() + WINDOW_SECONDS))
            }
        )

    # Determine rate limit
    if license_result.tier == "pro":
        identifier = license_result.key_hash or "unknown"
        limit = PRO_LIMIT
    else:
        identifier = get_client_ip(request)
        limit = FREE_LIMIT

    # Check rate limit FIRST (before calling endpoint!)
    allowed, info = check_rate_limit(identifier, limit)

    # Short-circuit immediately if rate-limited - DO NOT execute the endpoint
    if not allowed:
        tier_label = info.tier.capitalize()
        return JSONResponse(
            status_code=429,
            content={
                "detail": f"{tier_label} tier rate limit exceeded ({info.limit} requests/hour).",
                "upgrade_url": UPGRADE_URL,
                "message": "Upgrade to Pro for 5,000 requests/hour. Pass X-License-Key or Authorization: Bearer <key>"
            },
            headers={
                "X-RateLimit-Tier": info.tier,
                "X-RateLimit-Limit": str(info.limit),
                "X-RateLimit-Remaining": "0",
                "X-RateLimit-Reset": str(info.reset)
            }
        )

    # Process request (only if allowed)
    response = await call_next(request)

    # Apply rate limit headers
    if hasattr(response, "headers"):
        apply_rate_limit_headers(response, info)

    return response


def reset_state() -> None:
    """Reset all global state for testing."""
    global _rate_limit_store, _cache_conn, _license_cache_db
    with _store_lock:
        _rate_limit_store.clear()
    with _cache_lock:
        if _cache_conn:
            _cache_conn.close()
            _cache_conn = None
        # Also reset the cached DB path so NETOPS_CACHE_DB env var takes effect
        _license_cache_db = None


# For backward compatibility with existing code
RAPIDAPI_PROXY_SECRET = os.getenv("RAPIDAPI_PROXY_SECRET")

def verify_rapidapi_secret(request: Request, x_rapidapi_proxy_secret: Optional[str] = None):
    """Legacy function - kept for compatibility."""
    check_rapidapi_secret(request, x_rapidapi_proxy_secret)
