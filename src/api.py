"""
ScamShield AI - Enterprise Multi-Agent Cyber Defense REST API
Hardened with JWT authentication, server-side RBAC, multi-tenant isolation,
anti-brute-force rate limiting, security headers, and error masking.
"""

import io
import time
from fastapi import FastAPI, UploadFile, File, Form, HTTPException, Request, Depends, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field
from typing import Optional, List, Dict, Any

from src.agents.orchestrator import OrchestratorAgent
from src.agents.evaluation import EvaluationAgent
from src.core.config import settings
from src.core.security import SecurityGuard
from src.core.database import DatabaseManager
from src.core.auth import (
    AuthManager,
    get_current_user,
    get_current_user_optional,
    require_admin
)
from src.core.compliance import (
    PRIVACY_POLICY_TEXT,
    TERMS_AND_CONDITIONS_TEXT,
    COOKIE_POLICY_TEXT,
    REFUND_POLICY_TEXT,
    COMPLIANCE_METADATA,
    FORM_CONSENT_STATEMENT
)

# -----------------------------------------------------------------------------
# APPLICATION INITIALIZATION (Production Hardened)
# -----------------------------------------------------------------------------
app = FastAPI(
    title=settings.APP_NAME,
    version=settings.VERSION,
    description="Enterprise Multi-Agent Cyber Defense & Threat Intelligence API",
    debug=settings.DEBUG  # Enforce production debug=False
)

# CORS Configuration
allowed_origins = ["http://localhost:8501", "http://127.0.0.1:8501", "http://localhost:3000"]
if settings.ENVIRONMENT == "production":
    allowed_origins = [o.strip() for o in settings.DATABASE_URL.split(",") if o.strip()]

app.add_middleware(
    CORSMiddleware,
    allow_origins=allowed_origins if settings.ENVIRONMENT == "production" else ["*"],
    allow_credentials=True,
    allow_methods=["GET", "POST", "DELETE", "OPTIONS"],
    allow_headers=["*"],
)

# Pure ASGI Security Headers & Rate Limiting Middleware (High performance, zero deadlock)
class SecurityHeadersMiddleware:
    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)

        path = scope.get("path", "")
        client = scope.get("client")
        client_ip = client[0] if client else "127.0.0.1"
        ip_hash = SecurityGuard.hash_identifier(client_ip)

        # Apply Token Bucket Rate Limiting for API routes
        if path.startswith(("/analyze", "/user", "/admin")):
            rate_res = SecurityGuard.check_api_token_rate_limit(
                client_id=ip_hash,
                max_requests=settings.RATE_LIMIT_PER_MINUTE,
                window_seconds=60
            )
            if not rate_res["allowed"]:
                response = JSONResponse(
                    status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                    content={
                        "error": "Rate limit exceeded. Too many requests.",
                        "retry_after_seconds": rate_res["retry_after"],
                        "limit": rate_res["limit"]
                    },
                    headers={"Retry-After": str(rate_res["retry_after"])}
                )
                return await response(scope, receive, send)

        async def send_wrapper(message):
            if message["type"] == "http.response.start":
                headers = list(message.get("headers", []))
                headers.extend([
                    (b"x-content-type-options", b"nosniff"),
                    (b"x-frame-options", b"DENY"),
                    (b"x-xss-protection", b"1; mode=block"),
                    (b"referrer-policy", b"strict-origin-when-cross-origin"),
                    (b"strict-transport-security", b"max-age=31536000; includeSubDomains"),
                    (b"permissions-policy", b"camera=(), microphone=(), geolocation=()"),
                    (b"content-security-policy", b"default-src 'self'; font-src 'self' https://fonts.gstatic.com data:; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; img-src 'self' data: https:; script-src 'self' 'unsafe-inline';")
                ])
                message["headers"] = headers
            await send(message)

        return await self.app(scope, receive, send_wrapper)

app.add_middleware(SecurityHeadersMiddleware)


# Global Exception Handler (Hides detailed system errors)
@app.exception_handler(Exception)
async def global_exception_handler(request: Request, exc: Exception):
    if isinstance(exc, HTTPException):
        return JSONResponse(status_code=exc.status_code, content={"detail": exc.detail})
    
    masked = SecurityGuard.mask_error(exc, context=f"Path: {request.url.path}")
    return JSONResponse(status_code=status.HTTP_500_INTERNAL_SERVER_ERROR, content=masked)


# Shared Agent Instances
orchestrator = OrchestratorAgent()
eval_agent = EvaluationAgent()


# -----------------------------------------------------------------------------
# REQUEST & RESPONSE SCHEMAS
# -----------------------------------------------------------------------------
class UserRegisterRequest(BaseModel):
    email: str = Field(..., min_length=3, max_length=254, pattern=r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
    password: str = Field(..., min_length=8, max_length=128)
    role: Optional[str] = "user"
    consent: bool = Field(..., description="Consent to Privacy Policy & Terms")

class UserLoginRequest(BaseModel):
    email: str = Field(..., min_length=3, max_length=254, pattern=r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
    password: str = Field(..., min_length=1)

class TextAnalysisRequest(BaseModel):
    text: str = Field(..., min_length=1, max_length=10000)
    consent: Optional[bool] = True

class URLAnalysisRequest(BaseModel):
    url: str = Field(..., min_length=1, max_length=2048)
    consent: Optional[bool] = True

class QuickScanRequest(BaseModel):
    query: str = Field(..., min_length=1, max_length=10000)
    consent: Optional[bool] = True


# -----------------------------------------------------------------------------
# CORE PUBLIC ENDPOINTS
# -----------------------------------------------------------------------------
@app.get("/")
def root():
    return {
        "app": settings.APP_NAME,
        "version": settings.VERSION,
        "status": "online",
        "theme": "Shopify-Inspired White/Cream Canvas",
        "security_controls": {
            "xss_sanitization": "enforced",
            "file_sandbox": "enforced",
            "ssrf_guard": "active",
            "prompt_injection_guard": "active",
            "jwt_authentication": "active",
            "rbac": "enforced",
            "rate_limiting": f"{settings.RATE_LIMIT_PER_MINUTE} req/min",
            "db_isolation": "multi-tenant"
        },
        "statutory_reference": "Sections 66C & 66D IT Act 2000 | DPDP Act 2023",
        "modalities": ["text", "url", "screenshot", "multimodal", "quick_scan"]
    }


# -----------------------------------------------------------------------------
# AUTHENTICATION & RBAC ENDPOINTS (Rate-Limited)
# -----------------------------------------------------------------------------
@app.post("/auth/register", status_code=status.HTTP_201_CREATED)
def register(payload: UserRegisterRequest, request: Request = None):
    client_ip = request.client.host if (request and request.client) else "127.0.0.1"
    ip_hash = SecurityGuard.hash_identifier(client_ip)

    # 1. Rate-limit registration attempts
    rate_res = SecurityGuard.check_auth_rate_limit(f"reg_{ip_hash}", max_attempts=settings.AUTH_RATE_LIMIT_PER_MINUTE)
    if not rate_res["allowed"]:
        raise HTTPException(status_code=status.HTTP_429_TOO_MANY_REQUESTS, detail=rate_res["error"])

    # 2. Verify form consent
    if not payload.consent:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Form consent is required: You must agree to the Privacy Policy and Terms of Service."
        )

    # Restrict self-registration of admin roles
    assigned_role = "admin" if (payload.role == "admin" and not DatabaseManager.list_users(limit=1)) else "user"

    try:
        user = AuthManager.register_user(payload.email, payload.password, role=assigned_role)
        DatabaseManager.log_audit(user["id"], "AUTH_REGISTER", ip_hash, status_code=201)
        token = AuthManager.create_access_token(user["id"], user["email"], user["role"])
        return {
            "message": "User registered successfully.",
            "access_token": token,
            "token_type": "bearer",
            "user": user
        }
    except ValueError as e:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(e))


@app.post("/auth/login")
def login(payload: UserLoginRequest, request: Request = None):
    client_ip = request.client.host if (request and request.client) else "127.0.0.1"
    ip_hash = SecurityGuard.hash_identifier(client_ip)

    # 1. Rate-limit login attempts (anti-brute force)
    rate_res = SecurityGuard.check_auth_rate_limit(f"login_{ip_hash}", max_attempts=settings.AUTH_RATE_LIMIT_PER_MINUTE)
    if not rate_res["allowed"]:
        raise HTTPException(status_code=status.HTTP_429_TOO_MANY_REQUESTS, detail=rate_res["error"])

    # 2. Authenticate
    user = AuthManager.authenticate_user(payload.email, payload.password)
    if not user:
        DatabaseManager.log_audit(None, "AUTH_LOGIN_FAILED", ip_hash, status_code=401, metadata={"email": payload.email})
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid email or password.")

    token = AuthManager.create_access_token(user["id"], user["email"], user["role"])
    DatabaseManager.log_audit(user["id"], "AUTH_LOGIN_SUCCESS", ip_hash, status_code=200)
    return {
        "access_token": token,
        "token_type": "bearer",
        "user": user
    }


@app.get("/auth/me")
def get_profile(current_user: Dict[str, Any] = Depends(get_current_user)):
    """Server-side permission verified endpoint: Returns current user profile."""
    return {"user": current_user}


# -----------------------------------------------------------------------------
# USER DATA ISOLATION ENDPOINTS (Don't trust frontend user IDs)
# -----------------------------------------------------------------------------
@app.get("/user/scans")
def get_my_scans(current_user: Dict[str, Any] = Depends(get_current_user)):
    """
    Returns scans strictly belonging to the authenticated user.
    Frontend user ID is ignored; user_id is extracted server-side from JWT.
    """
    scans = DatabaseManager.get_user_scans(current_user["id"], limit=50)
    return {
        "user_id": current_user["id"],
        "count": len(scans),
        "scans": scans
    }


@app.delete("/user/scans")
def purge_my_scans(current_user: Dict[str, Any] = Depends(get_current_user)):
    """Enforces Right to Erasure (DPDP Act): Purges all scan records for this user."""
    deleted_count = DatabaseManager.delete_user_scans(current_user["id"])
    return {
        "message": f"Successfully purged {deleted_count} scan records in accordance with Right to Erasure.",
        "deleted_count": deleted_count
    }


# -----------------------------------------------------------------------------
# PROTECTED ADMIN ROUTES (Require role == 'admin')
# -----------------------------------------------------------------------------
@app.get("/admin/metrics")
def admin_metrics(admin: Dict[str, Any] = Depends(require_admin)):
    """Admin-only metrics endpoint."""
    metrics = DatabaseManager.get_admin_metrics()
    return {"admin": admin["email"], "metrics": metrics}


@app.get("/admin/users")
def admin_users(limit: int = 50, admin: Dict[str, Any] = Depends(require_admin)):
    """Admin-only user registry viewer."""
    users = DatabaseManager.list_users(limit=limit)
    return {"admin": admin["email"], "total": len(users), "users": users}


@app.get("/admin/audit-logs")
def admin_audit_logs(limit: int = 100, admin: Dict[str, Any] = Depends(require_admin)):
    """Admin-only audit trail viewer."""
    logs = DatabaseManager.get_audit_logs(limit=limit)
    return {"admin": admin["email"], "total": len(logs), "logs": logs}


# -----------------------------------------------------------------------------
# FORENSIC ANALYSIS ENDPOINTS (Input Validated, Sanitized & PII Scrubbed)
# -----------------------------------------------------------------------------
@app.post("/analyze/quick-scan")
def analyze_quick_scan(
    payload: QuickScanRequest,
    request: Request = None,
    current_user: Optional[Dict[str, Any]] = Depends(get_current_user_optional)
):
    raw_query = payload.query.strip()
    if not raw_query:
        raise HTTPException(status_code=400, detail="Query cannot be empty.")

    sanitized = SecurityGuard.sanitize_text(raw_query)
    if sanitized.lower().startswith(("javascript:", "data:", "file:", "vbscript:")):
        raise HTTPException(status_code=400, detail="Security Block: Dangerous pseudo-protocol detected.")

    result = orchestrator.analyze(content=sanitized, modality="auto")

    # If user is authenticated, record scan in isolated history
    client_ip = request.client.host if (request and getattr(request, "client", None)) else "127.0.0.1"
    ip_hash = SecurityGuard.hash_identifier(client_ip)
    if isinstance(current_user, dict) and "id" in current_user:
        DatabaseManager.record_scan(
            user_id=current_user["id"],
            modality="quick_scan",
            content_preview=SecurityGuard.redact_pii(sanitized),
            risk_score=result.risk_score,
            risk_level=result.risk_level,
            indicators=result.indicators,
            evidences=[ev.model_dump() for ev in result.evidences],
            explanation=result.explanation,
            client_ip_hash=ip_hash
        )

    return result


@app.post("/analyze/text")
def analyze_text(
    payload: TextAnalysisRequest,
    request: Request = None,
    current_user: Optional[Dict[str, Any]] = Depends(get_current_user_optional)
):
    raw_text = payload.text.strip()
    if not raw_text:
        raise HTTPException(status_code=400, detail="Text cannot be empty.")

    sanitized = SecurityGuard.sanitize_text(raw_text)
    result = orchestrator.analyze(content=sanitized, modality="text")

    client_ip = request.client.host if (request and getattr(request, "client", None)) else "127.0.0.1"
    ip_hash = SecurityGuard.hash_identifier(client_ip)
    if isinstance(current_user, dict) and "id" in current_user:
        DatabaseManager.record_scan(
            user_id=current_user["id"],
            modality="text",
            content_preview=SecurityGuard.redact_pii(sanitized),
            risk_score=result.risk_score,
            risk_level=result.risk_level,
            indicators=result.indicators,
            evidences=[ev.model_dump() for ev in result.evidences],
            explanation=result.explanation,
            client_ip_hash=ip_hash
        )

    return result


@app.post("/analyze/url")
def analyze_url(
    payload: URLAnalysisRequest,
    request: Request = None,
    current_user: Optional[Dict[str, Any]] = Depends(get_current_user_optional)
):
    raw_url = payload.url.strip()
    if not raw_url:
        raise HTTPException(status_code=400, detail="URL cannot be empty.")

    url_check = SecurityGuard.validate_url(raw_url)
    if not url_check["valid"]:
        raise HTTPException(status_code=400, detail=url_check["error"])

    result = orchestrator.analyze(content=url_check["sanitized_url"], modality="url")

    client_ip = request.client.host if (request and getattr(request, "client", None)) else "127.0.0.1"
    ip_hash = SecurityGuard.hash_identifier(client_ip)
    if isinstance(current_user, dict) and "id" in current_user:
        DatabaseManager.record_scan(
            user_id=current_user["id"],
            modality="url",
            content_preview=url_check["sanitized_url"],
            risk_score=result.risk_score,
            risk_level=result.risk_level,
            indicators=result.indicators,
            evidences=[ev.model_dump() for ev in result.evidences],
            explanation=result.explanation,
            client_ip_hash=ip_hash
        )

    return result


@app.post("/analyze/screenshot")
async def analyze_screenshot(
    file: UploadFile = File(...),
    request: Request = None,
    current_user: Optional[Dict[str, Any]] = Depends(get_current_user_optional)
):
    image_bytes = await file.read()
    if not image_bytes:
        raise HTTPException(status_code=400, detail="Uploaded file is empty.")

    validation = SecurityGuard.validate_file_upload(file.filename, image_bytes)
    if not validation["valid"]:
        raise HTTPException(status_code=400, detail=validation["error"])

    result = orchestrator.analyze(
        content=validation["safe_name"],
        image_bytes=image_bytes,
        image_name=validation["safe_name"],
        modality="screenshot"
    )

    client_ip = request.client.host if (request and getattr(request, "client", None)) else "127.0.0.1"
    ip_hash = SecurityGuard.hash_identifier(client_ip)
    if isinstance(current_user, dict) and "id" in current_user:
        DatabaseManager.record_scan(
            user_id=current_user["id"],
            modality="screenshot",
            content_preview=validation["safe_name"],
            risk_score=result.risk_score,
            risk_level=result.risk_level,
            indicators=result.indicators,
            evidences=[ev.model_dump() for ev in result.evidences],
            explanation=result.explanation,
            client_ip_hash=ip_hash
        )

    return result


@app.post("/analyze/multimodal")
async def analyze_multimodal(
    text: Optional[str] = Form(None),
    file: Optional[UploadFile] = File(None),
    request: Request = None,
    current_user: Optional[Dict[str, Any]] = Depends(get_current_user_optional)
):
    image_bytes = None
    safe_filename = None
    if file:
        image_bytes = await file.read()
        if image_bytes:
            validation = SecurityGuard.validate_file_upload(file.filename, image_bytes)
            if not validation["valid"]:
                raise HTTPException(status_code=400, detail=validation["error"])
            safe_filename = validation["safe_name"]

    sanitized_text = SecurityGuard.sanitize_text(text) if text else None
    if not sanitized_text and not image_bytes:
        raise HTTPException(status_code=400, detail="Provide at least text or a screenshot.")

    result = orchestrator.analyze(
        content=sanitized_text or (safe_filename or ""),
        image_bytes=image_bytes,
        image_name=safe_filename,
        modality="multimodal"
    )

    client_ip = request.client.host if (request and getattr(request, "client", None)) else "127.0.0.1"
    ip_hash = SecurityGuard.hash_identifier(client_ip)
    if isinstance(current_user, dict) and "id" in current_user:
        DatabaseManager.record_scan(
            user_id=current_user["id"],
            modality="multimodal",
            content_preview=SecurityGuard.redact_pii(sanitized_text or (safe_filename or "")),
            risk_score=result.risk_score,
            risk_level=result.risk_level,
            indicators=result.indicators,
            evidences=[ev.model_dump() for ev in result.evidences],
            explanation=result.explanation,
            client_ip_hash=ip_hash
        )

    return result


@app.get("/evaluation/report")
def get_evaluation_report():
    return eval_agent.generate_full_report()


# -----------------------------------------------------------------------------
# LEGAL & STATUTORY COMPLIANCE ENDPOINTS
# -----------------------------------------------------------------------------
@app.get("/legal/privacy-policy")
def get_privacy_policy():
    return {"title": "Privacy Policy", "content": PRIVACY_POLICY_TEXT, "metadata": COMPLIANCE_METADATA}

@app.get("/legal/terms")
def get_terms():
    return {"title": "Terms and Conditions", "content": TERMS_AND_CONDITIONS_TEXT, "metadata": COMPLIANCE_METADATA}

@app.get("/legal/cookie-policy")
def get_cookie_policy():
    return {"title": "Cookie Policy", "content": COOKIE_POLICY_TEXT, "metadata": COMPLIANCE_METADATA}

@app.get("/legal/refund-policy")
def get_refund_policy():
    return {"title": "Refund Policy", "content": REFUND_POLICY_TEXT, "metadata": COMPLIANCE_METADATA}

@app.get("/legal/compliance-meta")
def get_compliance_meta():
    return COMPLIANCE_METADATA


if __name__ == "__main__":
    import uvicorn
    uvicorn.run("src.api:app", host="127.0.0.1", port=8000, reload=False)
