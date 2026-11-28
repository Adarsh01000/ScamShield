"""
ScamShield AI - Untrusted User & Adversarial Security Test Suite
Validates the 20-Point Security Hardening Protocol under hostile conditions.
"""

import os
import sys
import uuid
import pytest
sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

from src.core.auth import AuthManager, get_current_user, require_admin
from src.core.database import DatabaseManager
from src.core.security import SecurityGuard
from src.api import (
    register, login, get_profile, get_my_scans, purge_my_scans,
    admin_metrics, admin_users, analyze_text,
    UserRegisterRequest, UserLoginRequest, TextAnalysisRequest
)
from fastapi import HTTPException

# Test fixture users
TEST_USER_A = "victim_user_a@test.internal"
TEST_USER_B = "untrusted_attacker_b@test.internal"
TEST_PWD = "SecurePassword123!"

def setup_module():
    """Ensure clean test users exist."""
    DatabaseManager.init_db()
    for u in (TEST_USER_A, TEST_USER_B):
        if not DatabaseManager.get_user_by_email(u):
            AuthManager.register_user(u, TEST_PWD, role="user")


def test_untrusted_user_unauthenticated_access_denied():
    """Requirement 4 & 5: Unauthenticated access without Bearer token must raise 401."""
    with pytest.raises(HTTPException) as exc_info:
        get_current_user(None)
    assert exc_info.value.status_code == 401
    assert "Authentication required" in exc_info.value.detail


def test_untrusted_user_cannot_access_admin_routes():
    """Requirement 10: Standard user attempting to access admin route must receive 403 Forbidden."""
    user_a = DatabaseManager.get_user_by_email(TEST_USER_A)
    assert user_a["role"] == "user"

    with pytest.raises(HTTPException) as exc_info:
        require_admin(user_a)
    assert exc_info.value.status_code == 403
    assert "Admin privileges are required" in exc_info.value.detail


def test_user_data_isolation_multi_tenant():
    """
    Requirement 6 & 7: User A's data is isolated from User B.
    User B cannot retrieve User A's scan records.
    """
    user_a = DatabaseManager.get_user_by_email(TEST_USER_A)
    user_b = DatabaseManager.get_user_by_email(TEST_USER_B)

    # User A records a scan
    scan_id_a = DatabaseManager.record_scan(
        user_id=user_a["id"],
        modality="text",
        content_preview="Confidential security incident of User A",
        risk_score=85.0,
        risk_level="high",
        indicators=["urgency_language"],
        evidences=[{"indicator": "urgency", "severity": "high", "confidence": 0.9}],
        explanation="Detected urgent phishing pattern.",
        client_ip_hash="ip_test_hash"
    )

    # User B attempts to access User A's scan by ID -> Must return None (Denied)
    breached_scan = DatabaseManager.get_scan_by_id(scan_id_a, verified_user_id=user_b["id"], is_admin=False)
    assert breached_scan is None

    # User A accesses own scan -> Allowed
    own_scan = DatabaseManager.get_scan_by_id(scan_id_a, verified_user_id=user_a["id"], is_admin=False)
    assert own_scan is not None
    assert own_scan["id"] == scan_id_a

    # User B lists scans -> User A's scan must not appear in User B's list
    scans_b = DatabaseManager.get_user_scans(user_b["id"])
    assert all(s["id"] != scan_id_a for s in scans_b)


def test_sql_injection_defense():
    """
    Requirement 16: Parameterized queries must neutralize SQL injection attempts.
    """
    sqli_payloads = [
        "' OR '1'='1",
        "admin'--",
        "test' UNION SELECT id, email, password_hash, salt, role, 1, 'now', 1 FROM users--",
        "'; DROP TABLE users; --"
    ]
    for payload in sqli_payloads:
        # Check get_user_by_email parameterized query
        res = DatabaseManager.get_user_by_email(payload)
        assert res is None  # Handled safely as a literal string

        # Authenticate attempt with SQL injection
        auth_res = AuthManager.authenticate_user(payload, "any_password")
        assert auth_res is None


def test_file_upload_sandbox_and_path_traversal():
    """
    Requirement 15: File sandbox rejects corrupted files and strips path traversal.
    """
    # 1. Path traversal attempt
    traversal_name = "../../../../../windows/system32/cmd.exe"
    res = SecurityGuard.validate_file_upload(traversal_name, b"MZ_fake_exe_bytes")
    assert res["valid"] is False
    assert "failed image structure verification" in res["error"]

    # 2. File size limit enforcement (> 5 MB)
    large_payload = b"0" * (6 * 1024 * 1024)
    res_large = SecurityGuard.validate_file_upload("large.png", large_payload, max_size_mb=5.0)
    assert res_large["valid"] is False
    assert "exceeds maximum allowed threshold" in res_large["error"]


def test_auth_rate_limiting_anti_brute_force():
    """
    Requirement 17: Rapid login/signup attempts must be rate-limited.
    """
    test_client = "attacker_ip_hash_123"
    # Execute 5 attempts (allowed)
    for _ in range(5):
        rate = SecurityGuard.check_auth_rate_limit(test_client, max_attempts=5, window_seconds=60)
    
    # 6th attempt must be blocked with retry_after > 0
    blocked_rate = SecurityGuard.check_auth_rate_limit(test_client, max_attempts=5, window_seconds=60)
    assert blocked_rate["allowed"] is False
    assert blocked_rate["retry_after"] > 0
    assert "Account temporarily locked" in blocked_rate["error"]


def test_error_masking_hides_stack_traces():
    """
    Requirement 12: Production error masking must hide system internals.
    """
    simulated_leak = Exception("Database connection failure at /var/secret/db.sqlite: table 'users' syntax error")
    masked = SecurityGuard.mask_error(simulated_leak, context="UnitTestContext")

    assert "Database connection failure" not in masked["error"]
    assert "/var/secret/db.sqlite" not in masked["error"]
    assert masked["status"] == "error"
    assert masked["reference_id"].startswith("ERR-")


def test_register_cannot_self_elevate_admin():
    """Public registration must never grant admin role regardless of payload."""
    import uuid
    unique_email = f"elevate_{uuid.uuid4().hex[:8]}@test.internal"
    res = register(UserRegisterRequest(email=unique_email, password=TEST_PWD, role="admin", consent=True))
    assert res["user"]["role"] == "user"


def test_production_rejects_default_secret_key():
    """Production mode must fail fast if SECRET_KEY is default or too short."""
    from src.core.config import Settings, _DEV_DEFAULT_SECRET_KEY
    with pytest.raises(RuntimeError):
        Settings.validate_production_security(env="production", secret_key=_DEV_DEFAULT_SECRET_KEY)
    with pytest.raises(RuntimeError):
        Settings.validate_production_security(env="production", secret_key="short-key")
    # Valid 32+ char key passes
    Settings.validate_production_security(env="production", secret_key="a" * 32)


def test_jwt_revocation_and_header_validation():
    """Logout/revoked JWTs and unsupported alg headers must be rejected with 401."""
    import base64
    import json
    from fastapi.testclient import TestClient
    from src.api import app

    tc = TestClient(app)
    email = f"revoke_{uuid.uuid4().hex[:8]}@test.internal"
    r_reg = tc.post("/auth/register", json={"email": email, "password": TEST_PWD, "consent": True})
    assert r_reg.status_code == 201
    tok = r_reg.json()["access_token"]

    assert tc.get("/auth/me", headers={"Authorization": f"Bearer {tok}"}).status_code == 200
    r_out = tc.post("/auth/logout", headers={"Authorization": f"Bearer {tok}"})
    assert r_out.status_code == 200
    assert tc.get("/auth/me", headers={"Authorization": f"Bearer {tok}"}).status_code == 401

    # Unsupported alg=none header rejected
    hdr_none = base64.urlsafe_b64encode(json.dumps({"alg": "none", "typ": "JWT"}).encode()).rstrip(b"=").decode()
    parts = tok.split(".")
    forged = f"{hdr_none}.{parts[1]}.{parts[2]}"
    assert tc.get("/auth/me", headers={"Authorization": f"Bearer {forged}"}).status_code == 401


def test_deactivated_user_rejected_on_optional_auth_and_password_policy():
    """Deactivated users must not pass optional auth, and weak passwords are rejected."""
    with pytest.raises(ValueError):
        AuthManager.register_user("weakpwd@test.internal", "onlyletters")

    email = f"deact_{uuid.uuid4().hex[:8]}@test.internal"
    u = AuthManager.register_user(email, TEST_PWD)
    tok = AuthManager.create_access_token(u["id"], u["email"], "user")

    conn = DatabaseManager.get_connection()
    try:
        with conn:
            conn.execute("UPDATE users SET is_active = 0 WHERE id = ?;", (u["id"],))
    finally:
        conn.close()

    from fastapi.security import HTTPAuthorizationCredentials
    from src.core.auth import get_current_user_optional
    assert get_current_user_optional(HTTPAuthorizationCredentials(scheme="Bearer", credentials=tok)) is None

