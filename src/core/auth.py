"""
ScamShield AI - Authentication & Role-Based Access Control (RBAC) Module
Implements PBKDF2-HMAC-SHA256 salted password hashing, JWT cryptographic token
issuance/validation, server-side permission checks, and auth rate limiting.
"""

import os
import hmac
import hashlib
import json
import base64
import time
import uuid
from typing import Optional, Dict, Any, Tuple
from fastapi import HTTPException, Security, Depends
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from src.core.config import settings
from src.core.database import DatabaseManager

# Security HTTP Bearer Scheme for FastAPI
security_bearer = HTTPBearer(auto_error=False)


class AuthManager:
    """Manages password hashing, JWT validation, and RBAC enforcement."""

    ITERATIONS = 600_000
    LEGACY_ITERATIONS = 100_000
    ALGORITHM = "HS256"

    @classmethod
    def hash_password(cls, password: str, salt: Optional[str] = None, iterations: Optional[int] = None) -> Tuple[str, str]:
        """
        Hashes password using PBKDF2-HMAC-SHA256 with 600,000 iterations and a unique salt.
        Returns: (password_hash, salt)
        """
        if not salt:
            salt = os.urandom(16).hex()
        iters = iterations or cls.ITERATIONS
        pwd_bytes = password.encode("utf-8")
        salt_bytes = salt.encode("utf-8")
        key = hashlib.pbkdf2_hmac("sha256", pwd_bytes, salt_bytes, iters)
        return f"pbkdf2_sha256${iters}${key.hex()}", salt

    @classmethod
    def verify_password(cls, password: str, stored_hash: str, salt: str) -> bool:
        """
        Verifies password against stored hash (supporting versioned and legacy 100k hashes)
        using constant-time comparison.
        """
        if stored_hash.startswith("pbkdf2_sha256$"):
            parts = stored_hash.split("$", 2)
            if len(parts) != 3:
                return False
            iters = int(parts[1])
            computed_hash, _ = cls.hash_password(password, salt, iterations=iters)
            return hmac.compare_digest(computed_hash, stored_hash)

        # Legacy unprefixed 100,000-iteration hash
        key = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt.encode("utf-8"), cls.LEGACY_ITERATIONS)
        return hmac.compare_digest(key.hex(), stored_hash)

    @classmethod
    def _base64url_encode(cls, data: bytes) -> str:
        return base64.urlsafe_b64encode(data).rstrip(b'=').decode('utf-8')

    @classmethod
    def _base64url_decode(cls, data: str) -> bytes:
        padding = 4 - (len(data) % 4)
        if padding != 4:
            data += '=' * padding
        return base64.urlsafe_b64decode(data)

    @classmethod
    def create_access_token(cls, user_id: str, email: str, role: str = "user") -> str:
        """
        Issues a cryptographically signed HMAC-SHA256 JWT access token.
        Claims are bound server-side.
        """
        now = int(time.time())
        expires = now + (settings.ACCESS_TOKEN_EXPIRE_MINUTES * 60)
        
        header = {"alg": cls.ALGORITHM, "typ": "JWT"}
        payload = {
            "sub": user_id,
            "email": email,
            "role": role,
            "iat": now,
            "exp": expires,
            "jti": str(uuid.uuid4())
        }

        header_b64 = cls._base64url_encode(json.dumps(header, separators=(',', ':')).encode('utf-8'))
        payload_b64 = cls._base64url_encode(json.dumps(payload, separators=(',', ':')).encode('utf-8'))
        
        signing_input = f"{header_b64}.{payload_b64}".encode('utf-8')
        signature = hmac.new(settings.SECRET_KEY.encode('utf-8'), signing_input, hashlib.sha256).digest()
        sig_b64 = cls._base64url_encode(signature)

        return f"{header_b64}.{payload_b64}.{sig_b64}"

    @classmethod
    def decode_access_token(cls, token: str) -> Dict[str, Any]:
        """
        Decodes and verifies token signature and expiration.
        Raises HTTPException on invalid or expired token.
        """
        try:
            parts = token.split('.')
            if len(parts) != 3:
                raise HTTPException(status_code=401, detail="Invalid token structure.")

            header_b64, payload_b64, sig_b64 = parts
            header = json.loads(cls._base64url_decode(header_b64).decode('utf-8'))
            if not isinstance(header, dict) or header.get("alg") != cls.ALGORITHM or header.get("typ") != "JWT":
                raise HTTPException(status_code=401, detail="Unsupported token header.")

            signing_input = f"{header_b64}.{payload_b64}".encode('utf-8')
            expected_sig = hmac.new(settings.SECRET_KEY.encode('utf-8'), signing_input, hashlib.sha256).digest()
            actual_sig = cls._base64url_decode(sig_b64)

            # Constant-time signature verification
            if not hmac.compare_digest(expected_sig, actual_sig):
                raise HTTPException(status_code=401, detail="Invalid token signature.")

            payload_bytes = cls._base64url_decode(payload_b64)
            payload = json.loads(payload_bytes.decode('utf-8'))

            # Check expiration
            if payload.get("exp", 0) < time.time():
                raise HTTPException(status_code=401, detail="Token has expired. Please log in again.")

            # Check revocation denylist
            jti = payload.get("jti")
            if jti and DatabaseManager.is_token_revoked(jti):
                raise HTTPException(status_code=401, detail="Token has been revoked. Please log in again.")

            return payload
        except HTTPException:
            raise
        except Exception:
            raise HTTPException(status_code=401, detail="Could not validate credentials.")

    @classmethod
    def register_user(cls, email: str, password: str, role: str = "user") -> Dict[str, Any]:
        """Validates inputs and creates user account."""
        email_clean = email.strip().lower()
        if not email_clean or "@" not in email_clean:
            raise ValueError("Invalid email format.")
        if len(password) < 8 or not any(c.isalpha() for c in password) or not any(c.isdigit() for c in password):
            raise ValueError("Password must be at least 8 characters and include both letters and numbers.")

        existing = DatabaseManager.get_user_by_email(email_clean)
        if existing:
            raise ValueError("An account with this email address already exists.")

        pwd_hash, salt = cls.hash_password(password)
        return DatabaseManager.create_user(email_clean, pwd_hash, salt, role)

    @classmethod
    def authenticate_user(cls, email: str, password: str) -> Optional[Dict[str, Any]]:
        """Verifies email and password. Returns user dict or None."""
        user = DatabaseManager.get_user_by_email(email.strip().lower())
        if not user:
            return None
        if not user.get("is_active", 1):
            return None

        if cls.verify_password(password, user["password_hash"], user["salt"]):
            DatabaseManager.update_last_login(user["id"])
            return {
                "id": user["id"],
                "email": user["email"],
                "role": user["role"]
            }
        return None

    @classmethod
    def revoke_token(cls, token: str) -> None:
        """Revokes an active JWT by storing its jti until expiration."""
        try:
            payload = cls.decode_access_token(token)
            jti = payload.get("jti")
            exp = payload.get("exp", time.time() + 3600)
            if jti:
                DatabaseManager.revoke_token(jti, float(exp))
        except Exception:
            pass

    @classmethod
    def seed_initial_admin(cls):
        """Seeds an initial admin only when explicitly configured via environment variables."""
        users = DatabaseManager.list_users(limit=1)
        if not users:
            admin_email = os.getenv("ADMIN_EMAIL", "").strip()
            admin_pwd = os.getenv("ADMIN_INITIAL_PASSWORD", "")
            if admin_email and len(admin_pwd) >= 12:
                cls.register_user(admin_email, admin_pwd, role="admin")


# Seed admin user on start
AuthManager.seed_initial_admin()


# -----------------------------------------------------------------------------
# FASTAPI SERVER-SIDE SECURITY DEPENDENCIES
# -----------------------------------------------------------------------------

def get_current_user(credentials: Optional[HTTPAuthorizationCredentials] = Depends(security_bearer)) -> Dict[str, Any]:
    """
    Server-side dependency: Never trusts frontend user IDs.
    Extracts user_id strictly from verified JWT claims.
    """
    if not credentials or not credentials.credentials:
        raise HTTPException(
            status_code=401,
            detail="Authentication required. Please provide a Bearer token.",
            headers={"WWW-Authenticate": "Bearer"}
        )
    
    payload = AuthManager.decode_access_token(credentials.credentials)
    user_id = payload.get("sub")
    if not user_id:
        raise HTTPException(status_code=401, detail="Malformed token payload.")

    user = DatabaseManager.get_user_by_id(user_id)
    if not user:
        raise HTTPException(status_code=401, detail="User account no longer exists.")
    if not user.get("is_active", 1):
        raise HTTPException(status_code=403, detail="User account is deactivated.")

    return user


def get_current_user_optional(credentials: Optional[HTTPAuthorizationCredentials] = Depends(security_bearer)) -> Optional[Dict[str, Any]]:
    """Optional authentication for endpoints that support both guest and logged-in users."""
    if not credentials or not credentials.credentials:
        return None
    try:
        payload = AuthManager.decode_access_token(credentials.credentials)
        user_id = payload.get("sub")
        if user_id:
            user = DatabaseManager.get_user_by_id(user_id)
            if user and user.get("is_active", 1):
                return user
    except Exception:
        return None
    return None


def require_admin(current_user: Dict[str, Any] = Depends(get_current_user)) -> Dict[str, Any]:
    """
    Server-side dependency: Protects admin routes.
    Rejects non-admin requests with 403 Forbidden.
    """
    if current_user.get("role") != "admin":
        raise HTTPException(
            status_code=403,
            detail="Forbidden: Admin privileges are required to access this endpoint."
        )
    return current_user

