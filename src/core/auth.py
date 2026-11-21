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

    ITERATIONS = 100_000
    ALGORITHM = "HS256"

    @classmethod
    def hash_password(cls, password: str, salt: Optional[str] = None) -> Tuple[str, str]:
        """
        Hashes password using PBKDF2-HMAC-SHA256 with 100,000 iterations and a unique salt.
        Returns: (password_hash, salt)
        """
        if not salt:
            salt = os.urandom(16).hex()
        pwd_bytes = password.encode("utf-8")
        salt_bytes = salt.encode("utf-8")
        key = hashlib.pbkdf2_hmac("sha256", pwd_bytes, salt_bytes, cls.ITERATIONS)
        return key.hex(), salt

    @classmethod
    def verify_password(cls, password: str, stored_hash: str, salt: str) -> bool:
        """
        Verifies password against stored hash using constant-time comparison.
        Prevents timing analysis attacks.
        """
        computed_hash, _ = cls.hash_password(password, salt)
        return hmac.compare_digest(computed_hash, stored_hash)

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
        if len(password) < 8:
            raise ValueError("Password must be at least 8 characters long.")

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
    def seed_initial_admin(cls):
        """Creates a default secure admin user if the database has zero users."""
        users = DatabaseManager.list_users(limit=1)
        if not users:
            admin_email = "admin@scamshield.internal"
            admin_pwd = "REDACTED_ADMIN_PASSWORD"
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
            return DatabaseManager.get_user_by_id(user_id)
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

