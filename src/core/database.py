"""
ScamShield AI - Secure Database & Multi-Tenant Data Isolation Engine
Enforces 100% parameterized SQL queries, WAL concurrency, foreign key constraints,
and strict multi-tenant user data isolation.
"""

import sqlite3
import os
import json
import uuid
import datetime
from typing import Optional, Dict, Any, List
from pathlib import Path
from src.core.config import settings

# Database file location
DB_PATH = Path(settings.DATABASE_URL)
if not DB_PATH.is_absolute():
    # Resolve relative to project root
    ROOT_DIR = Path(__file__).resolve().parent.parent.parent
    DB_PATH = ROOT_DIR / settings.DATABASE_URL


class DatabaseManager:
    """Manages locked-down database connections and secure query execution."""

    @classmethod
    def get_connection(cls) -> sqlite3.Connection:
        """Returns a hardened SQLite connection with foreign keys and WAL mode."""
        DB_PATH.parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(str(DB_PATH), timeout=10.0, check_same_thread=False)
        conn.row_factory = sqlite3.Row
        
        # Security & Integrity Pragmas
        conn.execute("PRAGMA foreign_keys = ON;")
        conn.execute("PRAGMA journal_mode = WAL;")
        conn.execute("PRAGMA synchronous = NORMAL;")
        return conn

    @classmethod
    def init_db(cls):
        """Initializes tables with strict schemas and indices."""
        conn = cls.get_connection()
        try:
            with conn:
                # 1. Users Table (Role-based access control)
                conn.execute("""
                CREATE TABLE IF NOT EXISTS users (
                    id TEXT PRIMARY KEY,
                    email TEXT UNIQUE NOT NULL COLLATE NOCASE,
                    password_hash TEXT NOT NULL,
                    salt TEXT NOT NULL,
                    role TEXT NOT NULL DEFAULT 'user',
                    created_at TEXT NOT NULL,
                    last_login TEXT,
                    is_active INTEGER NOT NULL DEFAULT 1
                );
                """)
                conn.execute("CREATE INDEX IF NOT EXISTS idx_users_email ON users(email);")

                # 2. Scans Table (Multi-tenant isolated by user_id)
                conn.execute("""
                CREATE TABLE IF NOT EXISTS scans (
                    id TEXT PRIMARY KEY,
                    user_id TEXT NOT NULL,
                    modality TEXT NOT NULL,
                    content_preview TEXT NOT NULL,
                    risk_score REAL NOT NULL,
                    risk_level TEXT NOT NULL,
                    indicators_json TEXT NOT NULL,
                    evidences_json TEXT NOT NULL,
                    explanation TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    client_ip_hash TEXT NOT NULL,
                    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
                );
                """)
                conn.execute("CREATE INDEX IF NOT EXISTS idx_scans_user_id ON scans(user_id);")
                conn.execute("CREATE INDEX IF NOT EXISTS idx_scans_created ON scans(created_at);")

                # 3. Security Audit Logs Table
                conn.execute("""
                CREATE TABLE IF NOT EXISTS audit_logs (
                    id TEXT PRIMARY KEY,
                    user_id TEXT,
                    action TEXT NOT NULL,
                    ip_hash TEXT NOT NULL,
                    status_code INTEGER,
                    timestamp TEXT NOT NULL,
                    metadata_json TEXT
                );
                """)
                conn.execute("CREATE INDEX IF NOT EXISTS idx_audit_timestamp ON audit_logs(timestamp);")

                # 4. Auth & API Rate Limits Table
                conn.execute("""
                CREATE TABLE IF NOT EXISTS rate_limits (
                    key TEXT PRIMARY KEY,
                    count INTEGER NOT NULL DEFAULT 1,
                    first_attempt REAL NOT NULL,
                    locked_until REAL NOT NULL DEFAULT 0.0
                );
                """)

                # 5. Revoked JWT Tokens Table (jti denylist)
                conn.execute("""
                CREATE TABLE IF NOT EXISTS revoked_tokens (
                    jti TEXT PRIMARY KEY,
                    expires_at REAL NOT NULL
                );
                """)
                conn.execute("CREATE INDEX IF NOT EXISTS idx_revoked_exp ON revoked_tokens(expires_at);")
        finally:
            conn.close()

    # -------------------------------------------------------------------------
    # USER DATA OPERATIONS (Parameterized & Isolated)
    # -------------------------------------------------------------------------

    @classmethod
    def create_user(cls, email: str, password_hash: str, salt: str, role: str = "user") -> Dict[str, Any]:
        """Creates a new user record using parameterized SQL."""
        user_id = str(uuid.uuid4())
        now = datetime.datetime.now(datetime.timezone.utc).isoformat()
        conn = cls.get_connection()
        try:
            with conn:
                conn.execute(
                    "INSERT INTO users (id, email, password_hash, salt, role, created_at, is_active) "
                    "VALUES (?, ?, ?, ?, ?, ?, 1);",
                    (user_id, email.strip().lower(), password_hash, salt, role, now)
                )
            return {
                "id": user_id,
                "email": email.strip().lower(),
                "role": role,
                "created_at": now
            }
        finally:
            conn.close()

    @classmethod
    def get_user_by_email(cls, email: str) -> Optional[Dict[str, Any]]:
        """Retrieves user by email using parameterized query."""
        conn = cls.get_connection()
        try:
            cursor = conn.cursor()
            cursor.execute(
                "SELECT id, email, password_hash, salt, role, is_active, created_at, last_login "
                "FROM users WHERE email = ? LIMIT 1;",
                (email.strip().lower(),)
            )
            row = cursor.fetchone()
            if row:
                return dict(row)
            return None
        finally:
            conn.close()

    @classmethod
    def get_user_by_id(cls, user_id: str) -> Optional[Dict[str, Any]]:
        """Retrieves user by ID using parameterized query."""
        conn = cls.get_connection()
        try:
            cursor = conn.cursor()
            cursor.execute(
                "SELECT id, email, role, is_active, created_at, last_login "
                "FROM users WHERE id = ? LIMIT 1;",
                (user_id,)
            )
            row = cursor.fetchone()
            if row:
                return dict(row)
            return None
        finally:
            conn.close()

    @classmethod
    def update_last_login(cls, user_id: str):
        """Updates user's last login timestamp."""
        now = datetime.datetime.now(datetime.timezone.utc).isoformat()
        conn = cls.get_connection()
        try:
            with conn:
                conn.execute(
                    "UPDATE users SET last_login = ? WHERE id = ?;",
                    (now, user_id)
                )
        finally:
            conn.close()

    @classmethod
    def list_users(cls, limit: int = 50) -> List[Dict[str, Any]]:
        """Admin query: List recent users without leaking password hashes."""
        conn = cls.get_connection()
        try:
            cursor = conn.cursor()
            cursor.execute(
                "SELECT id, email, role, is_active, created_at, last_login "
                "FROM users ORDER BY created_at DESC LIMIT ?;",
                (limit,)
            )
            return [dict(r) for r in cursor.fetchall()]
        finally:
            conn.close()

    # -------------------------------------------------------------------------
    # MULTI-TENANT SCAN ISOLATION (Never trust frontend user IDs)
    # -------------------------------------------------------------------------

    @classmethod
    def record_scan(
        cls,
        user_id: str,
        modality: str,
        content_preview: str,
        risk_score: float,
        risk_level: str,
        indicators: List[str],
        evidences: List[Dict[str, Any]],
        explanation: str,
        client_ip_hash: str
    ) -> str:
        """Stores a scan strictly partitioned under the verified user_id."""
        scan_id = str(uuid.uuid4())
        now = datetime.datetime.now(datetime.timezone.utc).isoformat()
        conn = cls.get_connection()
        try:
            with conn:
                conn.execute(
                    "INSERT INTO scans (id, user_id, modality, content_preview, risk_score, "
                    "risk_level, indicators_json, evidences_json, explanation, created_at, client_ip_hash) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);",
                    (
                        scan_id,
                        user_id,
                        modality,
                        content_preview[:300],
                        risk_score,
                        risk_level,
                        json.dumps(indicators),
                        json.dumps(evidences),
                        explanation,
                        now,
                        client_ip_hash
                    )
                )
            return scan_id
        finally:
            conn.close()

    @classmethod
    def get_user_scans(cls, verified_user_id: str, limit: int = 50) -> List[Dict[str, Any]]:
        """
        Isolates user data: Returns scans strictly belonging to the authenticated user.
        Frontend user ID is never trusted; verified_user_id is extracted server-side.
        """
        conn = cls.get_connection()
        try:
            cursor = conn.cursor()
            cursor.execute(
                "SELECT id, user_id, modality, content_preview, risk_score, risk_level, "
                "indicators_json, evidences_json, explanation, created_at "
                "FROM scans WHERE user_id = ? ORDER BY created_at DESC LIMIT ?;",
                (verified_user_id, limit)
            )
            rows = cursor.fetchall()
            results = []
            for r in rows:
                item = dict(r)
                item["indicators"] = json.loads(item.pop("indicators_json", "[]"))
                item["evidences"] = json.loads(item.pop("evidences_json", "[]"))
                results.append(item)
            return results
        finally:
            conn.close()

    @classmethod
    def get_scan_by_id(cls, scan_id: str, verified_user_id: str, is_admin: bool = False) -> Optional[Dict[str, Any]]:
        """
        Retrieves a single scan, enforcing multi-tenant isolation.
        Non-admins can NEVER view scans belonging to another user.
        """
        conn = cls.get_connection()
        try:
            cursor = conn.cursor()
            if is_admin:
                cursor.execute(
                    "SELECT id, user_id, modality, content_preview, risk_score, risk_level, "
                    "indicators_json, evidences_json, explanation, created_at "
                    "FROM scans WHERE id = ? LIMIT 1;",
                    (scan_id,)
                )
            else:
                cursor.execute(
                    "SELECT id, user_id, modality, content_preview, risk_score, risk_level, "
                    "indicators_json, evidences_json, explanation, created_at "
                    "FROM scans WHERE id = ? AND user_id = ? LIMIT 1;",
                    (scan_id, verified_user_id)
                )
            row = cursor.fetchone()
            if not row:
                return None
            item = dict(row)
            item["indicators"] = json.loads(item.pop("indicators_json", "[]"))
            item["evidences"] = json.loads(item.pop("evidences_json", "[]"))
            return item
        finally:
            conn.close()

    @classmethod
    def delete_user_scans(cls, verified_user_id: str) -> int:
        """Enforces Right to Erasure (DPDP Act): Deletes all scans for this user."""
        conn = cls.get_connection()
        try:
            with conn:
                cursor = conn.cursor()
                cursor.execute("DELETE FROM scans WHERE user_id = ?;", (verified_user_id,))
                return cursor.rowcount
        finally:
            conn.close()

    # -------------------------------------------------------------------------
    # AUDIT LOGGING & SYSTEM STATS
    # -------------------------------------------------------------------------

    @classmethod
    def log_audit(cls, user_id: Optional[str], action: str, ip_hash: str, status_code: int = 200, metadata: Optional[Dict[str, Any]] = None):
        """Inserts an immutable audit log entry."""
        log_id = str(uuid.uuid4())
        now = datetime.datetime.now(datetime.timezone.utc).isoformat()
        conn = cls.get_connection()
        try:
            with conn:
                conn.execute(
                    "INSERT INTO audit_logs (id, user_id, action, ip_hash, status_code, timestamp, metadata_json) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?);",
                    (log_id, user_id, action, ip_hash, status_code, now, json.dumps(metadata or {}))
                )
        finally:
            conn.close()

    @classmethod
    def get_audit_logs(cls, limit: int = 100) -> List[Dict[str, Any]]:
        """Admin query: Retrieve recent audit logs."""
        conn = cls.get_connection()
        try:
            cursor = conn.cursor()
            cursor.execute(
                "SELECT id, user_id, action, ip_hash, status_code, timestamp, metadata_json "
                "FROM audit_logs ORDER BY timestamp DESC LIMIT ?;",
                (limit,)
            )
            return [dict(r) for r in cursor.fetchall()]
        finally:
            conn.close()

    @classmethod
    def get_admin_metrics(cls) -> Dict[str, Any]:
        """Calculates system metrics for protected admin dashboard."""
        conn = cls.get_connection()
        try:
            cursor = conn.cursor()
            cursor.execute("SELECT COUNT(*) FROM users;")
            total_users = cursor.fetchone()[0]

            cursor.execute("SELECT COUNT(*) FROM scans;")
            total_scans = cursor.fetchone()[0]

            cursor.execute("SELECT COUNT(*) FROM scans WHERE risk_level IN ('high', 'critical');")
            threats_detected = cursor.fetchone()[0]

            cursor.execute("SELECT COUNT(*) FROM audit_logs;")
            total_audits = cursor.fetchone()[0]

            return {
                "total_users": total_users,
                "total_scans": total_scans,
                "threats_detected": threats_detected,
                "total_audits": total_audits
            }
        finally:
            conn.close()

    # -------------------------------------------------------------------------
    # JWT REVOCATION & PERSISTENT RATE LIMITING
    # -------------------------------------------------------------------------

    @classmethod
    def revoke_token(cls, jti: str, expires_at: float) -> None:
        """Persists a revoked JWT ID until its natural expiration."""
        if not jti:
            return
        import time as _time
        conn = cls.get_connection()
        try:
            with conn:
                conn.execute("DELETE FROM revoked_tokens WHERE expires_at < ?;", (_time.time(),))
                conn.execute(
                    "INSERT OR REPLACE INTO revoked_tokens (jti, expires_at) VALUES (?, ?);",
                    (jti, float(expires_at))
                )
        finally:
            conn.close()

    @classmethod
    def is_token_revoked(cls, jti: str) -> bool:
        """Checks whether a JWT ID has been revoked."""
        if not jti:
            return False
        conn = cls.get_connection()
        try:
            row = conn.execute("SELECT 1 FROM revoked_tokens WHERE jti = ? LIMIT 1;", (jti,)).fetchone()
            return row is not None
        finally:
            conn.close()

    @classmethod
    def check_persistent_rate_limit(cls, key: str, max_attempts: int = 5, window_seconds: int = 60) -> Dict[str, Any]:
        """SQLite-backed sliding-window rate limiter for auth endpoints."""
        import time as _time
        now = _time.time()
        conn = cls.get_connection()
        try:
            with conn:
                row = conn.execute(
                    "SELECT count, first_attempt, locked_until FROM rate_limits WHERE key = ? LIMIT 1;",
                    (key,)
                ).fetchone()
                if row:
                    count, first_attempt, locked_until = row["count"], row["first_attempt"], row["locked_until"]
                    if locked_until > now:
                        retry_after = max(1, int(locked_until - now) + 1)
                        return {
                            "allowed": False,
                            "retry_after": retry_after,
                            "error": f"Too many failed login attempts. Account temporarily locked for {retry_after} seconds."
                        }
                    if now - first_attempt >= window_seconds:
                        count = 1
                        first_attempt = now
                        locked_until = 0.0
                    else:
                        count += 1
                        if count > max_attempts:
                            locked_until = first_attempt + window_seconds
                            retry_after = max(1, int(locked_until - now) + 1)
                            conn.execute(
                                "UPDATE rate_limits SET count = ?, locked_until = ? WHERE key = ?;",
                                (count, locked_until, key)
                            )
                            return {
                                "allowed": False,
                                "retry_after": retry_after,
                                "error": f"Too many failed login attempts. Account temporarily locked for {retry_after} seconds."
                            }
                    conn.execute(
                        "UPDATE rate_limits SET count = ?, first_attempt = ?, locked_until = ? WHERE key = ?;",
                        (count, first_attempt, locked_until, key)
                    )
                    return {"allowed": True, "retry_after": 0, "remaining_attempts": max(0, max_attempts - count)}
                else:
                    conn.execute(
                        "INSERT INTO rate_limits (key, count, first_attempt, locked_until) VALUES (?, 1, ?, 0.0);",
                        (key, now)
                    )
                    return {"allowed": True, "retry_after": 0, "remaining_attempts": max_attempts - 1}
        finally:
            conn.close()

# Auto-initialize on import
DatabaseManager.init_db()

