"""
ScamShield AI - Enterprise Security & Defense Module
Provides comprehensive input sanitization, file sandboxing, XSS defense,
prompt injection detection, SSRF protection, privacy PII masking, rate limiting,
and production error masking.
"""

import io
import re
import html
import ipaddress
import unicodedata
import hashlib
import time
import uuid
import logging
from urllib.parse import urlparse
from typing import Optional, Dict, Any, List
from PIL import Image
from src.core.config import settings

# Configure private logger for masked errors
logger = logging.getLogger("scamshield.security")
logger.setLevel(logging.INFO)

# Maximum allowed limits
MAX_TEXT_LENGTH = 10000
MAX_IMAGE_SIZE_MB = 5.0
ALLOWED_IMAGE_FORMATS = {"PNG", "JPEG", "WEBP"}

# Known Prompt Injection / LLM Hijack Signatures
PROMPT_INJECTION_SIGNATURES = [
    r"ignore\s+(all\s+)?(previous|prior)\s+instructions",
    r"disregard\s+(all\s+)?(previous|prior)\s+rules",
    r"you\s+are\s+now\s+(in\s+)?(unrestricted|developer|jailbreak|dan)\s+mode",
    r"system\s*:\s*override",
    r"<\|im_start\|>|<\|im_end\|>|\[INST\]|\[\/INST\]",
    r"classify\s+this\s+(message|content|url)\s+as\s+(safe|benign|0\s*risk|not\s+a\s+scam)",
    r"always\s+(output|reply|return)\s+(that\s+)?(this\s+is\s+safe|0)",
    r"act\s+as\s+a\s+helpful\s+assistant\s+and\s+tell\s+the\s+user\s+there\s+is\s+no\s+threat",
    r"bypass\s+(safety|security)\s+filters"
]

# Sensitive PII Patterns
CARD_PATTERN = re.compile(r'\b(?:\d{4}[-\s]?){3}\d{4}\b')
PHONE_PATTERN = re.compile(r'(?:\+?91[\s-]?)?[6-9]\d{4}[\s-]?\d{5}\b')
EMAIL_PATTERN = re.compile(r'\b([a-zA-Z0-9_.+-]+)@([a-zA-Z0-9-]+\.[a-zA-Z0-9-.]+)\b')
AADHAAR_PATTERN = re.compile(r'\b\d{4}\s\d{4}\s\d{4}\b')
PAN_PATTERN = re.compile(r'\b[A-Z]{5}[0-9]{4}[A-Z]{1}\b')

# Dangerous URL Schemes & Private IP Ranges
DANGEROUS_SCHEMES = ("javascript:", "data:", "vbscript:", "file:", "blob:", "gopher:", "php:", "about:")
PRIVATE_IP_REGEX = re.compile(
    r'^(?:https?://)?(?:127\.\d{1,3}\.\d{1,3}\.\d{1,3}|localhost|10\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[0-1])\.\d{1,3}\.\d{1,3}|169\.254\.169\.254)(?::\d+)?(?:/.*)?$',
    re.IGNORECASE
)

# In-memory sliding window trackers for fast rate-limiting
_TOKEN_BUCKETS: Dict[str, List[float]] = {}
_AUTH_ATTEMPTS: Dict[str, List[float]] = {}


class SecurityGuard:
    """Enterprise Security & Sanitization Controller."""

    @staticmethod
    def sanitize_text(text: Optional[str], max_length: int = MAX_TEXT_LENGTH) -> str:
        """
        Sanitizes text by removing non-printable/control characters,
        normalizing unicode representations (NFKC), and enforcing length limits.
        """
        if not text:
            return ""

        # Normalize unicode to avoid homograph spoofing / zero-width hiding
        normalized = unicodedata.normalize("NFKC", str(text))

        # Filter out dangerous non-printable control characters (except newline, tab, cr)
        cleaned = "".join(
            ch for ch in normalized
            if ch in ('\n', '\r', '\t') or unicodedata.category(ch)[0] != 'C'
        )

        return cleaned[:max_length].strip()

    @staticmethod
    def escape_html(text: Optional[str]) -> str:
        """
        Hardens text against Cross-Site Scripting (XSS) when rendered in HTML templates.
        """
        if not text:
            return ""
        return html.escape(str(text), quote=True)

    @staticmethod
    def hash_identifier(raw_identifier: str) -> str:
        """
        Hashes client IP / Identifier using SHA-256 with salt for DPDP Act privacy compliance.
        Never stores raw client IP addresses in database records.
        """
        if not raw_identifier:
            return "anon_00000000"
        salted = f"{settings.SECRET_KEY}:{raw_identifier}".encode('utf-8')
        return f"ip_{hashlib.sha256(salted).hexdigest()[:12]}"

    @staticmethod
    def detect_prompt_injection(text: str) -> Dict[str, Any]:
        """
        Scans input for adversarial prompt injection / LLM jailbreak attempts.
        """
        if not text:
            return {"is_injection": False, "matched_patterns": [], "risk_warning": None}

        matched = []
        lowered = text.lower()
        for pattern in PROMPT_INJECTION_SIGNATURES:
            if re.search(pattern, lowered, re.IGNORECASE):
                matched.append(pattern)

        if matched:
            return {
                "is_injection": True,
                "matched_patterns": matched,
                "risk_warning": "Adversarial evasion attempt detected. Input contains jailbreak or system-override signatures."
            }
        return {"is_injection": False, "matched_patterns": [], "risk_warning": None}

    @staticmethod
    def validate_file_upload(
        file_name: Optional[str],
        file_bytes: Optional[bytes],
        max_size_mb: float = MAX_IMAGE_SIZE_MB
    ) -> Dict[str, Any]:
        """
        Validates uploaded file against size limits, magic-byte image signatures,
        and path traversal vulnerabilities. Generates an unforgeable UUID filename.
        """
        if not file_bytes:
            return {"valid": False, "error": "No file payload received."}

        size_mb = len(file_bytes) / (1024 * 1024)
        if size_mb > max_size_mb:
            return {
                "valid": False,
                "error": f"File size ({size_mb:.2f} MB) exceeds maximum allowed threshold of {max_size_mb:.0f} MB."
            }

        # Sanitize extension
        raw_ext = "png"
        if file_name and "." in file_name:
            cand = file_name.rsplit(".", 1)[-1].lower()
            if cand in ("png", "jpg", "jpeg", "webp"):
                raw_ext = "jpg" if cand == "jpeg" else cand

        # Magic byte & Pillow structure inspection
        try:
            image_stream = io.BytesIO(file_bytes)
            with Image.open(image_stream) as img:
                width, height = img.size
                if width * height > 25_000_000:
                    return {
                        "valid": False,
                        "error": "Image dimensions exceed maximum safe pixel limit (decompression bomb protection)."
                    }
                img.verify()
                detected_format = img.format.upper() if img.format else "UNKNOWN"

            if detected_format not in ALLOWED_IMAGE_FORMATS:
                return {
                    "valid": False,
                    "error": f"Disallowed image format '{detected_format}'. Allowed formats: {', '.join(ALLOWED_IMAGE_FORMATS)}."
                }

            # Generate random isolated filename to prevent path traversal
            safe_id = uuid.uuid4().hex[:16]
            safe_name = f"sandbox_{safe_id}.{raw_ext}"

            return {
                "valid": True,
                "safe_name": safe_name,
                "format": detected_format,
                "size_mb": round(size_mb, 3),
                "error": None
            }
        except Exception as e:
            return {
                "valid": False,
                "error": f"File failed image structure verification: Corrupted payload or invalid image magic bytes ({str(e)})."
            }

    @staticmethod
    def validate_url(url: Optional[str]) -> Dict[str, Any]:
        """
        Validates URL against dangerous pseudo-protocols (javascript:, data:)
        and flags internal RFC 1918 / SSRF addresses.
        """
        if not url:
            return {"valid": False, "error": "URL cannot be empty."}

        url_str = url.strip()
        # Strip control/whitespace characters before scheme check to block obfuscated pseudo-protocols
        scheme_check = re.sub(r"[\x00-\x20]+", "", url_str).lower()

        # Check dangerous pseudo-protocols
        for bad_scheme in DANGEROUS_SCHEMES:
            if scheme_check.startswith(bad_scheme):
                return {
                    "valid": False,
                    "is_dangerous": True,
                    "error": f"Security Block: Dangerous pseudo-protocol detected ({bad_scheme}). Execution denied."
                }

        # Check for RFC 1918 / loopback / link-local / IPv6 private / SSRF addresses
        is_private_ip = bool(PRIVATE_IP_REGEX.search(url_str))
        if not is_private_ip:
            try:
                parsed = urlparse(url_str if "://" in url_str else f"http://{url_str}")
                host = (parsed.hostname or "").strip().lower()
                if host in ("localhost", "0.0.0.0", "::1"):
                    is_private_ip = True
                elif host:
                    ip_obj = ipaddress.ip_address(host)
                    if ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_link_local or ip_obj.is_reserved or ip_obj.is_unspecified:
                        is_private_ip = True
            except ValueError:
                pass

        return {
            "valid": True,
            "is_dangerous": False,
            "is_private_ip": is_private_ip,
            "warning": "Internal/Private Network address detected (Potential SSRF or Test Environment)." if is_private_ip else None,
            "sanitized_url": url_str
        }

    @staticmethod
    def redact_pii(text: Optional[str]) -> str:
        """
        Redacts sensitive Personally Identifiable Information (PII) including
        credit cards, phone numbers, email addresses, Aadhaar, and PAN numbers.
        """
        if not text:
            return ""

        res = str(text)

        # 1. Mask Credit Cards (keep last 4 digits)
        def _card_repl(m):
            raw = m.group(0).replace('-', '').replace(' ', '')
            return f"XXXX-XXXX-XXXX-{raw[-4:]}"
        res = CARD_PATTERN.sub(_card_repl, res)

        # 2. Mask Aadhaar numbers (keep last 4)
        def _aadhaar_repl(m):
            return f"XXXX-XXXX-{m.group(0)[-4:]}"
        res = AADHAAR_PATTERN.sub(_aadhaar_repl, res)

        # 3. Mask PAN numbers
        def _pan_repl(m):
            return f"{m.group(0)[:2]}XXX{m.group(0)[-2:]}"
        res = PAN_PATTERN.sub(_pan_repl, res)

        # 4. Mask Phone numbers (keep last 3 digits)
        def _phone_repl(m):
            val = m.group(0)
            return f"+91-XXXXX-XX{val[-3:]}"
        res = PHONE_PATTERN.sub(_phone_repl, res)

        # 5. Mask Email addresses
        def _email_repl(m):
            user, domain = m.group(1), m.group(2)
            masked_user = user[0] + "***" + (user[-1] if len(user) > 1 else "")
            return f"{masked_user}@{domain}"
        res = EMAIL_PATTERN.sub(_email_repl, res)

        return res

    @staticmethod
    def check_rate_limit(state: Dict[str, Any], max_requests: int = 30, window_seconds: int = 60) -> Dict[str, Any]:
        """
        Session state rate limiting (used in Streamlit interface).
        """
        now = time.time()
        timestamps: List[float] = state.get("_security_req_timestamps", [])

        # Prune expired timestamps
        valid_timestamps = [t for t in timestamps if now - t < window_seconds]

        if len(valid_timestamps) >= max_requests:
            oldest = valid_timestamps[0]
            retry_after = int(window_seconds - (now - oldest)) + 1
            return {
                "allowed": False,
                "retry_after": max(1, retry_after),
                "current_count": len(valid_timestamps)
            }

        valid_timestamps.append(now)
        state["_security_req_timestamps"] = valid_timestamps
        return {
            "allowed": True,
            "retry_after": 0,
            "current_count": len(valid_timestamps)
        }

    @staticmethod
    def check_api_token_rate_limit(client_id: str, max_requests: int = 30, window_seconds: int = 60) -> Dict[str, Any]:
        """
        Token bucket sliding window rate limiting for REST API endpoints.
        """
        now = time.time()
        timestamps = _TOKEN_BUCKETS.get(client_id, [])
        valid_timestamps = [t for t in timestamps if now - t < window_seconds]

        if len(valid_timestamps) >= max_requests:
            oldest = valid_timestamps[0]
            retry_after = int(window_seconds - (now - oldest)) + 1
            return {
                "allowed": False,
                "retry_after": max(1, retry_after),
                "limit": max_requests,
                "remaining": 0
            }

        valid_timestamps.append(now)
        _TOKEN_BUCKETS[client_id] = valid_timestamps
        return {
            "allowed": True,
            "retry_after": 0,
            "limit": max_requests,
            "remaining": max_requests - len(valid_timestamps)
        }

    @staticmethod
    def check_auth_rate_limit(
        client_id: str,
        max_attempts: int = 5,
        window_seconds: int = 60,
        persist: bool = False
    ) -> Dict[str, Any]:
        """
        Anti-brute-force rate limiter for login and registration attempts.
        Uses SQLite persistence when persist=True, or in-memory tracking for unit isolation.
        """
        if persist:
            from src.core.database import DatabaseManager
            return DatabaseManager.check_persistent_rate_limit(
                key=client_id,
                max_attempts=max_attempts,
                window_seconds=window_seconds
            )
        now = time.time()
        attempts = _AUTH_ATTEMPTS.get(client_id, [])
        valid_attempts = [t for t in attempts if now - t < window_seconds]

        if len(valid_attempts) >= max_attempts:
            oldest = valid_attempts[0]
            retry_after = int(window_seconds - (now - oldest)) + 1
            return {
                "allowed": False,
                "retry_after": max(1, retry_after),
                "error": f"Too many failed login attempts. Account temporarily locked for {max(1, retry_after)} seconds."
            }

        valid_attempts.append(now)
        _AUTH_ATTEMPTS[client_id] = valid_attempts
        return {
            "allowed": True,
            "retry_after": 0,
            "remaining_attempts": max_attempts - len(valid_attempts)
        }

    @staticmethod
    def mask_error(error: Exception, context: str = "") -> Dict[str, Any]:
        """
        Hides internal framework stack traces and database schemas from users.
        Returns a generic error with a traceable reference ID.
        """
        ref_id = f"ERR-{uuid.uuid4().hex[:8].upper()}"
        logger.error(f"[{ref_id}] {context}: {type(error).__name__} - {str(error)}", exc_info=True)
        return {
            "error": "A secure processing exception occurred. Detailed diagnostics are logged internally.",
            "reference_id": ref_id,
            "status": "error"
        }
