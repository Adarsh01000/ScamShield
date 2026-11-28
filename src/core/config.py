import os
from dotenv import load_dotenv

load_dotenv()

_DEV_DEFAULT_SECRET_KEY = "scamshield-default-dev-secret-key-change-in-prod-2026"

class Settings:
    APP_NAME: str = os.getenv("APP_NAME", "ScamShield AI")
    VERSION: str = os.getenv("VERSION", "1.0")
    ENVIRONMENT: str = os.getenv("ENVIRONMENT", "development")
    DEBUG: bool = os.getenv("DEBUG", "false").lower() in ("true", "1", "yes")
    
    # Security & Authentication
    SECRET_KEY: str = os.getenv("SECRET_KEY") or os.urandom(32).hex()
    ACCESS_TOKEN_EXPIRE_MINUTES: int = int(os.getenv("ACCESS_TOKEN_EXPIRE_MINUTES", "60"))
    
    # Database Settings
    DATABASE_URL: str = os.getenv("DATABASE_URL", "data/scamshield.db")

    # CORS Origins (comma-separated list for production)
    CORS_ORIGINS: str = os.getenv("CORS_ORIGINS", "http://localhost:8501,http://127.0.0.1:8501")
    
    # Optional Supabase Integration
    SUPABASE_URL: str = os.getenv("SUPABASE_URL", "")
    SUPABASE_ANON_KEY: str = os.getenv("SUPABASE_ANON_KEY", "")
    SUPABASE_SERVICE_ROLE_KEY: str = os.getenv("SUPABASE_SERVICE_ROLE_KEY", "")
    
    # Rate Limiting & Throttling
    RATE_LIMIT_PER_MINUTE: int = int(os.getenv("RATE_LIMIT_PER_MINUTE", "30"))
    AUTH_RATE_LIMIT_PER_MINUTE: int = int(os.getenv("AUTH_RATE_LIMIT_PER_MINUTE", "5"))
    
    # Cookie & Session Security
    COOKIE_SECURE: bool = os.getenv("COOKIE_SECURE", "false").lower() in ("true", "1", "yes")
    COOKIE_SAMESITE: str = os.getenv("COOKIE_SAMESITE", "lax")
    
    # LLM Settings (Safely loaded without hardcoded secrets)
    GEMINI_API_KEY: str = os.getenv("GEMINI_API_KEY", "")
    GEMINI_MODEL: str = os.getenv("GEMINI_MODEL", "gemini-2.5-flash")
    
    # OCR Settings
    TESSERACT_CMD: str = os.getenv("TESSERACT_CMD", r"C:\Program Files\Tesseract-OCR\tesseract.exe")
    
    # Risk Fusion Configurable Weights
    WEIGHT_TEXT: float = float(os.getenv("WEIGHT_TEXT", "0.40"))
    WEIGHT_URL: float = float(os.getenv("WEIGHT_URL", "0.35"))
    WEIGHT_VISION: float = float(os.getenv("WEIGHT_VISION", "0.25"))
    CORRELATION_BOOST: float = float(os.getenv("CORRELATION_BOOST", "1.15"))
    
    # Risk Classification Thresholds
    THRESHOLD_LOW: float = 25.0
    THRESHOLD_MEDIUM: float = 50.0
    THRESHOLD_HIGH: float = 75.0

    @classmethod
    def validate_production_security(cls, env: str = None, secret_key: str = None) -> None:
        """Fail fast in production if SECRET_KEY is missing, weak, or uses the dev default."""
        active_env = (env if env is not None else cls.ENVIRONMENT).strip().lower()
        active_key = secret_key if secret_key is not None else cls.SECRET_KEY
        if active_env == "production":
            if not active_key or active_key == _DEV_DEFAULT_SECRET_KEY or len(active_key) < 32:
                raise RuntimeError(
                    "SECURITY ERROR: Production mode requires a strong SECRET_KEY (>= 32 chars) via environment."
                )

Settings.validate_production_security()
settings = Settings()
