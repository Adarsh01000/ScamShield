# ScamShield AI 🛡️
### Enterprise Multi-Agent Cyber Defense & Threat Intelligence Platform
*Full Production Hardening • Shopify-Inspired White Canvas • DPDP Act 2023 & Section 66C/66D IT Act Compliant*

ScamShield AI is an enterprise-grade multi-agent cyber defense platform that ingests SMS, WhatsApp messages, emails, website URLs, and visual screenshots to detect fraudulent indicators, calculate an auditable 0–100 calibrated risk score, explain deceptive mechanisms, and generate statutory evidentiary dockets for the National Cybercrime Reporting Portal (1930 / cybercrime.gov.in).

---

## 🎨 Design System: Shopify-Inspired Clean White/Cream Canvas
Aligned with `DESIGN.md` and `README(1).md`:
- **Canvas Polarities**: Pure White (`#FFFFFF`) with warm editorial Cream (`#FBFBF5`) accents. All dark purple and gaudy neon gradients have been eliminated.
- **Typography**: Inter Variable / Neue Haas Grotesk font hierarchy with character-level `ss03` stylistic alternates.
- **Pill Button Hierarchy (`rounded.pill: 9999px`)**:
  - `button-primary-pill`: Solid `#000000` with high-contrast `#FFFFFF` text.
  - `button-outline-on-light`: Clean white background stroked in `#000000` or hairline `#E4E4E7`.
  - `button-aloe-pill`: Aloe-10 (`#C1FBD4`) transactional highlight badge.
- **Accessibility (WCAG 2.1 AAA Compliant)**:
  - Contrast ratio exceeding 21:1 on primary text (`#000000` on `#FFFFFF`).
  - High-visibility keyboard focus rings (`outline: 2px solid #000000; outline-offset: 2px;`).
  - Clear descriptive action labels on every button and form field.
  - Alt text for all logos, platform architecture diagrams, and QR codes.

---

## ⚖️ Legal, Privacy & Statutory Compliance Framework
- **Privacy Policy**: Full compliance with India's Digital Personal Data Protection (DPDP) Act 2023, EU GDPR, and CCPA.
- **Terms and Conditions**: Outlines acceptable usage, educational scope, and non-reliance disclaimers.
- **Cookie Policy & Session Storage**: Categorized into Strictly Necessary, Preferences, and Analytics. The Streamlit web console stores consent and session state in server-side `st.session_state`, while the FastAPI backend uses `Authorization: Bearer` JWTs (no browser tracking cookies are set).
- **Refund Policy**: 14-day money-back guarantee for unused API tier credits with pro-rata adjustments.
- **Form Consent & Data Minimization**: Mandatory opt-in checkbox in the UI (and `consent` enforcement on `/analyze/*` API routes). Automated PII scrubbing masks banking cards, Aadhaar, PAN, phone numbers, and emails before persistence.
- **Zero Fake Reviews & Trust Transparency**: Removed all fabricated quotes, artificial 5-star ratings, or unsupported claims like "100% scam proof". Displays reproducible benchmark metrics generated from the in-repo curated/synthetic evaluation datasets (`src/data/evaluation_dataset.py`, `src/data/url_dataset.py`).
- **Third-Party Embeds & Image Copyright**: Full transparency registry for fonts, CDNs, and custom open-source SVG assets.

---

## 🔒 20-Point Zero-Trust Security Architecture

1. **Secure API Keys**: Strictly loaded via `os.getenv` without exposing keys in frontend DOM or client responses.
2. **Hide All .env Files**: `.env*`, `*.db`, `*.sqlite`, secrets, and logs are strictly ignored in `.gitignore`.
3. **Never Hardcode Secrets**: Secret keys are never committed; safe fallbacks for development, environment injection for production.
4. **Add Authentication**: PBKDF2-HMAC-SHA256 password hashing with unique 16-byte salt and constant-time verification; HMAC-SHA256 JWT access tokens.
5. **Verify Permissions Server-Side**: Every protected route verifies JWT cryptographic signatures and claims server-side.
6. **Don't Trust Frontend User IDs**: `user_id` is extracted strictly from verified token claims, never from client parameters.
7. **Isolate User Data**: Multi-tenant database partitioning (`WHERE user_id = :id`) ensures users can only access their own scans.
8. **Lock Down Your Database**: SQLite engine configured with Write-Ahead Logging (WAL), foreign key constraints, and 100% parameterized queries.
9. **Secure Supabase & Storage (Optional Schema)**: Production SQL migration (`supabase/migrations/20261121_scamshield_rls_security.sql`) provides Row Level Security (RLS) policies for PostgreSQL/Supabase deployments; the local runtime uses SQLite.
10. **Protect Admin Routes**: Dedicated `/admin/metrics`, `/admin/users`, and `/admin/audit-logs` endpoints strictly enforce `role == "admin"` with 403 Forbidden guards.
11. **Disable Production Debug Mode**: FastAPI `debug=False` and Streamlit production configurations disable debug tracebacks.
12. **Hide Detailed Errors**: Unhandled exceptions return generic masked messages with traceable reference IDs (`ERR-XXXX`).
13. **Validate Inputs Server-Side**: Strict Pydantic models with length bounds, regex patterns, and protocol whitelists.
14. **Sanitize User Content**: HTML entity escaping (`html.escape`), non-printable control byte stripping, and Unicode NFKC normalization.
15. **Secure File Uploads**: Image format verification via Pillow magic bytes, strict 5 MB file size limit, and randomized UUID filenames.
16. **Prevent SQL Injection**: 100% parameterized SQL syntax (`?` and `:named_params`). Zero string formatting in queries.
17. **Rate-Limit Login and Signup**: In-memory sliding-window anti-brute-force limiter (max 5 attempts per 60s per IP hash).
18. **Rate Limit Tokens**: In-memory sliding-window request throttling (30 req/min) returning HTTP 429 Too Many Requests.
19. **Test as an Untrusted User**: Dedicated automated negative test suite (`tests/test_untrusted_user.py`) asserting 401/403/429/422 responses.
20. **AI Security Check**: Automated security audit verifier (`tests/test_security_audit.py`) validating all 20 security rules with 100% pass rate.

---

## 🏗️ Multi-Agent Pipeline Architecture

```
[ User Input: SMS / WhatsApp / Email / URL / Visual Screenshot ]
                         │
                         ▼
             [ Security Guard Layer ]
     (XSS Sanitizer • File Sandbox • SSRF Guard • PII Masking • Rate Limiter)
                         │
                         ▼
             [ Orchestrator Agent ]
          ┌──────────────┼──────────────┬──────────────┐
          ▼              ▼              ▼              ▼
    [ NLP Agent ]   [ URL Agent ]  [ OCR Agent ]  [ Vision Agent ]
          │              │              │              │
          └──────────────┼──────────────┴──────────────┘
                         ▼
                [ Evidence Agent ] (Deduplication & Normalization)
                         │
                         ▼
               [ Risk Fusion Agent ] (Calibrated 0-100 Score)
                         │
                         ▼
             [ Explanation Agent ] (Grounded in Verified Evidence)
                         │
                         ▼
        [ Streamlit Web Console & FastAPI REST Endpoints ]
```

---

## 📦 Setup & Installation

### 1. Activate Virtual Environment
On Windows PowerShell:
```powershell
.\venv\Scripts\activate
```

### 2. Install Dependencies
```powershell
pip install -r requirements.txt
```

### 3. Configure Environment Variables
Copy `.env.example` to `.env`:
```powershell
copy .env.example .env
```
Key configuration parameters:
```env
APP_NAME="ScamShield AI"
VERSION="1.0"
ENVIRONMENT="development"
DEBUG=false
SECRET_KEY="your-cryptographic-secret-key-32-chars-minimum"
DATABASE_URL="data/scamshield.db"
RATE_LIMIT_PER_MINUTE=30
AUTH_RATE_LIMIT_PER_MINUTE=5
```

---

## ⚡ Running the Applications

### 🖥️ Option 1: Launch Streamlit Web Console
```powershell
.\venv\Scripts\python -m streamlit run src/main.py --server.port=8501 --server.address=0.0.0.0
```
Open your browser at `http://localhost:8501`.

### 🚀 Option 2: Launch FastAPI REST Server
```powershell
.\venv\Scripts\python -m uvicorn src.api:app --host 127.0.0.1 --port 8000
```
API Documentation (Swagger UI): `http://127.0.0.1:8000/docs`

---

## 🧪 Running Automated Tests & Security Audits

Execute the comprehensive 66-test automated verification suite:
```powershell
.\venv\Scripts\python -m pytest tests/test_agents.py tests/test_multimodal.py tests/test_orchestrator.py tests/test_security.py tests/test_api.py tests/test_untrusted_user.py tests/test_security_audit.py -v
```

### Test Breakdown:
- `tests/test_agents.py`: NLP, URL, and Evidence agent unit tests.
- `tests/test_multimodal.py`: Cross-modal heuristic fusion tests.
- `tests/test_orchestrator.py`: Multi-agent pipeline routing tests.
- `tests/test_security.py`: XSS sanitization, URL validation, and PII redaction tests.
- `tests/test_api.py`: FastAPI REST endpoint validation and statutory compliance checks.
- `tests/test_untrusted_user.py`: Negative testing, untrusted user access, SQL injection defense, and tenant isolation.
- `tests/test_security_audit.py`: The 20-Point AI Security Hardening Audit verifier.

---

## 📜 Statutory Disclaimers
ScamShield AI provides automated technical risk assessment and preliminary threat triage. It does **not** substitute for official police reporting or certified judicial forensics. To report financial fraud or cybercrime in India, register immediately with the National Cybercrime Reporting Portal at [https://cybercrime.gov.in](https://cybercrime.gov.in) or call the national toll-free helpline **1930** (Sections 43, 66C, and 66D of the Information Technology Act, 2000).
