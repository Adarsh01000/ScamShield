"""
ScamShield AI - Legal, Privacy, Compliance & Trust Governance Module
Compliant with Digital Personal Data Protection (DPDP) Act 2023 (India),
General Data Protection Regulation (GDPR), and CCPA.
"""

from typing import Dict, Any, List
import datetime
import uuid

COMPLIANCE_METADATA = {
    "frameworks": ["DPDP Act 2023", "GDPR (EU 2016/679)", "CCPA", "IT Act 2000 (Sec 66C/66D)"],
    "version": "2026.1",
    "last_updated": "2026-11-21",
    "grievance_officer": "Grievance Redressal Officer, ScamShield AI Defense Labs",
    "contact_email": "grievance@scamshield-defense.internal",
    "jurisdiction": "Bengaluru, Karnataka, Republic of India"
}

PRIVACY_POLICY_TEXT = """
# Privacy Policy — ScamShield AI

**Effective Date:** November 21, 2026  
**Governing Laws:** Digital Personal Data Protection Act, 2023 (India) | General Data Protection Regulation (GDPR) | California Consumer Privacy Act (CCPA)

### 1. Data Controller Identity
ScamShield AI Cyber Defense Labs ("ScamShield AI", "we", "us", or "our") provides multi-modal threat intelligence, phishing classification, and evidentiary cybercrime triage. 

### 2. Principles of Data Minimization & Necessary Data Only
We strictly enforce the principle of **Data Minimization**. We never collect personal phone books, location telemetry, device contacts, or extraneous browser history. We only process:
- Suspect content explicitly submitted by you (SMS copy, email excerpt, web URL, or visual screenshot).
- Account authentication credentials (email and salted password hash) for authenticated registered users.
- Anonymized technical telemetry (request timestamp, status codes, and hashed client IP for rate limiting).

### 3. Automated PII Redaction
Prior to persisting or passing any suspect payload to our analysis pipeline, our proprietary **SecurityGuard** engine automatically redacts:
- Banking Card Numbers (masked to last 4 digits)
- Aadhaar Numbers (masked to last 4 digits)
- Permanent Account Numbers / PAN (masked with partial hashes)
- Mobile Numbers (masked to last 3 digits)
- Email Addresses (masked username domains)

### 4. Lawful Basis for Processing
- **Explicit Consent (Section 6, DPDP Act 2023):** Provided when you submit an incident through our forms.
- **Legitimate Security Interest:** Real-time containment of cyber attacks, phishing defense, and forensic triage.

### 5. Data Retention & Erasure Rights
- **Guest / Unauthenticated Scans:** Processed entirely in memory and automatically discarded after session termination.
- **Authenticated Scans:** Stored strictly in isolated, tenant-partitioned user records.
- **Right to Erasure (Forget Me):** Authenticated users can purge their entire scan history instantly via the User Dashboard or by contacting our Grievance Officer.

### 6. Third-Party Sharing & Storage Security
We do **not** sell, rent, or monetize user data. The local runtime persists records in an isolated SQLite database using parameterized queries; an optional PostgreSQL/Supabase Row Level Security (RLS) migration is also included for cloud deployments.
"""

TERMS_AND_CONDITIONS_TEXT = """
# Terms and Conditions of Service

**Effective Date:** November 21, 2026

### 1. Scope and Nature of Service
ScamShield AI is an autonomous, multi-agent cyber defense research and technical triage application. It is designed to assist citizens, enterprise analysts, and students in identifying indicators of phishing, smishing, and social engineering fraud.

### 2. Statutory Non-Reliance & Official Reporting Notice
ScamShield AI provides preliminary technical risk assessment based on machine learning heuristics. **It does NOT replace official judicial forensics or statutory law enforcement agencies.** 
- In the event of financial fraud or cybercrime, users are statutorily required to file a report directly with the **National Cybercrime Reporting Portal** at [https://cybercrime.gov.in](https://cybercrime.gov.in) or dial national toll-free helpline **1930** immediately.
- Statutory references: Sections 43, 66C, and 66D of the Information Technology Act, 2000.

### 3. Permitted & Prohibited Use
- **Permitted Use:** Investigating suspicious communications directed at you; evaluating URLs for phishing; academic research and viva voce demonstrations.
- **Prohibited Conduct:** You shall not use this service to reverse engineer malicious payloads, perform automated Distributed Denial of Service (DDoS) attacks, scrape server endpoints, or attempt prompt injection against backend agents.

### 4. Limitation of Liability
The software is provided "as is", without warranty of any kind, express or implied. Under no circumstances shall ScamShield AI or its developers be liable for direct, indirect, incidental, or consequential damages resulting from cyber incidents.
"""

COOKIE_POLICY_TEXT = """
# Cookie Policy

**Last Updated:** November 21, 2026

### 1. What Are Cookies?
Cookies and local storage tokens are small text files placed on your device to ensure reliable, secure web operation.

### 2. Categorization of Session & Consent Tokens
Note: In the local Streamlit runtime, session state and consent preferences are held in server-side `st.session_state`, and the FastAPI REST API authenticates via `Authorization: Bearer` headers rather than setting browser cookies.
1. **Strictly Necessary (Essential):**
   - `_scamshield_session`: Maintains your active UI state across tabs.
   - `_scamshield_token`: Cryptographically signed JSON Web Token (JWT) authenticating your session securely.
   - `_scamshield_csrf`: Built-in Streamlit XSRF protection token preventing cross-site request forgery.
   *These cannot be disabled as the system cannot function securely without them.*

2. **Preference Cookies (Functional):**
   - `_scamshield_pii_pref`: Saves your toggle state for automated PII redaction.
   - `_scamshield_sandbox_pref`: Saves your file upload sandboxing preferences.

3. **Analytics Cookies (Privacy-Preserving, Opt-In Only):**
   - `_scamshield_telemetry`: Measures scan throughput and aggregate indicator frequency without collecting personal identity or tracking across other websites.

### 3. Managing Your Consent
You can update your cookie preferences at any time via the Cookie Consent Banner or the footer preferences drawer.
"""

REFUND_POLICY_TEXT = """
# Refund & Cancellation Policy

**Effective Date:** November 21, 2026

### 1. General Policy
For academic, open-source, and free tier usage, ScamShield AI operates without fees. For any enterprise subscription tiers, API token bundles, or institutional licensing:

### 2. 14-Day Money-Back Guarantee
- You may request a full refund within **14 calendar days** of purchasing an enterprise API token package if the service does not meet stated SLA requirements.
- To qualify, less than 20% of your purchased scan quota must have been utilized.

### 3. Pro-Rata Credits & Billing Inquiries
- In the case of documented API downtime exceeding SLA guarantees, pro-rata service credits will be automatically credited to your organization account.
- Refund requests can be submitted via email to `billing@scamshield-defense.internal`. Inquiries are resolved within 5 business days.
"""

FORM_CONSENT_STATEMENT = (
    "I confirm that the submitted payload is for cyber threat triage purposes, "
    "and I consent to automated PII redaction and multi-agent risk assessment "
    "in accordance with the ScamShield AI Privacy Policy and Terms of Service."
)

VERIFIED_CLAIMS_DISCLOSURE = """
### Authentic Benchmark Metrics & Trust Transparency
- **Zero Fake Reviews:** ScamShield AI does not display manufactured testimonials, fabricated star ratings, or unverified customer endorsements.
- **Empirical Evaluation & Limitations:** Precision, recall, F1-score, and confusion matrices are computed live via `src/agents/evaluation.py` against in-repo curated/synthetic held-out datasets (`src/data/evaluation_dataset.py`). Text detection is rule-based, visual banner detection is RGB-threshold-based, and the URL Random Forest is trained on an 80-sample curated dataset.
- **Explainable Decisions:** All risk scores are directly derived from transparent, audited indicator rules and the Random Forest URL classifier; the optional Gemini LLM is used only for explanation phrasing.
"""

THIRD_PARTY_EMBED_REGISTRY = [
    {
        "name": "Google Fonts (Inter / JetBrains Mono)",
        "purpose": "Accessible high-contrast typography",
        "privacy": "Loaded via secure HTTPS CDN; zero cookies set.",
        "license": "SIL Open Font License 1.1"
    },
    {
        "name": "QR Server API",
        "purpose": "Local Wi-Fi multi-device mobile testing QR generator",
        "privacy": "Encodes only the local non-routable IP (e.g. 192.168.x.x); no user data transmitted.",
        "license": "Public Utility"
    },
    {
        "name": "Google Gemini API (Optional)",
        "purpose": "Contextual grounded explanation synthesis",
        "privacy": "Only evidence summaries are passed; raw PII is stripped beforehand. Server-to-server TLS encrypted.",
        "license": "Google Developer Terms"
    }
]


class ComplianceManager:
    """Manages consent state, privacy preferences, and legal compliance."""

    @staticmethod
    def create_default_consent() -> Dict[str, Any]:
        return {
            "consent_id": str(uuid.uuid4()),
            "timestamp": datetime.datetime.now(datetime.timezone.utc).isoformat(),
            "necessary": True,
            "preferences": True,
            "analytics": False,
            "form_consent_given": False,
            "status": "pending"
        }

    @staticmethod
    def get_cookie_disclosure_list() -> List[Dict[str, str]]:
        return [
            {"name": "_scamshield_token", "type": "Strictly Necessary", "duration": "Session / 1 Hour", "purpose": "Secure JWT Authentication"},
            {"name": "_scamshield_csrf", "type": "Strictly Necessary", "duration": "Session", "purpose": "Cross-Site Request Forgery Protection"},
            {"name": "_scamshield_pii_pref", "type": "Preference", "duration": "Persistent", "purpose": "Stores PII Redaction toggle state"},
            {"name": "_scamshield_consent", "type": "Strictly Necessary", "duration": "1 Year", "purpose": "Stores your Cookie & Privacy preferences"}
        ]

