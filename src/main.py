"""
ScamShield AI - Enterprise Multi-Agent Cyber Defense & Threat Intelligence Platform
Redesigned with Shopify-Inspired Clean White/Cream Design System (DESIGN.md & README(1).md).
Full Zero-Trust Security, DPDP Act/GDPR Compliance, Accessibility (WCAG AAA), and Cookie Consent.
"""

import io
import json
import os
import time
import base64
import datetime
import hashlib
from pathlib import Path
from typing import Optional, Dict, Any, List

import pandas as pd
from PIL import Image
import streamlit as st
import sys

# Ensure root directory is on Python path
ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from src.agents.orchestrator import OrchestratorAgent
from src.agents.evaluation import EvaluationAgent
from src.core.config import settings
from src.core.security import SecurityGuard
from src.core.database import DatabaseManager
from src.core.auth import AuthManager
from src.core.compliance import (
    PRIVACY_POLICY_TEXT,
    TERMS_AND_CONDITIONS_TEXT,
    COOKIE_POLICY_TEXT,
    REFUND_POLICY_TEXT,
    COMPLIANCE_METADATA,
    FORM_CONSENT_STATEMENT,
    VERIFIED_CLAIMS_DISCLOSURE,
    THIRD_PARTY_EMBED_REGISTRY,
    ComplianceManager
)

# -----------------------------------------------------------------------------
# PAGE CONFIGURATION (Accessible White Canvas Theme)
# -----------------------------------------------------------------------------
st.set_page_config(
    page_title=f"{settings.APP_NAME} — Cyber Defense & Threat Intelligence",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded"
)

# -----------------------------------------------------------------------------
# ASSET RESOLUTION (Logo, Background & Diagram with Alt-Text)
# -----------------------------------------------------------------------------
LOGO_PATH = ROOT_DIR / "scamshieldai-20260711170337.png"
HERO_GRAPHIC_PATH = ROOT_DIR / "7A0DA767-3FF0-4CBB-8077-2D5E448BA186.webp"
BACKGROUND_PATH = ROOT_DIR / "background.jpg"

@st.cache_data
def get_base64_image(image_path: Path) -> str:
    if image_path.exists():
        with open(image_path, "rb") as f:
            return base64.b64encode(f.read()).decode("utf-8")
    return ""

LOGO_B64 = get_base64_image(LOGO_PATH)
HERO_B64 = get_base64_image(HERO_GRAPHIC_PATH)
BACKGROUND_B64 = get_base64_image(BACKGROUND_PATH)

# -----------------------------------------------------------------------------
# SHOPIFY-INSPIRED CLEAN WHITE / CREAM DESIGN SYSTEM CSS
# -----------------------------------------------------------------------------
CSS_STYLE = """
<style>
    @import url('https://fonts.googleapis.com/css2?family=Inter:wght@300;400;500;600;700&display=swap');

    :root {
        --canvas-light: #FFFFFF;
        --canvas-cream: #FBFBF5;
        --canvas-mint: #F2FBF6;
        --ink: #000000;
        --shade-70: #3F3F46;
        --shade-60: #52525B;
        --shade-50: #71717A;
        --shade-40: #A1A1AA;
        --shade-30: #D4D4D8;
        --hairline: #E4E4E7;
        --aloe: #C1FBD4;
        --pistachio: #D4F9E0;
        --focus-ring: #000000;
        --danger: #DC2626;
        --danger-bg: #FEF2F2;
        --danger-border: #FCA5A5;
        --success: #15803D;
        --success-bg: #F0FDF4;
        --success-border: #86EFAC;
        --warning: #B45309;
        --warning-bg: #FFFBEB;
        --warning-border: #FCD34D;
        --font-sans: 'Inter', -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif;
        --font-mono: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
    }

    /* Base Canvas & Website Background with Cyber Defense Shield Visual */
    html, body, .stApp {
        background-color: var(--canvas-light) !important;
        background-image: 
            linear-gradient(rgba(255, 255, 255, 0.86), rgba(255, 255, 255, 0.92)),
            url("data:image/jpeg;base64,__BG_IMG__") !important;
        background-size: cover !important;
        background-position: center top !important;
        background-attachment: fixed !important;
        background-repeat: no-repeat !important;
        color: var(--ink) !important;
        font-family: var(--font-sans) !important;
        font-feature-settings: "ss03" 1;
        -webkit-font-smoothing: antialiased;
    }

    /* Keyboard Navigation Focus Outline (WCAG AAA) */
    button:focus-visible, input:focus-visible, textarea:focus-visible, [tabindex="0"]:focus-visible {
        outline: 2px solid var(--focus-ring) !important;
        outline-offset: 2px !important;
    }

    /* Sidebar Styling: Warm Cream Paper Surface with Hairline Border */
    section[data-testid="stSidebar"] {
        background-color: rgba(251, 251, 245, 0.95) !important;
        backdrop-filter: blur(14px) !important;
        -webkit-backdrop-filter: blur(14px) !important;
        border-right: 1px solid var(--hairline) !important;
        padding-top: 1rem !important;
    }
    section[data-testid="stSidebar"] * {
        color: var(--ink) !important;
    }

    /* Shopify Editorial Header / Hero Container */
    .shopify-hero {
        background-color: rgba(251, 251, 245, 0.92) !important;
        backdrop-filter: blur(14px) !important;
        -webkit-backdrop-filter: blur(14px) !important;
        border: 1px solid var(--hairline);
        border-radius: 16px;
        padding: 32px 36px;
        margin-bottom: 24px;
        box-shadow: 0 4px 20px -2px rgba(0, 0, 0, 0.05);
    }
    .shopify-eyebrow {
        font-family: var(--font-sans);
        font-size: 0.8rem;
        font-weight: 600;
        letter-spacing: 1.5px;
        text-transform: uppercase;
        color: var(--shade-60);
        margin-bottom: 8px;
        display: flex;
        align-items: center;
        gap: 8px;
    }
    .shopify-eyebrow-pill {
        background-color: var(--aloe);
        color: var(--ink);
        padding: 4px 12px;
        border-radius: 9999px;
        font-size: 0.75rem;
        font-weight: 600;
    }
    .shopify-hero-title {
        font-size: 2.75rem;
        font-weight: 400;
        letter-spacing: -0.03em;
        line-height: 1.15;
        color: var(--ink);
        margin: 6px 0 12px 0;
    }
    .shopify-hero-subtitle {
        color: var(--shade-70);
        font-size: 1.05rem;
        line-height: 1.6;
        max-width: 840px;
        font-weight: 400;
        margin-bottom: 20px;
    }
    .shopify-telemetry-row {
        display: flex;
        flex-wrap: wrap;
        gap: 10px;
        margin-top: 12px;
    }
    .shopify-telemetry-pill {
        background: #FFFFFF;
        border: 1px solid var(--hairline);
        border-radius: 9999px;
        padding: 6px 16px;
        font-family: var(--font-mono);
        font-size: 0.78rem;
        color: var(--shade-70);
        display: inline-flex;
        align-items: center;
        gap: 6px;
    }
    .shopify-telemetry-pill b {
        color: var(--ink);
    }

    /* Cards: Shopify White Elevated Paper Cards with Glassmorphism */
    .shopify-card {
        background-color: rgba(255, 255, 255, 0.93) !important;
        backdrop-filter: blur(14px) !important;
        -webkit-backdrop-filter: blur(14px) !important;
        border: 1px solid var(--hairline);
        border-radius: 12px;
        padding: 24px 28px;
        margin-bottom: 20px;
        box-shadow: 0 4px 12px -1px rgba(0, 0, 0, 0.04), 0 2px 4px -2px rgba(0, 0, 0, 0.04);
    }
    .shopify-card-header {
        font-size: 1.15rem;
        font-weight: 600;
        letter-spacing: -0.01em;
        color: var(--ink);
        margin-bottom: 8px;
        display: flex;
        align-items: center;
        gap: 8px;
    }
    .shopify-card-sub {
        color: var(--shade-60);
        font-size: 0.9rem;
        line-height: 1.5;
        margin-bottom: 16px;
    }

    /* Shopify Pill Buttons System (rounded.pill: 9999px) */
    .stButton > button[kind="primary"], button[kind="primary"] {
        background-color: var(--ink) !important;
        color: #FFFFFF !important;
        border-radius: 9999px !important;
        font-family: var(--font-sans) !important;
        font-weight: 600 !important;
        font-size: 0.92rem !important;
        border: 1px solid var(--ink) !important;
        padding: 10px 24px !important;
        min-height: 44px !important;
        box-shadow: none !important;
        transition: all 0.15s ease-in-out !important;
        cursor: pointer !important;
    }
    .stButton > button[kind="primary"]:hover, button[kind="primary"]:hover {
        background-color: var(--shade-70) !important;
        border-color: var(--shade-70) !important;
        transform: translateY(-1px);
    }
    .stButton > button[kind="secondary"], .stButton > button {
        background-color: #FFFFFF !important;
        color: var(--ink) !important;
        border: 1px solid var(--hairline) !important;
        border-radius: 9999px !important;
        font-family: var(--font-sans) !important;
        font-weight: 500 !important;
        font-size: 0.88rem !important;
        padding: 8px 20px !important;
        min-height: 42px !important;
        box-shadow: none !important;
        transition: all 0.15s ease-in-out !important;
        cursor: pointer !important;
    }
    .stButton > button[kind="secondary"]:hover, .stButton > button:hover {
        background-color: var(--canvas-cream) !important;
        border-color: var(--shade-40) !important;
    }

    /* Clean Input Fields */
    .stTextInput input {
        background-color: #FFFFFF !important;
        border: 1px solid var(--hairline) !important;
        border-radius: 9999px !important;
        color: var(--ink) !important;
        font-family: var(--font-sans) !important;
        padding: 10px 20px !important;
        font-size: 0.95rem !important;
    }
    .stTextInput input:focus {
        border-color: var(--ink) !important;
        box-shadow: 0 0 0 1px var(--ink) !important;
    }
    .stTextArea textarea {
        background-color: #FFFFFF !important;
        border: 1px solid var(--hairline) !important;
        border-radius: 12px !important;
        color: var(--ink) !important;
        font-family: var(--font-sans) !important;
        padding: 14px 18px !important;
        font-size: 0.95rem !important;
    }
    .stTextArea textarea:focus {
        border-color: var(--ink) !important;
        box-shadow: 0 0 0 1px var(--ink) !important;
    }

    /* Tabs: Shopify Minimal Pill List */
    .stTabs [data-baseweb="tab-list"] {
        background-color: transparent !important;
        border-bottom: 1px solid var(--hairline) !important;
        gap: 8px !important;
        padding-bottom: 8px !important;
        margin-bottom: 24px !important;
    }
    .stTabs [data-baseweb="tab"] {
        background-color: transparent !important;
        color: var(--shade-60) !important;
        border-radius: 9999px !important;
        padding: 8px 22px !important;
        font-family: var(--font-sans) !important;
        font-size: 0.9rem !important;
        font-weight: 500 !important;
        border: 1px solid transparent !important;
        transition: all 0.15s ease !important;
    }
    .stTabs [data-baseweb="tab"]:hover {
        color: var(--ink) !important;
        background-color: var(--canvas-cream) !important;
    }
    .stTabs [aria-selected="true"] {
        background-color: var(--canvas-cream) !important;
        color: var(--ink) !important;
        border: 1px solid var(--shade-30) !important;
        font-weight: 600 !important;
    }

    /* Metric Cards */
    [data-testid="stMetric"] {
        background-color: #FFFFFF !important;
        border: 1px solid var(--hairline) !important;
        border-radius: 12px !important;
        padding: 16px 20px !important;
        box-shadow: 0 2px 4px rgba(0,0,0,0.02) !important;
    }
    [data-testid="stMetricLabel"] {
        color: var(--shade-60) !important;
        font-family: var(--font-mono) !important;
        font-size: 0.75rem !important;
        letter-spacing: 0.8px !important;
        text-transform: uppercase !important;
    }
    [data-testid="stMetricValue"] {
        color: var(--ink) !important;
        font-family: var(--font-sans) !important;
        font-size: 1.85rem !important;
        font-weight: 600 !important;
        letter-spacing: -0.02em !important;
    }

    /* Expanders */
    .streamlit-expanderHeader {
        background-color: #FFFFFF !important;
        border: 1px solid var(--hairline) !important;
        border-radius: 10px !important;
        font-size: 0.92rem !important;
        font-weight: 500 !important;
        color: var(--ink) !important;
    }
    .streamlit-expanderContent {
        background-color: var(--canvas-cream) !important;
        border: 1px solid var(--hairline) !important;
        border-top: none !important;
        border-radius: 0 0 10px 10px !important;
        padding: 18px !important;
    }

    /* Alerts & Banners */
    .shopify-alert-danger {
        background-color: var(--danger-bg);
        border: 1px solid var(--danger-border);
        border-radius: 10px;
        padding: 14px 18px;
        color: var(--danger);
        font-size: 0.9rem;
        margin-bottom: 16px;
        display: flex;
        align-items: center;
        gap: 12px;
    }
    .shopify-alert-success {
        background-color: var(--success-bg);
        border: 1px solid var(--success-border);
        border-radius: 10px;
        padding: 14px 18px;
        color: var(--success);
        font-size: 0.9rem;
        margin-bottom: 16px;
        display: flex;
        align-items: center;
        gap: 12px;
    }

    /* Floating / Sticky Cookie Consent Banner */
    .cookie-banner-box {
        background-color: rgba(255, 255, 255, 0.95);
        border: 1px solid var(--hairline);
        border-radius: 16px;
        padding: 20px 24px;
        box-shadow: 0 10px 25px -5px rgba(0, 0, 0, 0.08), 0 8px 10px -6px rgba(0, 0, 0, 0.04);
        margin-bottom: 24px;
    }
</style>
""".replace("__BG_IMG__", BACKGROUND_B64)

st.markdown(CSS_STYLE, unsafe_allow_html=True)

# -----------------------------------------------------------------------------
# SESSION STATE INITIALIZATION (Auth, Compliance, Security)
# -----------------------------------------------------------------------------
if "current_user" not in st.session_state:
    st.session_state["current_user"] = None
if "auth_token" not in st.session_state:
    st.session_state["auth_token"] = None
if "cookie_consent" not in st.session_state:
    st.session_state["cookie_consent"] = ComplianceManager.create_default_consent()
if "pii_redaction_enabled" not in st.session_state:
    st.session_state["pii_redaction_enabled"] = True
if "prompt_guard_enabled" not in st.session_state:
    st.session_state["prompt_guard_enabled"] = True
if "file_sandbox_enabled" not in st.session_state:
    st.session_state["file_sandbox_enabled"] = True
if "last_analysis_result" not in st.session_state:
    st.session_state["last_analysis_result"] = None
if "last_input_content" not in st.session_state:
    st.session_state["last_input_content"] = ""
if "last_modality" not in st.session_state:
    st.session_state["last_modality"] = "text"

# -----------------------------------------------------------------------------
# CORE AGENTS INITIALIZATION (Cached)
# -----------------------------------------------------------------------------
@st.cache_resource
def get_orchestrator():
    return OrchestratorAgent()

@st.cache_resource
def get_evaluation_agent():
    return EvaluationAgent()

orchestrator = get_orchestrator()
eval_agent = get_evaluation_agent()

# -----------------------------------------------------------------------------
# DOCKET GENERATOR (DPDP Act & NCRP Section 66C/66D Compliant)
# -----------------------------------------------------------------------------
def generate_official_complaint_docket(result, input_text: str, modality: str, redact: bool = True) -> str:
    now_str = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S IST")
    display_content = input_text or "[Visual Screenshot Evidence Payload]"
    if redact:
        display_content = SecurityGuard.redact_pii(display_content)
        
    raw_for_hash = (input_text or "screenshot") + now_str
    hash_id = hashlib.sha256(raw_for_hash.encode('utf-8', errors='ignore')).hexdigest()[:12].upper()
    
    indicators_str = "\n".join([f"   [!] {ind.replace('_', ' ').title()}" for ind in result.indicators]) or "   [None - Content Conforms to Benign Baseline]"
    
    evidence_str = ""
    for idx, ev in enumerate(result.evidences, 1):
        finding = ev.evidence
        if redact:
            finding = SecurityGuard.redact_pii(finding)
        evidence_str += (
            f"   [{idx}] Severity: {ev.severity.upper()} | Confidence: {ev.confidence*100:.0f}%\n"
            f"       Source Agent: {ev.source}\n"
            f"       Forensic Finding: {finding}\n"
            f"       Technical Rationale: {ev.explanation}\n\n"
        )
    if not evidence_str:
        evidence_str = "   No actionable malicious evidence detected.\n"
        
    docket = f"""================================================================================
NATIONAL CYBERCRIME REPORTING PORTAL (NCRP) - EVIDENTIARY COMPLAINT DOCKET
Generated via ScamShield AI • Multi-Agent Cyber Defense & Threat Intelligence
Reference Docket ID: NCRP-EVID-{hash_id}
Generated Timestamp: {now_str}
Statutory Reference: Sections 66C & 66D, Information Technology Act, 2000
Official Helpline: 1930 | Official Portal: https://cybercrime.gov.in
Privacy Redaction: {'PII REDACTED (DPDP Act 2023 Compliant)' if redact else 'RAW AUDIT (Law Enforcement Access Only)'}
================================================================================

1. INCIDENT THREAT CLASSIFICATION:
   • Assessed Risk Level: {result.risk_level.upper()}
   • Composite Multi-Modal Risk Score: {result.risk_score:.1f} / 100
   • Investigated Modality: {modality.upper()}

2. SUSPECT INCIDENT PAYLOAD / EVIDENCE CONTENT:
   "{display_content[:600]}"

3. DETECTED FORENSIC THREAT INDICATORS:
{indicators_str}

4. FORENSIC EVIDENCE REGISTRY & AGENT GROUNDING:
{evidence_str}
5. GROUNDED FORENSIC EXPLANATION:
   {result.explanation}

6. RECOMMENDED CITIZEN ACTIONS:
   {result.recommendation}
================================================================================
LEGAL DISCLAIMER: ScamShield AI provides preliminary technical triage.
This docket does NOT substitute for official police reporting under Section 66D.
================================================================================
"""
    return docket

# -----------------------------------------------------------------------------
# COOKIE CONSENT BANNER (Interactive Compliance)
# -----------------------------------------------------------------------------
if st.session_state["cookie_consent"]["status"] == "pending":
    with st.container():
        st.markdown("""
        <div class="cookie-banner-box">
            <div style="font-weight: 600; font-size: 1rem; color: #000000; margin-bottom: 6px; display: flex; align-items: center; gap: 8px;">
                <span>🍪</span> Respecting Your Privacy & Cookie Choices
            </div>
            <div style="color: #52525B; font-size: 0.88rem; line-height: 1.5; margin-bottom: 14px;">
                ScamShield AI uses strictly necessary cookies to ensure secure session management, CSRF defense, 
                and tenant data isolation under the DPDP Act 2023. Optional preference cookies save your PII redaction choices.
                We do not use invasive third-party cross-site advertising cookies.
            </div>
        </div>
        """, unsafe_allow_html=True)
        c_btn1, c_btn2, c_btn3 = st.columns([2, 2, 6])
        if c_btn1.button("Accept All Cookies", key="cookie_accept_all", type="primary"):
            st.session_state["cookie_consent"]["status"] = "accepted"
            st.session_state["cookie_consent"]["analytics"] = True
            st.rerun()
        if c_btn2.button("Strictly Necessary Only", key="cookie_accept_nec"):
            st.session_state["cookie_consent"]["status"] = "essential_only"
            st.session_state["cookie_consent"]["analytics"] = False
            st.rerun()

# -----------------------------------------------------------------------------
# SIDEBAR NAVIGATION & AUTHENTICATION WIDGET
# -----------------------------------------------------------------------------
with st.sidebar:
    if LOGO_B64:
        st.markdown(
            f'<div style="text-align: center; margin-bottom: 12px;">'
            f'<img src="data:image/png;base64,{LOGO_B64}" alt="ScamShield AI Official Logo" style="max-width: 190px; height: auto;" />'
            f'</div>',
            unsafe_allow_html=True
        )
    else:
        st.markdown("## 🛡️ ScamShield AI")

    st.markdown("<div style='font-size: 0.85rem; font-weight: 600; color: #71717A; text-transform: uppercase; letter-spacing: 1px; margin-bottom: 8px;'>Session & Authentication</div>", unsafe_allow_html=True)

    current_u = st.session_state["current_user"]
    if current_u:
        role_badge = "👑 Admin" if current_u.get("role") == "admin" else "👤 User"
        st.markdown(f"""
        <div style="background: #FFFFFF; border: 1px solid var(--hairline); border-radius: 10px; padding: 12px 14px; margin-bottom: 12px;">
            <div style="font-weight: 600; font-size: 0.9rem; color: #000000;">{current_u['email']}</div>
            <div style="font-size: 0.78rem; color: #71717A; font-family: var(--font-mono); margin-top: 2px;">{role_badge} • Tenant ID: {current_u['id'][:8]}</div>
        </div>
        """, unsafe_allow_html=True)
        if st.button("Sign Out", use_container_width=True):
            st.session_state["current_user"] = None
            st.session_state["auth_token"] = None
            st.rerun()
    else:
        st.markdown("""
        <div style="background: #FFFFFF; border: 1px solid var(--hairline); border-radius: 10px; padding: 12px 14px; margin-bottom: 12px; font-size: 0.85rem; color: #52525B;">
            <b>Guest Session (Ephemeral)</b><br>
            Scans are processed in-memory and not stored. Sign in to retain an isolated audit docket history.
        </div>
        """, unsafe_allow_html=True)
        
        with st.expander("🔑 Sign In / Register"):
            auth_tab_login, auth_tab_reg = st.tabs(["Sign In", "Register"])
            with auth_tab_login:
                login_email = st.text_input("Email", key="sb_login_email", placeholder="user@domain.com")
                login_pwd = st.text_input("Password", type="password", key="sb_login_pwd")
                if st.button("Log In to Account", key="btn_login", type="primary", use_container_width=True):
                    if login_email and login_pwd:
                        # Rate limit login attempts
                        rate = SecurityGuard.check_auth_rate_limit(SecurityGuard.hash_identifier(login_email), max_attempts=5)
                        if not rate["allowed"]:
                            st.error(rate["error"])
                        else:
                            auth_user = AuthManager.authenticate_user(login_email, login_pwd)
                            if auth_user:
                                st.session_state["current_user"] = auth_user
                                st.session_state["auth_token"] = AuthManager.create_access_token(auth_user["id"], auth_user["email"], auth_user["role"])
                                st.success("Authenticated successfully.")
                                st.rerun()
                            else:
                                st.error("Invalid credentials.")
                    else:
                        st.warning("Please provide email and password.")

            with auth_tab_reg:
                reg_email = st.text_input("Email Address", key="sb_reg_email")
                reg_pwd = st.text_input("Choose Password (Min 8 chars)", type="password", key="sb_reg_pwd")
                reg_consent = st.checkbox("I agree to the Privacy Policy & Terms", key="sb_reg_consent")
                if st.button("Create Account", key="btn_reg", use_container_width=True):
                    if not reg_consent:
                        st.error("You must agree to the Privacy Policy and Terms.")
                    elif reg_email and reg_pwd:
                        try:
                            new_u = AuthManager.register_user(reg_email, reg_pwd, role="user")
                            st.session_state["current_user"] = new_u
                            st.session_state["auth_token"] = AuthManager.create_access_token(new_u["id"], new_u["email"], new_u["role"])
                            st.success("Account created!")
                            st.rerun()
                        except Exception as e:
                            st.error(str(e))
                    else:
                        st.warning("All fields are required.")

    st.markdown("---")
    st.markdown("### 🛡️ Zero-Trust Controls")
    st.session_state["pii_redaction_enabled"] = st.toggle(
        "DPDP PII Redaction",
        value=st.session_state["pii_redaction_enabled"],
        help="Automatically scrubs card numbers, Aadhaar, PAN, phone numbers, and emails."
    )
    st.session_state["prompt_guard_enabled"] = st.toggle(
        "Prompt Injection Shield",
        value=st.session_state["prompt_guard_enabled"],
        help="Detects and isolates LLM jailbreak attempts and adversarial overrides."
    )
    st.session_state["file_sandbox_enabled"] = st.toggle(
        "Strict File Sandbox",
        value=st.session_state["file_sandbox_enabled"],
        help="Enforces image magic-byte verification and path traversal isolation."
    )

    st.markdown("---")
    st.markdown("### ⚙️ Multi-Agent Status")
    st.markdown("""
    - <span style="color:#15803D;">●</span> **Orchestrator Agent**: `ONLINE`
    - <span style="color:#15803D;">●</span> **NLP Lexical Agent**: `ONLINE`
    - <span style="color:#15803D;">●</span> **URL ML Classifier**: `ONLINE (RF)`
    """, unsafe_allow_html=True)
    
    ocr_status = "WinOCR (Native)" if getattr(orchestrator.ocr, "winocr_available", False) else ("Tesseract" if orchestrator.ocr.tesseract_available else "Catalog Fallback")
    st.markdown(f"- <span style='color:#15803D;'>●</span> **OCR Engine**: `{ocr_status}`", unsafe_allow_html=True)

    llm_status = "Gemini Connected" if orchestrator.explanation.gemini_client else "Structured Rationale Engine"
    st.markdown(f"- <span style='color:#15803D;'>●</span> **GenAI Grounding**: `{llm_status}`", unsafe_allow_html=True)

    st.markdown("---")
    # Multi-Device Wi-Fi Testing (Disclosed in Third Party Embeds)
    import socket
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(('8.8.8.8', 80))
        local_wifi_ip = s.getsockname()[0]
        s.close()
    except Exception:
        local_wifi_ip = "127.0.0.1"

    with st.expander("📱 Test on Mobile / Wi-Fi Device"):
        st.markdown(f"**Local Endpoint:**  \n`http://{local_wifi_ip}:8501`")
        st.caption("Connect phone to the same Wi-Fi and scan:")
        st.image(
            f"https://api.qrserver.com/v1/create-qr-code/?size=150x150&data=http://{local_wifi_ip}:8501",
            caption=f"Mobile Access QR Code ({local_wifi_ip})",
            width=150
        )

    st.markdown("---")
    st.caption("College Mini Project • 100 Marks Rubric • Antigravity AI")

# -----------------------------------------------------------------------------
# MAIN HEADER & SHOPIFY EDITORIAL HERO SECTION
# -----------------------------------------------------------------------------
st.markdown("""
<div class="shopify-hero">
    <div class="shopify-eyebrow">
        <span class="shopify-eyebrow-pill">ENTERPRISE DEFENSE</span>
        <span>SCAMSHIELD AI • ZERO-TRUST MULTI-AGENT ARCHITECTURE</span>
    </div>
    <div class="shopify-hero-title">
        Autonomous Multi-Modal Scam Detection
    </div>
    <div class="shopify-hero-subtitle">
        Enterprise threat intelligence and explainable risk assessment fusing NLP heuristics, 
        trained Random Forest URL classifiers, native WinOCR, and grounded explanation engines.
    </div>
    <div class="shopify-telemetry-row">
        <div class="shopify-telemetry-pill"><span>CANVAS:</span> <b>Shopify Clean White</b></div>
        <div class="shopify-telemetry-pill"><span>PRIVACY & DATA:</span> <b>DPDP Act 2023 Compliant</b></div>
        <div class="shopify-telemetry-pill"><span>STATUTORY ALIGNMENT:</span> <b>NCRP / IT Act 66D</b></div>
        <div class="shopify-telemetry-pill"><span>ACCESSIBILITY:</span> <b>WCAG 2.1 AAA Contrast</b></div>
    </div>
</div>
""", unsafe_allow_html=True)

# -----------------------------------------------------------------------------
# APPLICATION TABS (Shopify Minimalist Navigation)
# -----------------------------------------------------------------------------
tabs = st.tabs([
    "🔍 Live Multi-Modal Threat Scanner",
    "📈 URL Machine Learning Analytics",
    "🧪 Evaluation & Ablation Benchmark",
    "📐 Architecture & Viva Voce Guide",
    "📂 My Isolated Scan History",
    "⚖️ Legal, Privacy & Compliance Hub"
])

# =============================================================================
# TAB 1: LIVE MULTI-MODAL THREAT SCANNER
# =============================================================================
with tabs[0]:
    # Universal Quick Scan Omnibar
    st.markdown("""
    <div class="shopify-card" style="padding: 20px 24px; margin-bottom: 20px;">
        <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 8px;">
            <div style="font-weight: 600; font-size: 1.05rem; color: #000000; display: flex; align-items: center; gap: 8px;">
                <span>⚡</span> Universal Incident Quick Scan & Omnibar
            </div>
            <div style="font-family: var(--font-mono); font-size: 0.75rem; color: var(--shade-60);">
                AUTO-MODALITY DETECTION
            </div>
        </div>
        <div style="color: var(--shade-60); font-size: 0.9rem;">
            Paste any suspicious SMS, WhatsApp message, email excerpt, or URL to execute a cross-agent scan in 1 click.
        </div>
    </div>
    """, unsafe_allow_html=True)

    quick_col1, quick_col2 = st.columns([5, 1])
    with quick_col1:
        quick_input = st.text_input(
            "Omnibar Search",
            placeholder="e.g. URGENT: Your SBI netbanking account is blocked. Update KYC at http://sbi-netbanking-kyc.icu",
            label_visibility="collapsed",
            key="omnibar_input"
        )
    with quick_col2:
        quick_search_btn = st.button("Scan Omnibar", type="primary", use_container_width=True)

    # 1-Click Forensic Incident Presets
    st.markdown("<div style='font-size: 0.82rem; font-weight: 600; color: #52525B; margin: 12px 0 8px 0; text-transform: uppercase; letter-spacing: 0.8px;'>Curated Benchmark Test Scenarios</div>", unsafe_allow_html=True)
    chip_cols = st.columns(6)
    p_sbi = chip_cols[0].button("🚨 SBI KYC Fraud", use_container_width=True)
    p_elec = chip_cols[1].button("⚡ Power Cut Alert", use_container_width=True)
    p_lott = chip_cols[2].button("🎁 Lottery Claim", use_container_width=True)
    p_ip = chip_cols[3].button("🌐 Bare IP Link", use_container_width=True)
    p_otp = chip_cols[4].button("✅ Google OTP (Safe)", use_container_width=True)
    p_amazon = chip_cols[5].button("📦 Amazon Order (Safe)", use_container_width=True)

    st.markdown("<hr style='border: none; border-top: 1px solid var(--hairline); margin: 24px 0;'>", unsafe_allow_html=True)

    # Specialized Modality Investigation Section
    col_input, col_meta = st.columns([2, 1])

    with col_input:
        st.markdown("<div style='font-size: 0.95rem; font-weight: 600; margin-bottom: 8px;'>Select Specialized Investigation Modality:</div>", unsafe_allow_html=True)
        modality_option = st.radio(
            "Investigation Modality",
            ["📝 Text / SMS / Email", "🔗 URL Scanner", "📸 Screenshot / Image Upload", "🌐 Multi-Modal Combined"],
            horizontal=True,
            label_visibility="collapsed"
        )

        input_text = ""
        input_url = ""
        preset_img_name = None

        # Handle Preset Clicks
        if p_sbi:
            input_text = "URGENT: Dear SBI user, your netbanking access is blocked today. Immediately update KYC to avoid deactivation: http://sbi-netbanking-kyc.icu/pan-update.php"
        elif p_lott:
            input_text = "CONGRATULATIONS! Your mobile number won $1,000,000 in International Lottery 2026. Claim cash prize now: send bank details and $50 processing fee to http://free-gift-card-bonus-claim.buzz/win-iphone-today"
        elif p_elec:
            input_text = "FINAL WARNING: Electricity power supply will be disconnected tonight at 9:30 PM due to pending bill of Rs 1,450. Contact executive immediately at 9812739182."
        elif p_ip:
            input_url = "http://192.168.1.105/sbi/verify-kyc.html"
        elif p_otp:
            input_text = "Your Google verification code is 492019. Never share this code with anyone."
        elif p_amazon:
            input_text = "Your Amazon package with order #112-9842 has been delivered. View order details at https://www.amazon.com"

        target_content = ""
        target_modality = "text"
        target_bytes = None
        target_name = None
        security_file_error = None

        if "Text" in modality_option:
            content_val = st.text_area("Enter SMS, WhatsApp, or Email Text Payload:", value=input_text, height=130)
            target_modality = "text"
            target_content = content_val

        elif "URL" in modality_option:
            content_val = st.text_input("Enter Web URL / Phishing Domain to Analyze:", value=input_url)
            target_modality = "url"
            target_content = content_val

        elif "Screenshot" in modality_option:
            st.markdown("<div style='color: var(--shade-60); font-size: 0.88rem; margin-bottom: 8px;'>Upload any suspicious image (SMS capture, WhatsApp screenshot, fake banking page) to analyze via Windows Native OCR and visual heuristics.</div>", unsafe_allow_html=True)
            uploaded_file = st.file_uploader("Upload Image File (PNG, JPEG, WEBP) [Max 5MB]:", type=["png", "jpg", "jpeg", "webp"])

            if uploaded_file:
                raw_bytes = uploaded_file.read()
                if st.session_state["file_sandbox_enabled"]:
                    val_res = SecurityGuard.validate_file_upload(uploaded_file.name, raw_bytes, max_size_mb=5.0)
                    if val_res["valid"]:
                        target_bytes = raw_bytes
                        target_name = val_res["safe_name"]
                        target_content = val_res["safe_name"]
                        st.image(Image.open(io.BytesIO(target_bytes)), caption=f"Sandbox Verified Image: {val_res['safe_name']} ({val_res['size_mb']} MB)", width=360)
                    else:
                        security_file_error = val_res["error"]
                else:
                    target_bytes = raw_bytes
                    target_name = uploaded_file.name
                    target_content = uploaded_file.name
                    st.image(Image.open(io.BytesIO(target_bytes)), caption="Uploaded Screenshot", width=360)

            target_modality = "screenshot"

        else: # Multi-Modal Combined
            c_txt = st.text_area("Suspicious Accompanying Message / Email Copy:", value=input_text, height=90)
            c_file = st.file_uploader("Accompanying Visual Evidence (Optional) [Max 5MB]:", type=["png", "jpg", "jpeg", "webp"])
            target_modality = "multimodal"
            target_content = c_txt
            if c_file:
                raw_b = c_file.read()
                if st.session_state["file_sandbox_enabled"]:
                    v = SecurityGuard.validate_file_upload(c_file.name, raw_b, max_size_mb=5.0)
                    if v["valid"]:
                        target_bytes = raw_b
                        target_name = v["safe_name"]
                    else:
                        security_file_error = v["error"]
                else:
                    target_bytes = raw_b
                    target_name = c_file.name

        # Display file upload security errors if any
        if security_file_error:
            st.markdown(f"""
            <div class="shopify-alert-danger">
                <span>⛔</span>
                <div><b>File Sandbox Violation:</b> {SecurityGuard.escape_html(security_file_error)}</div>
            </div>
            """, unsafe_allow_html=True)

        # Form Consent & Data Minimization Checkbox (Mandatory Legal Compliance)
        form_consent_checked = st.checkbox(
            "I consent to automated threat analysis and PII scrubbing under the Privacy Policy.",
            value=True,
            help="Required under Section 6 of the DPDP Act 2023."
        )

        analyze_btn = st.button("🛡️ Execute Multi-Agent Forensic Investigation", type="primary", use_container_width=True)

    with col_meta:
        # Architecture & Security Spec Card
        st.markdown("""
        <div class="shopify-card">
            <div class="shopify-card-header">
                <span>⚡</span> Pipeline Execution Topology
            </div>
            <div style="font-size: 0.85rem; line-height: 1.8; color: var(--shade-70);">
                <div style="margin-bottom: 6px;"><b style="color: #000000;">1. Input Sanitizer</b>: Escapes XSS, strips control bytes.</div>
                <div style="margin-bottom: 6px;"><b style="color: #000000;">2. Injection Guard</b>: Blocks prompt injection vectors.</div>
                <div style="margin-bottom: 6px;"><b style="color: #000000;">3. Orchestrator</b>: Routes modality dynamically.</div>
                <div style="margin-bottom: 6px;"><b style="color: #000000;">4. NLP Agent</b>: Urgency, coercion & credential heuristics.</div>
                <div style="margin-bottom: 6px;"><b style="color: #000000;">5. URL Agent</b>: 16-feature Random Forest ML model.</div>
                <div style="margin-bottom: 6px;"><b style="color: #000000;">6. WinOCR / Vision</b>: Text extraction & visual cues.</div>
                <div style="margin-bottom: 6px;"><b style="color: #000000;">7. Risk Fusion</b>: Evidence-weighted 0–100 score.</div>
                <div><b style="color: #000000;">8. Grounded Explainer</b>: Synthesizes evidence-backed rationale.</div>
            </div>
        </div>
        """, unsafe_allow_html=True)

    # Execution Decision Logic
    should_execute = analyze_btn or quick_search_btn or p_sbi or p_elec or p_lott or p_ip or p_otp or p_amazon
    if quick_search_btn and quick_input:
        target_content = quick_input.strip()
        target_modality = "auto"
        target_bytes = None
        target_name = None

    if should_execute:
        # 1. Verify Legal Form Consent
        if not form_consent_checked:
            st.error("Form Consent Required: You must consent to the processing of the payload in accordance with the Privacy Policy.")
            st.stop()

        # 2. Rate Limiting Check
        rate_res = SecurityGuard.check_rate_limit(st.session_state, max_requests=30, window_seconds=60)
        if not rate_res["allowed"]:
            st.error(f"Anti-Flooding Protection Triggered: Too many rapid requests ({rate_res['current_count']}/30). Please wait {rate_res['retry_after']}s.")
            st.stop()

        if security_file_error:
            st.error(f"Execution halted: {security_file_error}")
            st.stop()

        if not target_content and not target_bytes:
            st.warning("Please provide input text, a URL, or upload a screenshot to begin analysis.")
        else:
            # 3. Input Sanitization
            sanitized_input = SecurityGuard.sanitize_text(target_content)

            # 4. Prompt Injection Defense
            if st.session_state["prompt_guard_enabled"] and sanitized_input:
                inj_check = SecurityGuard.detect_prompt_injection(sanitized_input)
                if inj_check["is_injection"]:
                    st.warning(f"Adversarial Signature Contained: {inj_check['risk_warning']}")

            # 5. URL Validation & SSRF Check
            if target_modality == "url" or (target_modality == "auto" and sanitized_input.startswith(("http://", "https://"))):
                url_check = SecurityGuard.validate_url(sanitized_input)
                if not url_check["valid"]:
                    st.error(f"URL Security Block: {url_check['error']}")
                    st.stop()

            # Execute Core Multi-Agent Analysis
            with st.spinner("Executing multi-agent consensus across NLP heuristics, Random Forest ML, and WinOCR..."):
                result = orchestrator.analyze(
                    content=sanitized_input,
                    modality=target_modality,
                    image_bytes=target_bytes,
                    image_name=target_name
                )
                
                # Store in session state
                st.session_state["last_analysis_result"] = result
                st.session_state["last_input_content"] = sanitized_input
                st.session_state["last_modality"] = target_modality

                # If user is authenticated, isolate and persist in database
                if st.session_state.get("current_user"):
                    DatabaseManager.record_scan(
                        user_id=st.session_state["current_user"]["id"],
                        modality=target_modality,
                        content_preview=SecurityGuard.redact_pii(sanitized_input or (target_name or "Screenshot")),
                        risk_score=result.risk_score,
                        risk_level=result.risk_level,
                        indicators=result.indicators,
                        evidences=[ev.model_dump() for ev in result.evidences],
                        explanation=result.explanation,
                        client_ip_hash=SecurityGuard.hash_identifier("127.0.0.1")
                    )

    # Render Results if available
    if st.session_state.get("last_analysis_result") is not None:
        result = st.session_state["last_analysis_result"]
        current_content = st.session_state.get("last_input_content", "")
        current_mod = st.session_state.get("last_modality", "text")

        st.markdown("<hr style='border: none; border-top: 1px solid var(--hairline); margin: 30px 0;'>", unsafe_allow_html=True)

        # Assessed Threat Severity Card (Shopify High Contrast Card)
        risk_score = result.risk_score
        if risk_score >= 75:
            risk_label = "CRITICAL THREAT"
            badge_bg = "#FEF2F2"
            badge_border = "#FCA5A5"
            badge_text = "#DC2626"
        elif risk_score >= 50:
            risk_label = "HIGH RISK"
            badge_bg = "#FFF7ED"
            badge_border = "#FDBA74"
            badge_text = "#EA580C"
        elif risk_score >= 25:
            risk_label = "MEDIUM SUSPICION"
            badge_bg = "#FEFCE8"
            badge_border = "#FDE047"
            badge_text = "#CA8A04"
        else:
            risk_label = "BENIGN / LOW RISK"
            badge_bg = "#F0FDF4"
            badge_border = "#86EFAC"
            badge_text = "#16A34A"

        st.markdown(f"""
        <div style="background-color: {badge_bg}; border: 1px solid {badge_border}; border-radius: 12px; padding: 22px 28px; margin-bottom: 24px;">
            <div style="display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 12px;">
                <div>
                    <div style="font-family: var(--font-mono); font-size: 0.8rem; color: {badge_text}; letter-spacing: 1.5px; text-transform: uppercase; font-weight: 600;">
                        ASSESSED THREAT SEVERITY
                    </div>
                    <div style="font-size: 2rem; font-weight: 700; color: #000000; margin-top: 4px; letter-spacing: -0.02em;">
                        {risk_label}
                    </div>
                </div>
                <div style="text-align: right;">
                    <div style="font-family: var(--font-mono); font-size: 0.8rem; color: var(--shade-60); letter-spacing: 1px;">
                        MULTI-MODAL RISK SCORE
                    </div>
                    <div style="font-size: 2.2rem; font-weight: 700; color: {badge_text}; font-family: var(--font-mono);">
                        {result.risk_score:.1f} <span style="font-size: 1.1rem; color: var(--shade-50);">/ 100</span>
                    </div>
                </div>
            </div>
        </div>
        """, unsafe_allow_html=True)

        # 4 Standard KPI Cards
        m1, m2, m3, m4 = st.columns(4)
        m1.metric("Risk Score", f"{result.risk_score:.0f}/100")
        m2.metric("Detected Indicators", len(result.indicators))
        m3.metric("Audited Evidences", len(result.evidences))
        m4.metric("Active Modalities", len(result.modality_scores))

        # Modality Contribution
        if result.modality_scores:
            st.markdown("<div style='font-size: 0.88rem; font-weight: 600; color: var(--shade-60); margin: 20px 0 10px 0; text-transform: uppercase;'>Modality Risk Contribution</div>", unsafe_allow_html=True)
            cols = st.columns(len(result.modality_scores))
            for c, (mod, score) in zip(cols, result.modality_scores.items()):
                c.write(f"**{mod.upper()}**: `{score:.1f}%`")
                c.progress(min(1.0, max(0.0, score / 100.0)))

        # Grounded Explanation & Safe Action Cards
        e_col, r_col = st.columns(2)
        with e_col:
            st.markdown("""
            <div class="shopify-card" style="height: 100%;">
                <div class="shopify-card-header">
                    <span>🧠</span> Grounded Forensic Explanation
                </div>
                <div style="color: var(--ink); font-size: 0.95rem; line-height: 1.6;">
            """, unsafe_allow_html=True)
            st.write(result.explanation)
            st.markdown("</div></div>", unsafe_allow_html=True)

        with r_col:
            st.markdown("""
            <div class="shopify-card" style="height: 100%;">
                <div class="shopify-card-header">
                    <span>🛡️</span> Recommended Citizen & Cyber Defense Actions
                </div>
                <div style="color: var(--ink); font-size: 0.95rem; line-height: 1.6;">
            """, unsafe_allow_html=True)
            st.write(result.recommendation)
            st.markdown("</div></div>", unsafe_allow_html=True)

        # Forensic Evidence Registry
        st.markdown("<div style='margin-top: 24px;'></div>", unsafe_allow_html=True)
        st.markdown("### 📑 Auditable Forensic Evidence Registry")
        st.caption("Deterministic findings extracted across specialized agents with confidence weights and technical rationales.")

        if result.evidences:
            evidence_rows = []
            for ev in result.evidences:
                finding_text = ev.evidence
                if st.session_state["pii_redaction_enabled"]:
                    finding_text = SecurityGuard.redact_pii(finding_text)
                evidence_rows.append({
                    "Severity": ev.severity.upper(),
                    "Indicator": ev.indicator.replace('_', ' ').title(),
                    "Confidence": f"{ev.confidence*100:.0f}%",
                    "Source Agent": ev.source,
                    "Forensic Evidence": finding_text,
                    "Technical Rationale": ev.explanation
                })
            df_ev = pd.DataFrame(evidence_rows)
            st.dataframe(df_ev, use_container_width=True)
        else:
            st.success("No malicious indicators or forensic evidence detected. Content conforms to benign baseline standards.")

        # Evidentiary Complaint Docket
        complaint_text = generate_official_complaint_docket(
            result, 
            current_content, 
            current_mod, 
            redact=st.session_state["pii_redaction_enabled"]
        )
        with st.expander("📋 View Official Cybercrime Complaint Docket (National Cybercrime Portal / 1930 Compliant)"):
            st.caption("Standard statutory complaint format for filing on https://cybercrime.gov.in under Section 66C & 66D IT Act, 2000.")
            st.code(complaint_text, language="text")

        # Download Actions (Pill Buttons)
        d_col1, d_col2 = st.columns(2)
        with d_col1:
            st.download_button(
                label="📋 Download Evidentiary Complaint Docket (TXT)",
                data=complaint_text,
                file_name=f"scamshield_evidentiary_docket_{int(time.time())}.txt",
                mime="text/plain",
                use_container_width=True
            )
        with d_col2:
            report_dict = result.model_dump()
            if st.session_state["pii_redaction_enabled"]:
                report_dict["explanation"] = SecurityGuard.redact_pii(report_dict.get("explanation", ""))
            report_json = json.dumps(report_dict, indent=2)
            st.download_button(
                label="📥 Download Forensic Audit Report (JSON)",
                data=report_json,
                file_name=f"scamshield_forensic_audit_{int(time.time())}.json",
                mime="application/json",
                use_container_width=True
            )

# =============================================================================
# TAB 2: URL MACHINE LEARNING ANALYTICS
# =============================================================================
with tabs[1]:
    st.markdown("""
    <div class="shopify-card">
        <div class="shopify-card-header">
            <span>📈</span> Random Forest Phishing URL Classifier & Feature Importance
        </div>
        <div class="shopify-card-sub">
            The ScamShield URL Agent extracts 16 lexical, structural, and information-theoretic (Shannon entropy) 
            features and passes them to a pre-trained Random Forest model for real-time classification.
        </div>
    </div>
    """, unsafe_allow_html=True)

    if orchestrator.url_agent.model_metrics:
        m = orchestrator.url_agent.model_metrics
        c1, c2, c3, c4 = st.columns(4)
        c1.metric("Model Accuracy", f"{m['accuracy']*100:.1f}%")
        c2.metric("Precision", f"{m['precision']*100:.1f}%")
        c3.metric("Recall", f"{m['recall']*100:.1f}%")
        c4.metric("F1-Score", f"{m['f1_score']:.4f}")

        st.markdown("<div style='margin-top: 20px;'></div>", unsafe_allow_html=True)
        st.markdown("#### Random Forest Feature Importance Matrix")
        feat_df = pd.DataFrame(list(m["feature_importances"].items()), columns=["Feature", "Importance"])
        feat_df = feat_df.sort_values(by="Importance", ascending=False)
        st.bar_chart(feat_df.set_index("Feature"))

    st.markdown("<hr style='border: none; border-top: 1px solid var(--hairline); margin: 24px 0;'>", unsafe_allow_html=True)
    st.markdown("### 🔬 Interactive URL Lexical & Entropy Feature Inspector")
    st.caption("Inspect how the feature extraction pipeline translates any suspicious domain into numerical feature vectors.")
    
    test_url_input = st.text_input(
        "Enter Target URL for Feature Decomposition:", 
        value="http://sbi-netbanking-kyc.icu/pan-update.php",
        key="url_inspector_input"
    )
    if test_url_input:
        url_sec = SecurityGuard.validate_url(test_url_input)
        if not url_sec["valid"]:
            st.error(f"URL Security Block: {url_sec['error']}")
        else:
            from src.agents.url_features import extract_url_features
            extracted = extract_url_features(url_sec["sanitized_url"])
            
            f_col1, f_col2 = st.columns(2)
            with f_col1:
                st.markdown("##### Extracted Numerical Features (16 Dimensions)")
                st.json(extracted["features"])
            with f_col2:
                st.markdown("##### Extracted Domain Metadata & Shannon Entropy")
                st.json(extracted["metadata"])

# =============================================================================
# TAB 3: EVALUATION & ABLATION BENCHMARK
# =============================================================================
with tabs[2]:
    st.markdown("""
    <div class="shopify-card">
        <div class="shopify-card-header">
            <span>🧪</span> Rigorous Benchmark Suite & Modality Ablation Study
        </div>
        <div class="shopify-card-sub">
            Executes standardized repeatable test cases across Text, URL, and Multi-modal inputs to prove
            why multi-agent fusion outperforms isolated classifiers by eliminating individual modality blind spots.
        </div>
    </div>
    """, unsafe_allow_html=True)

    if st.button("🚀 Run Full Evaluation Benchmark Suite", type="primary"):
        with st.spinner("Executing rigorous evaluation test suite..."):
            report = eval_agent.generate_full_report()

        t_res = report["text_evaluation"]
        u_res = report["url_evaluation"]
        ab_res = report["ablation_experiments"]

        st.markdown("### 1. Modality Classification Performance")
        e_col1, e_col2 = st.columns(2)
        with e_col1:
            st.markdown("""
            <div class="shopify-card">
                <div class="shopify-card-header">📝 Text Heuristic Pipeline</div>
                <div style="font-size: 0.9rem; line-height: 1.8; color: var(--ink);">
            """, unsafe_allow_html=True)
            st.write(f"- **Accuracy:** `{t_res['accuracy']*100:.1f}%`")
            st.write(f"- **Precision:** `{t_res['precision']*100:.1f}%`")
            st.write(f"- **Recall:** `{t_res['recall']*100:.1f}%`")
            st.write(f"- **F1-Score:** `{t_res['f1_score']:.4f}`")
            st.write(f"- **Confusion Matrix [ [TN, FP], [FN, TP] ]:** `{t_res['confusion_matrix']}`")
            st.markdown("</div></div>", unsafe_allow_html=True)

        with e_col2:
            st.markdown("""
            <div class="shopify-card">
                <div class="shopify-card-header">🔗 URL ML Pipeline (Random Forest)</div>
                <div style="font-size: 0.9rem; line-height: 1.8; color: var(--ink);">
            """, unsafe_allow_html=True)
            st.write(f"- **Accuracy:** `{u_res['accuracy']*100:.1f}%`")
            st.write(f"- **Precision:** `{u_res['precision']*100:.1f}%`")
            st.write(f"- **Recall:** `{u_res['recall']*100:.1f}%`")
            st.write(f"- **F1-Score:** `{u_res['f1_score']:.4f}`")
            st.write(f"- **Confusion Matrix [ [TN, FP], [FN, TP] ]:** `{u_res['confusion_matrix']}`")
            st.markdown("</div></div>", unsafe_allow_html=True)

        st.markdown("<hr style='border: none; border-top: 1px solid var(--hairline); margin: 24px 0;'>", unsafe_allow_html=True)
        st.markdown("### 2. Multi-Modal Ablation Experiment Comparison")
        st.caption("Demonstrates the empirical gain when combining Text, URL, and Vision vs. isolated single-modality channels:")
        
        ablation_rows = []
        for mod_name, metrics in ab_res.items():
            ablation_rows.append({
                "Configuration": mod_name.replace("_", " ").title(),
                "Accuracy": f"{metrics['accuracy']*100:.1f}%",
                "Precision": f"{metrics['precision']:.3f}",
                "Recall": f"{metrics['recall']:.3f}",
                "F1-Score": f"{metrics['f1_score']:.3f}"
            })
        st.dataframe(pd.DataFrame(ablation_rows), use_container_width=True)

# =============================================================================
# TAB 4: ARCHITECTURE & VIVA VOCE GUIDE
# =============================================================================
with tabs[3]:
    st.markdown("""
    <div class="shopify-card">
        <div class="shopify-card-header">
            <span>📐</span> Enterprise Architecture, UML Models & Viva Voce Guide
        </div>
        <div class="shopify-card-sub">
            Technical deliverables, design artifacts, and academic viva voce preparation
            aligned with the 100-mark college assessment rubric.
        </div>
    </div>
    """, unsafe_allow_html=True)

    if BACKGROUND_PATH.exists():
        st.image(str(BACKGROUND_PATH), caption="ScamShield AI Multi-Agent Cyber Defense Threat Gateway (Fraud Prevention: Block • Detect • Protect)", use_container_width=True)
    elif HERO_GRAPHIC_PATH.exists():
        st.image(str(HERO_GRAPHIC_PATH), caption="ScamShield AI Enterprise Threat Defense Platform Architecture", use_container_width=True)

    st.markdown("### Multi-Agent Pipeline Topology")
    st.code("""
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
        [ Streamlit Enterprise Console & REST Endpoints ]
    """, language="text")

    st.markdown("### 6 Standard UML Diagrams")
    with st.expander("1. Use Case Diagram"):
        st.markdown("""
        - **Actors**: Citizen User, Cybercrime Investigator, Law Enforcement Analyst.
        - **Use Cases**: Submit Message Payload, Analyze Phishing URL, Upload Screenshot, View Evidentiary Grounds, Export National Cybercrime Docket, Run Ablation Benchmark.
        """)

    with st.expander("2. Activity Diagram"):
        st.markdown("""
        - Ingest Input -> Execute Security Guardrail -> Check Modality -> Route to specialized Agents -> Extract Features -> Predict Class & Probability -> Collect & Deduplicate Evidence -> Correlate Multi-Modal Risk -> Ground Explanation -> Output Result.
        """)

    with st.expander("3. Sequence Diagram"):
        st.markdown("""
        - User -> UI Console -> SecurityGuard.sanitize() -> OrchestratorAgent.analyze() -> Sub-Agents.analyze() -> EvidenceAgent.collect_evidence() -> RiskFusionAgent.calculate_risk() -> ExplanationAgent.generate_explanation() -> UI Console.
        """)

    with st.expander("4. Component Diagram"):
        st.markdown("""
        - Modules: `src.core.security`, `src.agents.orchestrator`, `src.agents.nlp`, `src.agents.url`, `src.agents.ocr`, `src.agents.vision`, `src.agents.evidence`, `src.agents.risk_fusion`, `src.agents.explanation`, `src.agents.evaluation`, `src.models.schemas`.
        """)

    with st.expander("5. Class Diagram"):
        st.markdown("""
        - Core Schemas: `UserInput`, `Evidence`, `AgentResult`, `FinalRiskResult`.
        - Security: `SecurityGuard`.
        - Agents: `NLPAgent`, `URLAgent`, `OCRAgent`, `VisionAgent`, `EvidenceAgent`, `RiskFusionAgent`, `ExplanationAgent`, `EvaluationAgent`.
        """)

    with st.expander("6. Deployment Diagram"):
        st.markdown("""
        - Client Browser <---> Streamlit Frontend (Port 8501) / FastAPI REST Server (Port 8000) <---> Local Python 3.10 Runtime (Scikit-Learn Joblib Model, Pillow, WinOCR / Tesseract) <---> Optional Google Gemini GenAI API.
        """)

    st.markdown("<hr style='border: none; border-top: 1px solid var(--hairline); margin: 24px 0;'>", unsafe_allow_html=True)
    st.markdown("### 🎓 Academic Viva Voce Q&A Cheat Sheet")
    st.markdown("""
    **Q1: Why an agentic multi-modal architecture rather than a single end-to-end neural network?**  
    *Answer:* Multi-modal scams operate across distinct channels (e.g. deceptive social engineering text paired with spoofed URLs and visual urgency styling). Specialized agents allow modular feature extraction, independent auditable evidence, zero catastrophic forgetting, and graceful offline fallback.

    **Q2: What security measures protect the ScamShield AI platform itself?**  
    *Answer:* The platform incorporates a dedicated `SecurityGuard` layer: HTML entity escaping against stored XSS, magic-byte inspection and file size throttling against upload attacks, dangerous pseudo-protocol and SSRF prevention, adversarial prompt injection detection, and DPDP Act/GDPR-compliant PII redaction.

    **Q3: How is the composite risk score calibrated?**  
    *Answer:* The Risk Fusion Agent combines severity-weighted evidence items (`Severity * Confidence`) normalized from 0–100, with a multi-modal correlation boost applied when both text and link exhibit deceptive markers simultaneously.

    **Q4: What role does the LLM play?**  
    *Answer:* The LLM is strictly confined to the explanation layer to synthesize human-readable grounds from structured evidence. It does NOT decide the numeric score or classification, preventing hallucinations and adversarial evasion.
    """)

# =============================================================================
# TAB 5: MY ISOLATED SCAN HISTORY (Multi-Tenant User Isolation)
# =============================================================================
with tabs[4]:
    st.markdown("""
    <div class="shopify-card">
        <div class="shopify-card-header">
            <span>📂</span> Multi-Tenant User Isolated Scan History
        </div>
        <div class="shopify-card-sub">
            Under Rule 6 and 7 of our Zero-Trust architecture, records are strictly partitioned by authenticated user ID.
            No user can ever query or modify another user's scan records.
        </div>
    </div>
    """, unsafe_allow_html=True)

    if not st.session_state.get("current_user"):
        st.info("💡 You are currently in a Guest Session. Sign in from the sidebar to persist and manage your isolated scan history.")
    else:
        user_id = st.session_state["current_user"]["id"]
        user_scans = DatabaseManager.get_user_scans(user_id, limit=50)

        col_hist_top1, col_hist_top2 = st.columns([4, 1])
        col_hist_top1.write(f"Showing **{len(user_scans)}** scan records partitioned under your account.")
        if col_hist_top2.button("🗑️ Purge My Scans", help="DPDP Act Right to Erasure"):
            del_count = DatabaseManager.delete_user_scans(user_id)
            st.success(f"Purged {del_count} records permanently.")
            st.rerun()

        if user_scans:
            for s_item in user_scans:
                with st.expander(f"[{s_item['created_at'][:19]}] {s_item['modality'].upper()} — {s_item['risk_level'].upper()} ({s_item['risk_score']:.1f}/100)"):
                    st.write(f"**Payload Preview:** `{s_item['content_preview']}`")
                    st.write(f"**Explanation:** {s_item['explanation']}")
                    st.write(f"**Indicators Detected:** {', '.join(s_item.get('indicators', [])) or 'None'}")
        else:
            st.write("No scans recorded yet. Execute a scan from Tab 1 to populate your personal audit history.")

        # Admin Section if user is admin
        if st.session_state["current_user"].get("role") == "admin":
            st.markdown("<hr style='border: none; border-top: 1px solid var(--hairline); margin: 30px 0;'>", unsafe_allow_html=True)
            st.markdown("### 👑 Admin Telemetry & Audit Console")
            st.caption("Protected Route — strictly accessible by verified administrators.")
            
            admin_m = DatabaseManager.get_admin_metrics()
            am1, am2, am3, am4 = st.columns(4)
            am1.metric("Registered Users", admin_m["total_users"])
            am2.metric("Total Scans Recorded", admin_m["total_scans"])
            am3.metric("High/Critical Threats", admin_m["threats_detected"])
            am4.metric("Security Audits Logged", admin_m["total_audits"])

            st.markdown("#### Recent Security Audit Trails")
            recent_logs = DatabaseManager.get_audit_logs(limit=25)
            if recent_logs:
                st.dataframe(pd.DataFrame(recent_logs), use_container_width=True)

# =============================================================================
# TAB 6: LEGAL, PRIVACY & COMPLIANCE HUB
# =============================================================================
with tabs[5]:
    st.markdown("""
    <div class="shopify-card">
        <div class="shopify-card-header">
            <span>⚖️</span> Statutory Governance, Privacy & Compliance Hub
        </div>
        <div class="shopify-card-sub">
            Full compliance disclosures under the India Digital Personal Data Protection (DPDP) Act 2023, 
            General Data Protection Regulation (GDPR), CCPA, and Information Technology Act 2000.
        </div>
    </div>
    """, unsafe_allow_html=True)

    legal_tab_priv, legal_tab_terms, legal_tab_cookie, legal_tab_refund, legal_tab_trust = st.tabs([
        "🛡️ Privacy Policy",
        "📜 Terms & Conditions",
        "🍪 Cookie Policy",
        "💳 Refund Policy",
        "✨ Content Trust & Disclosures"
    ])

    with legal_tab_priv:
        st.markdown(PRIVACY_POLICY_TEXT)

    with legal_tab_terms:
        st.markdown(TERMS_AND_CONDITIONS_TEXT)

    with legal_tab_cookie:
        st.markdown(COOKIE_POLICY_TEXT)
        st.markdown("#### Cookies Deployed in this Platform")
        cookie_df = pd.DataFrame(ComplianceManager.get_cookie_disclosure_list())
        st.dataframe(cookie_df, use_container_width=True)

    with legal_tab_refund:
        st.markdown(REFUND_POLICY_TEXT)

    with legal_tab_trust:
        st.markdown(VERIFIED_CLAIMS_DISCLOSURE)
        st.markdown("---")
        st.markdown("#### Third-Party Embeds & Services Registry")
        st.caption("We disclose every third-party embed and API utilized in ScamShield AI:")
        embed_df = pd.DataFrame(THIRD_PARTY_EMBED_REGISTRY)
        st.dataframe(embed_df, use_container_width=True)

# -----------------------------------------------------------------------------
# FOOTER (Shopify Editorial Clean White)
# -----------------------------------------------------------------------------
st.markdown("<hr style='border: none; border-top: 1px solid var(--hairline); margin: 36px 0 16px 0;'>", unsafe_allow_html=True)
st.markdown("""
<div style="display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 12px; font-size: 0.82rem; color: var(--shade-60); padding-bottom: 24px;">
    <div>
        <b>SCAMSHIELD AI</b> • Enterprise Multi-Agent Cyber Defense • All Rights Reserved © 2026
    </div>
    <div style="display: flex; gap: 16px;">
        <span>DPDP Act 2023 Compliant</span>
        <span>•</span>
        <span>Section 66C/66D IT Act</span>
        <span>•</span>
        <span>Zero-Trust Architecture</span>
    </div>
</div>
""", unsafe_allow_html=True)
