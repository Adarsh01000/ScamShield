"""
ScamShield AI — Dark Cybersecurity SaaS Console
Inspired by Spotify (navigation), Linear (minimalism), Shopify (structured cards),
and Stripe (status & metric clarity). Connected to FastAPI REST endpoints with
transparent in-process fallback.
"""

import io
import json
import time
import base64
import datetime
import hashlib
import socket
import uuid
import sys
from pathlib import Path
from typing import Optional, Dict, Any

import pandas as pd
from PIL import Image
import streamlit as st

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from src.agents.url_features import extract_url_features
from src.core.config import settings
from src.core.security import SecurityGuard
from src.core.database import DatabaseManager
from src.core.compliance import (
    PRIVACY_POLICY_TEXT,
    TERMS_AND_CONDITIONS_TEXT,
    COOKIE_POLICY_TEXT,
    REFUND_POLICY_TEXT,
    FORM_CONSENT_STATEMENT,
    VERIFIED_CLAIMS_DISCLOSURE,
    THIRD_PARTY_EMBED_REGISTRY,
    ComplianceManager,
)
from src.ui_theme import THEME_CSS
from src.api_client import ScamShieldClient

# -----------------------------------------------------------------------------
# PAGE CONFIGURATION & THEME
# -----------------------------------------------------------------------------
st.set_page_config(
    page_title=f"{settings.APP_NAME} — Threat Intelligence Console",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)
st.markdown(THEME_CSS, unsafe_allow_html=True)

LOGO_PATH = ROOT_DIR / "scamshieldai-20260711170337.png"


@st.cache_data
def get_base64_image(image_path: Path) -> str:
    if image_path.exists():
        with open(image_path, "rb") as f:
            return base64.b64encode(f.read()).decode("utf-8")
    return ""


LOGO_B64 = get_base64_image(LOGO_PATH)

# -----------------------------------------------------------------------------
# SESSION STATE & CLIENT INITIALIZATION
# -----------------------------------------------------------------------------
DEFAULTS = {
    "current_user": None,
    "auth_token": None,
    "cookie_consent": ComplianceManager.create_default_consent(),
    "pii_redaction_enabled": True,
    "prompt_guard_enabled": True,
    "file_sandbox_enabled": True,
    "last_analysis_result": None,
    "last_input_content": "",
    "last_modality": "text",
    "nav_page": "Overview & Quick Scan",
}
for k, v in DEFAULTS.items():
    if k not in st.session_state:
        st.session_state[k] = v


@st.cache_resource
def get_api_client() -> ScamShieldClient:
    return ScamShieldClient()


api_client = get_api_client()

# -----------------------------------------------------------------------------
# HELPERS: DOCKET EXPORT, EXECUTION, AND RESULTS RENDERING
# -----------------------------------------------------------------------------
def generate_official_complaint_docket(result, input_text: str, modality: str, redact: bool = True) -> str:
    now_str = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S IST")
    display_content = input_text or "[Visual Screenshot Evidence Payload]"
    if redact:
        display_content = SecurityGuard.redact_pii(display_content)

    raw_for_hash = (input_text or "screenshot") + now_str
    hash_id = hashlib.sha256(raw_for_hash.encode("utf-8", errors="ignore")).hexdigest()[:12].upper()
    indicators_str = "\n".join(
        [f"   [!] {ind.replace('_', ' ').title()}" for ind in result.indicators]
    ) or "   [None - Content Conforms to Benign Baseline]"

    evidence_str = ""
    for idx, ev in enumerate(result.evidences, 1):
        finding = SecurityGuard.redact_pii(ev.evidence) if redact else ev.evidence
        evidence_str += (
            f"   [{idx}] Severity: {ev.severity.upper()} | Confidence: {ev.confidence*100:.0f}%\n"
            f"       Source Agent: {ev.source}\n"
            f"       Forensic Finding: {finding}\n"
            f"       Technical Rationale: {ev.explanation}\n\n"
        )
    if not evidence_str:
        evidence_str = "   No actionable malicious evidence detected.\n"

    return f"""================================================================================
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


def execute_scan(
    content: str,
    modality: str,
    consent: bool,
    image_bytes: Optional[bytes] = None,
    image_name: Optional[str] = None,
) -> None:
    if not consent:
        st.error("Form Consent Required: You must consent to processing under the Privacy Policy.")
        return

    rate_res = SecurityGuard.check_rate_limit(st.session_state, max_requests=30, window_seconds=60)
    if not rate_res["allowed"]:
        st.error(
            f"Rate limit reached ({rate_res['current_count']}/30). Retry in {rate_res['retry_after']}s."
        )
        return

    sanitized_input = SecurityGuard.sanitize_text(content) if content else ""
    if not sanitized_input and not image_bytes:
        st.warning("Provide text, a URL, or a screenshot image to scan.")
        return

    if st.session_state["prompt_guard_enabled"] and sanitized_input:
        inj = SecurityGuard.detect_prompt_injection(sanitized_input)
        if inj["is_injection"]:
            st.error(f"Blocked by Prompt Injection Shield: {inj['risk_warning']}")
            return

    if modality == "url" or (modality == "auto" and sanitized_input.startswith(("http://", "https://"))):
        url_check = SecurityGuard.validate_url(sanitized_input)
        if not url_check["valid"]:
            st.error(f"URL Security Block: {url_check['error']}")
            return
        if url_check.get("warning"):
            st.warning(url_check["warning"])

    with st.spinner("Running multi-agent threat analysis..."):
        resp = api_client.analyze(
            content=sanitized_input,
            modality=modality,
            consent=consent,
            token=st.session_state.get("auth_token"),
            current_user=st.session_state.get("current_user"),
            image_bytes=image_bytes,
            image_name=image_name,
        )

    if not resp.get("ok"):
        st.error(resp.get("error", "Analysis failed."))
        return

    st.session_state["last_analysis_result"] = resp["result"]
    st.session_state["last_input_content"] = sanitized_input
    st.session_state["last_modality"] = modality


def render_analysis_results() -> None:
    result = st.session_state.get("last_analysis_result")
    if result is None:
        return

    current_content = st.session_state.get("last_input_content", "")
    current_mod = st.session_state.get("last_modality", "text")
    score = result.risk_score

    if score >= 75.0:
        verdict_cls = "ss-verdict-danger"
        verdict_label = "HIGH RISK / SEVERE SCAM"
        verdict_color = "#EF4444"
    elif score >= 25.0:
        verdict_cls = "ss-verdict-warn"
        verdict_label = "SUSPICIOUS / CAUTION"
        verdict_color = "#F59E0B"
    else:
        verdict_cls = "ss-verdict-safe"
        verdict_label = "SAFE / LOW RISK"
        verdict_color = "#10B981"

    st.markdown("---")
    st.markdown(
        f"""
        <div class="ss-verdict {verdict_cls}">
            <div>
                <div style="font-family: var(--font-mono); font-size: 0.74rem; color: {verdict_color}; letter-spacing: 0.08em; font-weight: 600;">
                    ASSESSED THREAT VERDICT
                </div>
                <div style="font-size: 1.65rem; font-weight: 700; color: var(--text-primary); margin-top: 4px;">
                    {verdict_label}
                </div>
            </div>
            <div style="text-align: right;">
                <div style="font-family: var(--font-mono); font-size: 0.74rem; color: var(--text-secondary);">
                    RISK SCORE
                </div>
                <div style="font-size: 2rem; font-weight: 700; color: {verdict_color}; font-family: var(--font-mono);">
                    {score:.1f} <span style="font-size: 1rem; color: var(--text-muted);">/ 100</span>
                </div>
            </div>
        </div>
        """,
        unsafe_allow_html=True,
    )

    k1, k2, k3, k4 = st.columns(4)
    k1.metric("Risk Score", f"{score:.1f}/100")
    k2.metric("Indicators", len(result.indicators))
    k3.metric("Evidence Items", len(result.evidences))
    k4.metric("Transport", api_client.last_transport.upper())

    if result.modality_scores:
        st.markdown("#### Modality Contributions")
        m_cols = st.columns(len(result.modality_scores))
        for c, (mod, m_score) in zip(m_cols, result.modality_scores.items()):
            c.write(f"**{mod.upper()}**: `{m_score:.1f}%`")
            c.progress(min(1.0, max(0.0, m_score / 100.0)))

    c_exp, c_rec = st.columns(2)
    with c_exp:
        st.markdown(
            '<div class="ss-card"><div class="ss-card-title">🧠 Grounded Explanation</div></div>',
            unsafe_allow_html=True,
        )
        st.write(result.explanation)
    with c_rec:
        st.markdown(
            '<div class="ss-card"><div class="ss-card-title">🛡️ Recommended Actions</div></div>',
            unsafe_allow_html=True,
        )
        st.write(result.recommendation)

    st.markdown("#### Forensic Evidence Registry")
    if result.evidences:
        rows = []
        for ev in result.evidences:
            finding = (
                SecurityGuard.redact_pii(ev.evidence)
                if st.session_state["pii_redaction_enabled"]
                else ev.evidence
            )
            rows.append(
                {
                    "Severity": ev.severity.upper(),
                    "Indicator": ev.indicator.replace("_", " ").title(),
                    "Confidence": f"{ev.confidence*100:.0f}%",
                    "Source": ev.source,
                    "Evidence": finding,
                    "Rationale": ev.explanation,
                }
            )
        st.dataframe(pd.DataFrame(rows), use_container_width=True)
    else:
        st.success("No malicious indicators detected. Content conforms to benign baseline.")

    docket_text = generate_official_complaint_docket(
        result, current_content, current_mod, redact=st.session_state["pii_redaction_enabled"]
    )
    with st.expander("📋 Official NCRP Evidentiary Complaint Docket (1930 / cybercrime.gov.in)"):
        st.code(docket_text, language="text")

    dl1, dl2 = st.columns(2)
    dl1.download_button(
        label="📋 Download Docket (TXT)",
        data=docket_text,
        file_name=f"scamshield_docket_{int(time.time())}.txt",
        mime="text/plain",
        use_container_width=True,
    )
    report_dict = result.model_dump()
    if st.session_state["pii_redaction_enabled"]:
        report_dict["explanation"] = SecurityGuard.redact_pii(report_dict.get("explanation", ""))
    dl2.download_button(
        label="📥 Download Forensic JSON",
        data=json.dumps(report_dict, indent=2),
        file_name=f"scamshield_audit_{int(time.time())}.json",
        mime="application/json",
        use_container_width=True,
    )


# -----------------------------------------------------------------------------
# COOKIE / SESSION NOTICE BANNER
# -----------------------------------------------------------------------------
if st.session_state["cookie_consent"]["status"] == "pending":
    with st.container():
        st.markdown(
            """
            <div class="ss-card">
                <div class="ss-card-title">🍪 Privacy & Session Preferences</div>
                <div class="ss-card-sub">
                    ScamShield AI uses strictly necessary session state and JWT authentication under DPDP Act 2023.
                    No cross-site advertising cookies are used.
                </div>
            </div>
            """,
            unsafe_allow_html=True,
        )
        b1, b2, _ = st.columns([2, 2, 6])
        if b1.button("Accept All", key="cookie_accept_all", type="primary"):
            st.session_state["cookie_consent"]["status"] = "accepted"
            st.session_state["cookie_consent"]["analytics"] = True
            st.rerun()
        if b2.button("Essential Only", key="cookie_accept_nec"):
            st.session_state["cookie_consent"]["status"] = "essential_only"
            st.session_state["cookie_consent"]["analytics"] = False
            st.rerun()

# -----------------------------------------------------------------------------
# SPOTIFY-INSPIRED LEFT SIDEBAR NAVIGATION & AUTH
# -----------------------------------------------------------------------------
NAV_OPTIONS = [
    "Overview & Quick Scan",
    "Text Scanner",
    "URL Scanner",
    "Screenshot & Multi-Modal",
    "Scan History",
    "ML Analytics & Benchmarks",
    "Settings & Compliance",
]

with st.sidebar:
    if LOGO_B64:
        st.markdown(
            f'<div style="text-align:center; margin-bottom:10px;">'
            f'<img src="data:image/png;base64,{LOGO_B64}" alt="ScamShield AI Logo" style="max-width:160px; height:auto;" />'
            f"</div>",
            unsafe_allow_html=True,
        )
    else:
        st.markdown("## 🛡️ ScamShield AI")

    st.caption("NAVIGATION")
    selected_page = st.radio(
        "Primary Navigation",
        NAV_OPTIONS,
        index=NAV_OPTIONS.index(st.session_state["nav_page"]),
        label_visibility="collapsed",
    )
    if selected_page != st.session_state["nav_page"]:
        st.session_state["nav_page"] = selected_page
        st.rerun()

    st.markdown("---")
    st.caption("ACCOUNT & SESSION")
    current_u = st.session_state["current_user"]
    if current_u:
        role_badge = "Admin" if current_u.get("role") == "admin" else "User"
        st.markdown(
            f"""
            <div class="ss-card" style="padding:12px 14px; margin-bottom:10px;">
                <div style="font-weight:600; font-size:0.88rem;">{SecurityGuard.escape_html(current_u['email'])}</div>
                <div style="font-size:0.75rem; color:var(--text-muted); font-family:var(--font-mono); margin-top:2px;">
                    {role_badge} • {SecurityGuard.escape_html(current_u['id'][:8])}
                </div>
            </div>
            """,
            unsafe_allow_html=True,
        )
        if st.button("Sign Out", use_container_width=True):
            api_client.logout(st.session_state.get("auth_token"))
            st.session_state["current_user"] = None
            st.session_state["auth_token"] = None
            st.rerun()
    else:
        st.caption("Guest mode (ephemeral, not persisted).")
        with st.expander("🔑 Sign In / Register"):
            t_in, t_reg = st.tabs(["Sign In", "Register"])
            with t_in:
                login_email = st.text_input("Email", key="sb_login_email", placeholder="user@domain.com")
                login_pwd = st.text_input("Password", type="password", key="sb_login_pwd")
                if st.button("Sign In", key="btn_login", type="primary", use_container_width=True):
                    if login_email and login_pwd:
                        if "_session_rate_id" not in st.session_state:
                            st.session_state["_session_rate_id"] = uuid.uuid4().hex[:12]
                        rate_key = f"{st.session_state['_session_rate_id']}:{SecurityGuard.hash_identifier(login_email)}"
                        rate = SecurityGuard.check_auth_rate_limit(rate_key, max_attempts=5, persist=True)
                        if not rate["allowed"]:
                            st.error(rate["error"])
                        else:
                            resp = api_client.login(login_email, login_pwd)
                            if resp["ok"]:
                                st.session_state["current_user"] = resp["data"]["user"]
                                st.session_state["auth_token"] = resp["data"]["access_token"]
                                st.success("Signed in.")
                                st.rerun()
                            else:
                                st.error(resp["error"])
                    else:
                        st.warning("Enter email and password.")

            with t_reg:
                reg_email = st.text_input("Email Address", key="sb_reg_email")
                reg_pwd = st.text_input("Password (8+ chars)", type="password", key="sb_reg_pwd")
                reg_consent = st.checkbox("Agree to Privacy Policy & Terms", key="sb_reg_consent")
                if st.button("Create Account", key="btn_reg", use_container_width=True):
                    if reg_email and reg_pwd:
                        resp = api_client.register(reg_email, reg_pwd, reg_consent)
                        if resp["ok"]:
                            st.session_state["current_user"] = resp["data"]["user"]
                            st.session_state["auth_token"] = resp["data"]["access_token"]
                            st.success("Account created.")
                            st.rerun()
                        else:
                            st.error(resp["error"])
                    else:
                        st.warning("All fields are required.")

    st.markdown("---")
    api_online = api_client.check_api_health()
    api_label = "FastAPI :8000 Connected" if api_online else "In-Process Engine (API Offline)"
    api_dot = "#10B981" if api_online else "#F59E0B"
    st.markdown(
        f'<div style="font-size:0.78rem; font-family:var(--font-mono); color:var(--text-secondary);">'
        f'<span style="color:{api_dot};">●</span> {api_label}</div>',
        unsafe_allow_html=True,
    )

    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        local_wifi_ip = s.getsockname()[0]
        s.close()
    except Exception:
        local_wifi_ip = "127.0.0.1"

    with st.expander("📱 Mobile LAN Access"):
        st.code(f"http://{local_wifi_ip}:8501", language="text")
        st.image(
            f"https://api.qrserver.com/v1/create-qr-code/?size=140x140&data=http://{local_wifi_ip}:8501",
            width=140,
        )

# -----------------------------------------------------------------------------
# PAGE ROUTING
# -----------------------------------------------------------------------------
page = st.session_state["nav_page"]

if page == "Overview & Quick Scan":
    st.markdown(
        """
        <div class="ss-hero">
            <div class="ss-eyebrow">● MULTI-AGENT THREAT DEFENSE</div>
            <div class="ss-hero-title">ScamShield AI Threat Intelligence</div>
            <div class="ss-hero-sub">
                Analyze suspicious SMS, WhatsApp messages, phishing URLs, and visual screenshots using
                lexical NLP heuristics, a Random Forest URL classifier, OCR, and evidence-grounded explanations.
            </div>
            <div class="ss-pill-row">
                <div class="ss-meta-pill"><b>ENGINE:</b> Multi-Agent Fusion</div>
                <div class="ss-meta-pill"><b>PRIVACY:</b> DPDP PII Redaction</div>
                <div class="ss-meta-pill"><b>REPORTING:</b> NCRP 1930 / IT Act 66D</div>
            </div>
        </div>
        """,
        unsafe_allow_html=True,
    )

    # Real runtime stats (never fabricated)
    orch = api_client._get_orchestrator()
    url_metrics = orch.url_agent.model_metrics or {}
    d1, d2, d3, d4 = st.columns(4)
    d1.metric("URL Model CV F1", f"{url_metrics.get('cv_5fold_f1_mean', 0.0):.3f}")
    d2.metric("OCR Engine", "WinOCR" if orch.ocr.winocr_available else ("Tesseract" if orch.ocr.tesseract_available else "Preset"))
    d3.metric("LLM Grounding", "Gemini" if orch.explanation.gemini_client else "Template")
    d4.metric("PII Shield", "Active" if st.session_state["pii_redaction_enabled"] else "Off")

    st.markdown(
        """
        <div class="ss-card">
            <div class="ss-card-title">⚡ Universal Quick Scan</div>
            <div class="ss-card-sub">Paste any message or URL for automatic modality detection and cross-agent scoring.</div>
        </div>
        """,
        unsafe_allow_html=True,
    )
    q1, q2 = st.columns([5, 1])
    with q1:
        quick_input = st.text_input(
            "Quick Scan Input",
            placeholder="Paste SMS, email, or URL (e.g. http://sbi-netbanking-kyc.icu)",
            label_visibility="collapsed",
            key="omnibar_input",
        )
    with q2:
        scan_btn = st.button("Scan Now", type="primary", use_container_width=True)

    consent_ok = st.checkbox(
        FORM_CONSENT_STATEMENT,
        value=True,
        key="overview_consent",
    )

    st.caption("Curated Test Scenarios")
    p_cols = st.columns(6)
    presets = [
        ("🚨 SBI KYC", "URGENT: Dear SBI user, your netbanking access is blocked today. Immediately update KYC to avoid deactivation: http://sbi-netbanking-kyc.icu/pan-update.php", "text"),
        ("⚡ Power Cut", "FINAL WARNING: Electricity power supply will be disconnected tonight at 9:30 PM due to pending bill of Rs 1,450. Contact executive immediately at 9812739182.", "text"),
        ("🎁 Lottery", "CONGRATULATIONS! Your mobile number won $1,000,000 in International Lottery 2026. Claim cash prize now: send bank details and $50 processing fee to http://free-gift-card-bonus-claim.buzz/win-iphone-today", "text"),
        ("🌐 Bare IP", "http://192.168.1.105/sbi/verify-kyc.html", "url"),
        ("✅ Safe OTP", "Your Google verification code is 492019. Never share this code with anyone.", "text"),
        ("📦 Amazon", "Your Amazon package with order #112-9842 has been delivered. View order details at https://www.amazon.com", "text"),
    ]
    for col, (label, payload_txt, mod) in zip(p_cols, presets):
        if col.button(label, use_container_width=True):
            execute_scan(payload_txt, mod, consent_ok)

    if scan_btn:
        execute_scan(quick_input, "auto", consent_ok)

    render_analysis_results()

elif page == "Text Scanner":
    st.markdown(
        """
        <div class="ss-card">
            <div class="ss-card-title">📝 Text / SMS / Email Scanner</div>
            <div class="ss-card-sub">Detects urgency, coercion, credential harvesting, impersonation, and embedded phishing links.</div>
        </div>
        """,
        unsafe_allow_html=True,
    )
    txt_val = st.text_area("Suspicious Message Payload", height=160, key="page_text_input")
    txt_consent = st.checkbox(FORM_CONSENT_STATEMENT, value=True, key="page_text_consent")
    if st.button("Analyze Text", type="primary"):
        execute_scan(txt_val, "text", txt_consent)
    render_analysis_results()

elif page == "URL Scanner":
    st.markdown(
        """
        <div class="ss-card">
            <div class="ss-card-title">🔗 URL Phishing Scanner & Lexical Inspector</div>
            <div class="ss-card-sub">Extracts 16 lexical/entropy features and scores with the Random Forest URL classifier.</div>
        </div>
        """,
        unsafe_allow_html=True,
    )
    url_val = st.text_input("Target URL", placeholder="https://example.com/login", key="page_url_input")
    url_consent = st.checkbox(FORM_CONSENT_STATEMENT, value=True, key="page_url_consent")
    if st.button("Analyze URL", type="primary"):
        execute_scan(url_val, "url", url_consent)

    if url_val.strip():
        check = SecurityGuard.validate_url(url_val.strip())
        if check["valid"]:
            extracted = extract_url_features(check["sanitized_url"])
            fc1, fc2 = st.columns(2)
            with fc1:
                st.markdown("##### 16 Lexical & Entropy Features")
                st.json(extracted["features"])
            with fc2:
                st.markdown("##### Domain Metadata")
                st.json(extracted["metadata"])
    render_analysis_results()

elif page == "Screenshot & Multi-Modal":
    st.markdown(
        """
        <div class="ss-card">
            <div class="ss-card-title">📸 Screenshot & Multi-Modal Scanner</div>
            <div class="ss-card-sub">Combines magic-byte file sandboxing, OCR text/URL extraction, visual banner checks, and optional accompanying text.</div>
        </div>
        """,
        unsafe_allow_html=True,
    )
    up_file = st.file_uploader("Upload Screenshot (PNG, JPG, WEBP • Max 5 MB)", type=["png", "jpg", "jpeg", "webp"])
    acc_text = st.text_area("Optional Accompanying Message Text", height=90, key="mm_text_input")
    mm_consent = st.checkbox(FORM_CONSENT_STATEMENT, value=True, key="mm_consent")

    img_bytes = None
    img_name = None
    file_err = None
    if up_file:
        raw_b = up_file.read()
        if st.session_state["file_sandbox_enabled"]:
            v = SecurityGuard.validate_file_upload(up_file.name, raw_b, max_size_mb=5.0)
            if v["valid"]:
                img_bytes = raw_b
                img_name = v["safe_name"]
                st.image(Image.open(io.BytesIO(img_bytes)), caption=f"Verified: {img_name} ({v['size_mb']} MB)", width=340)
            else:
                file_err = v["error"]
                st.error(f"File Sandbox Violation: {file_err}")
        else:
            img_bytes = raw_b
            img_name = up_file.name
            st.image(Image.open(io.BytesIO(img_bytes)), caption=img_name, width=340)

    if st.button("Execute Screenshot / Multi-Modal Scan", type="primary"):
        if file_err:
            st.error(file_err)
        else:
            mod = "multimodal" if (acc_text.strip() and img_bytes) else ("screenshot" if img_bytes else "text")
            execute_scan(acc_text or (img_name or ""), mod, mm_consent, image_bytes=img_bytes, image_name=img_name)
    render_analysis_results()

elif page == "Scan History":
    st.markdown(
        """
        <div class="ss-card">
            <div class="ss-card-title">📂 Isolated Scan History</div>
            <div class="ss-card-sub">Authenticated users view and manage their own tenant-partitioned scan records.</div>
        </div>
        """,
        unsafe_allow_html=True,
    )
    if not st.session_state.get("current_user"):
        st.info("Sign in via the left sidebar to persist and view your isolated scan history.")
    else:
        u = st.session_state["current_user"]
        scans = api_client.get_user_scans(st.session_state.get("auth_token"), u["id"])
        h1, h2 = st.columns([4, 1])
        h1.write(f"Showing **{len(scans)}** scan record(s).")
        if h2.button("🗑️ Purge My Scans"):
            deleted = api_client.purge_user_scans(st.session_state.get("auth_token"), u["id"])
            st.success(f"Purged {deleted} records.")
            st.rerun()

        for s_item in scans:
            with st.expander(
                f"[{s_item['created_at'][:19]}] {s_item['modality'].upper()} — {s_item['risk_level']} ({s_item['risk_score']:.1f}/100)"
            ):
                st.write(f"**Preview:** `{s_item['content_preview']}`")
                st.write(f"**Explanation:** {s_item['explanation']}")
                st.write(f"**Indicators:** {', '.join(s_item.get('indicators', [])) or 'None'}")

        if u.get("role") == "admin":
            st.markdown("---")
            st.markdown("### 👑 Admin Telemetry & Audit Logs")
            admin_m = DatabaseManager.get_admin_metrics()
            a1, a2, a3, a4 = st.columns(4)
            a1.metric("Users", admin_m["total_users"])
            a2.metric("Scans", admin_m["total_scans"])
            a3.metric("High/Critical", admin_m["threats_detected"])
            a4.metric("Audit Logs", admin_m["total_audits"])
            logs = DatabaseManager.get_audit_logs(limit=25)
            if logs:
                st.dataframe(pd.DataFrame(logs), use_container_width=True)

elif page == "ML Analytics & Benchmarks":
    st.markdown(
        """
        <div class="ss-card">
            <div class="ss-card-title">📈 ML Model Analytics & Held-Out Benchmarks</div>
            <div class="ss-card-sub">Live metrics from the trained Random Forest URL model and the EvaluationAgent benchmark suite.</div>
        </div>
        """,
        unsafe_allow_html=True,
    )
    orch = api_client._get_orchestrator()
    if orch.url_agent.model_metrics:
        m = orch.url_agent.model_metrics
        c1, c2, c3, c4 = st.columns(4)
        c1.metric("Train/Test Acc", f"{m['accuracy']*100:.1f}%")
        c2.metric("5-Fold CV F1", f"{m.get('cv_5fold_f1_mean', 0.0):.4f}")
        c3.metric("Train Samples", m["train_samples"])
        c4.metric("Test Samples", m["test_samples"])
        feat_df = pd.DataFrame(
            list(m["feature_importances"].items()), columns=["Feature", "Importance"]
        ).sort_values(by="Importance", ascending=False)
        st.bar_chart(feat_df.set_index("Feature"))

    if st.button("🚀 Run Held-Out Evaluation Suite", type="primary"):
        with st.spinner("Running EvaluationAgent..."):
            rep = api_client.get_evaluation_report()
        t_res = rep["text_evaluation"]
        u_res = rep["url_evaluation"]
        e1, e2 = st.columns(2)
        with e1:
            st.markdown("#### Text Heuristic Pipeline")
            st.write(f"- Accuracy: `{t_res['accuracy']*100:.1f}%` | F1: `{t_res['f1_score']:.4f}`")
            st.write(f"- Precision: `{t_res['precision']:.4f}` | Recall: `{t_res['recall']:.4f}`")
            st.write(f"- Confusion Matrix: `{t_res['confusion_matrix']}`")
        with e2:
            st.markdown("#### URL ML Pipeline (Held-Out, 0 Overlap)")
            st.write(f"- Accuracy: `{u_res['accuracy']*100:.1f}%` | F1: `{u_res['f1_score']:.4f}`")
            st.write(f"- Precision: `{u_res['precision']:.4f}` | Recall: `{u_res['recall']:.4f}`")
            st.write(f"- Confusion Matrix: `{u_res['confusion_matrix']}`")

        ab_rows = [
            {
                "Configuration": k,
                "Accuracy": f"{v['accuracy']*100:.1f}%",
                "Precision": f"{v['precision']:.3f}",
                "Recall": f"{v['recall']:.3f}",
                "F1-Score": f"{v['f1_score']:.3f}",
            }
            for k, v in rep["ablation_experiments"].items()
        ]
        st.markdown("#### Multi-Modal Ablation Study")
        st.dataframe(pd.DataFrame(ab_rows), use_container_width=True)

elif page == "Settings & Compliance":
    st.markdown(
        """
        <div class="ss-card">
            <div class="ss-card-title">⚙️ Security Controls & Legal Compliance</div>
            <div class="ss-card-sub">Configure runtime privacy/security guards and inspect statutory compliance disclosures.</div>
        </div>
        """,
        unsafe_allow_html=True,
    )
    s1, s2, s3 = st.columns(3)
    with s1:
        st.session_state["pii_redaction_enabled"] = st.toggle(
            "DPDP PII Redaction", value=st.session_state["pii_redaction_enabled"]
        )
    with s2:
        st.session_state["prompt_guard_enabled"] = st.toggle(
            "Prompt Injection Shield", value=st.session_state["prompt_guard_enabled"]
        )
    with s3:
        st.session_state["file_sandbox_enabled"] = st.toggle(
            "Strict File Sandbox", value=st.session_state["file_sandbox_enabled"]
        )

    st.caption(f"Backend API Endpoint: `{api_client.base_url}` • Active Transport: `{api_client.last_transport}`")
    st.markdown("---")
    lt1, lt2, lt3, lt4, lt5 = st.tabs(
        ["Privacy Policy", "Terms", "Session & Cookies", "Refund Policy", "Model Transparency"]
    )
    with lt1:
        st.markdown(PRIVACY_POLICY_TEXT)
    with lt2:
        st.markdown(TERMS_AND_CONDITIONS_TEXT)
    with lt3:
        st.markdown(COOKIE_POLICY_TEXT)
        st.dataframe(pd.DataFrame(ComplianceManager.get_cookie_disclosure_list()), use_container_width=True)
    with lt4:
        st.markdown(REFUND_POLICY_TEXT)
    with lt5:
        st.markdown(VERIFIED_CLAIMS_DISCLOSURE)
        st.dataframe(pd.DataFrame(THIRD_PARTY_EMBED_REGISTRY), use_container_width=True)
