import os
import sys
sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

from src.api import (
    app,
    root,
    analyze_text,
    analyze_url,
    analyze_quick_scan,
    get_evaluation_report,
    get_privacy_policy,
    get_terms,
    get_cookie_policy,
    get_refund_policy,
    TextAnalysisRequest,
    URLAnalysisRequest,
    QuickScanRequest
)

def test_api_root():
    data = root()
    assert data["status"] == "online"
    assert "security_controls" in data
    assert data["security_controls"]["xss_sanitization"] == "enforced"
    assert data["security_controls"]["jwt_authentication"] == "active"
    assert data["security_controls"]["rbac"] == "enforced"

def test_api_analyze_text():
    res = analyze_text(TextAnalysisRequest(text="URGENT: Please share your OTP to avoid account block."))
    assert res.risk_score == 74.0
    assert "urgency_language" in res.indicators

def test_api_analyze_url():
    res = analyze_url(URLAnalysisRequest(url="http://paypal-security-update-center.xyz/login.php"))
    assert res.risk_score >= 50.0

def test_api_quick_scan():
    res = analyze_quick_scan(QuickScanRequest(query="URGENT: electricity disconnected tonight"))
    assert res.risk_score > 0.0
    assert "coercive_threat" in res.indicators or "urgency_language" in res.indicators

def test_api_evaluation_report():
    report = get_evaluation_report()
    assert "text_evaluation" in report
    assert "ablation_experiments" in report

def test_api_compliance_endpoints():
    p = get_privacy_policy()
    assert "DPDP Act" in p["content"]

    t = get_terms()
    assert "Section 66C" in t["content"] or "66D" in t["content"]

    c = get_cookie_policy()
    assert "_scamshield_token" in c["content"]

    r = get_refund_policy()
    assert "14-Day Money-Back Guarantee" in r["content"]
