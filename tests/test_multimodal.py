import os
import sys
sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

from src.models.schemas import UserInput
from src.agents.url import URLAgent
from src.agents.ocr import OCRAgent
from src.agents.vision import VisionAgent
from src.agents.orchestrator import OrchestratorAgent
from src.agents.evaluation import EvaluationAgent

def test_url_agent_legitimate():
    agent = URLAgent()
    res = agent.analyze(UserInput(content="https://www.google.com", modality="url"))
    assert res.modality_score < 30.0
    assert len(res.evidence_list) == 0

def test_url_agent_phishing():
    agent = URLAgent()
    res = agent.analyze(UserInput(content="http://paypal-security-update-center.xyz/login.php", modality="url"))
    assert res.modality_score >= 60.0
    indicators = [e.indicator for e in res.evidence_list]
    assert "ml_url_phishing_risk" in indicators or "suspicious_tld" in indicators

def test_ocr_agent_preset():
    agent = OCRAgent()
    res = agent.analyze(UserInput(content="sbi_kyc_fraud.png", image_name="sbi_kyc_fraud.png", modality="screenshot"))
    assert len(res.metadata.get("extracted_text", "")) > 10
    assert len(res.metadata.get("extracted_urls", [])) >= 1
    assert "screenshot_text_extracted" in [e.indicator for e in res.evidence_list]

def test_vision_agent():
    agent = VisionAgent()
    res = agent.analyze(UserInput(content="", modality="screenshot"))
    assert res.modality_score == 0.0

def test_orchestrator_url_routing():
    orchestrator = OrchestratorAgent()
    res = orchestrator.analyze("http://account-verification-amazon.top/signin-secure", modality="url")
    assert res.risk_score >= 50.0
    assert any("url" in e.source for e in res.evidences)

def test_orchestrator_text_with_embedded_url():
    orchestrator = OrchestratorAgent()
    text = "URGENT: Your account is suspended. Verify immediately at http://paypal-security-update-center.xyz/login.php"
    res = orchestrator.analyze(text, modality="text")
    assert res.risk_score >= 60.0
    sources = [e.source for e in res.evidences]
    assert "nlp_agent" in sources
    assert "url_agent" in sources

def test_orchestrator_screenshot_pipeline():
    orchestrator = OrchestratorAgent()
    res = orchestrator.analyze(content="sbi_kyc_fraud.png", image_name="sbi_kyc_fraud.png", modality="screenshot")
    assert res.risk_score >= 50.0
    assert len(res.evidences) > 1
    assert res.risk_level in ["Severe Scam / High Risk", "Suspicious / Moderate Risk"]

def test_evaluation_agent():
    eval_agent = EvaluationAgent()
    report = eval_agent.generate_full_report()
    assert "text_evaluation" in report
    assert "url_evaluation" in report
    assert "ablation_experiments" in report
    assert report["url_evaluation"]["data_leakage_overlap_count"] == 0
    assert report["url_evaluation"]["f1_score"] >= 0.80


def test_real_sample_image_bytes_pipeline():
    sample_path = os.path.join(os.path.dirname(__file__), "..", "sample_data", "sbi_kyc_fraud.png")
    with open(sample_path, "rb") as f:
        img_bytes = f.read()
    orchestrator = OrchestratorAgent()
    res = orchestrator.analyze(content="sbi_kyc_fraud.png", image_bytes=img_bytes, image_name="sbi_kyc_fraud.png", modality="screenshot")
    assert res.risk_score >= 50.0
    assert any(e.source in ("ocr_agent", "ocr_nlp_agent", "ocr_url_agent", "vision_agent") for e in res.evidences)
