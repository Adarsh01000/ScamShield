import sys
import os
sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

from src.agents.orchestrator import OrchestratorAgent

def test_orchestrator_safe():
    orchestrator = OrchestratorAgent()
    result = orchestrator.analyze("Hello, how are you?")
    
    assert result.risk_score == 0.0
    assert len(result.indicators) == 0
    assert "safe" in result.recommendation.lower()

def test_orchestrator_scam():
    orchestrator = OrchestratorAgent()
    result = orchestrator.analyze("URGENT: Please share your OTP to avoid account block.")
    
    assert result.risk_score == 74.0
    assert "urgency_language" in result.indicators
    assert "credential_request" in result.indicators
    assert "suspicious" in result.explanation.lower()
