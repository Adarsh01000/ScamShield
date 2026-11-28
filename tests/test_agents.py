import sys
import os
sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

from src.models.schemas import UserInput, Evidence, AgentResult
from src.agents.nlp import NLPAgent
from src.agents.evidence import EvidenceAgent
from src.agents.risk_fusion import RiskFusionAgent

def test_nlp_agent():
    agent = NLPAgent()
    
    # Test safe text
    safe_input = UserInput(content="Hey, are we still on for lunch today?", modality="text")
    res = agent.analyze(safe_input)
    assert len(res.evidence_list) == 0
    
    # Test scammy text
    scam_input = UserInput(content="Urgent! Your account will be blocked. Send OTP now.", modality="text")
    res = agent.analyze(scam_input)
    assert len(res.evidence_list) == 2
    indicators = [e.indicator for e in res.evidence_list]
    assert "urgency_language" in indicators
    assert "credential_request" in indicators

def test_evidence_agent():
    agent = EvidenceAgent()
    ev1 = Evidence(indicator="test", detected=True, severity="high", confidence=1.0, source="test", evidence="test", explanation="test")
    res1 = AgentResult(agent_name="agent1", evidence_list=[ev1])
    
    collected = agent.collect_evidence([res1])
    assert len(collected) == 1
    assert collected[0].indicator == "test"

def test_risk_fusion_agent():
    agent = RiskFusionAgent()
    ev1 = Evidence(indicator="test", detected=True, severity="high", confidence=1.0, source="test", evidence="test", explanation="test")
    
    score, indicators = agent.calculate_risk([ev1])
    assert score == 40.0
    assert indicators == ["test"]
    assert "weights_used" not in agent.last_audit_trail
