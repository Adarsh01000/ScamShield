"""
ScamShield AI — Frontend-to-Backend API Client
Connects the Streamlit UI to the real FastAPI REST API when running,
with transparent in-process fallback when launched standalone.
"""

import os
from typing import Optional, Dict, Any, List
import httpx

from src.agents.orchestrator import OrchestratorAgent
from src.agents.evaluation import EvaluationAgent
from src.core.auth import AuthManager
from src.core.database import DatabaseManager
from src.core.security import SecurityGuard
from src.models.schemas import FinalRiskResult

DEFAULT_API_URL = os.getenv("SCAMSHIELD_API_URL", "").strip().rstrip("/")
if not DEFAULT_API_URL and os.getenv("ENVIRONMENT", "development").strip().lower() != "production":
    DEFAULT_API_URL = "http://127.0.0.1:8000"


class ScamShieldClient:
    """Unified client for FastAPI REST endpoints with local in-process fallback."""

    def __init__(self, base_url: str = DEFAULT_API_URL):
        self.base_url = base_url
        self._orchestrator: Optional[OrchestratorAgent] = None
        self._eval_agent: Optional[EvaluationAgent] = None
        self.last_transport: str = "in-process"

    def _get_orchestrator(self) -> OrchestratorAgent:
        if self._orchestrator is None:
            self._orchestrator = OrchestratorAgent()
        return self._orchestrator

    def _get_eval_agent(self) -> EvaluationAgent:
        if self._eval_agent is None:
            self._eval_agent = EvaluationAgent()
        return self._eval_agent

    def check_api_health(self) -> bool:
        if not self.base_url:
            return False
        try:
            with httpx.Client(timeout=1.5) as client:
                r = client.get(f"{self.base_url}/")
                return r.status_code == 200
        except Exception:
            return False

    def _extract_error_detail(self, response: httpx.Response, fallback: str) -> str:
        try:
            data = response.json()
            if isinstance(data, dict) and "detail" in data:
                return str(data["detail"])
        except ValueError:
            pass
        text = (response.text or "").strip()
        return text or fallback

    def _auth_headers(self, token: Optional[str]) -> Dict[str, str]:
        return {"Authorization": f"Bearer {token}"} if token else {}

    def login(self, email: str, password: str) -> Dict[str, Any]:
        try:
            with httpx.Client(timeout=5.0) as client:
                r = client.post(f"{self.base_url}/auth/login", json={"email": email, "password": password})
                if r.status_code == 200:
                    self.last_transport = "fastapi"
                    return {"ok": True, "data": r.json()}
                return {"ok": False, "error": self._extract_error_detail(r, "Invalid credentials.")}
        except httpx.RequestError:
            self.last_transport = "in-process"
            user = AuthManager.authenticate_user(email, password)
            if not user:
                return {"ok": False, "error": "Invalid credentials."}
            token = AuthManager.create_access_token(user["id"], user["email"], user["role"])
            return {"ok": True, "data": {"access_token": token, "token_type": "bearer", "user": user}}

    def register(self, email: str, password: str, consent: bool) -> Dict[str, Any]:
        try:
            with httpx.Client(timeout=5.0) as client:
                r = client.post(
                    f"{self.base_url}/auth/register",
                    json={"email": email, "password": password, "consent": consent},
                )
                if r.status_code in (200, 201):
                    self.last_transport = "fastapi"
                    return {"ok": True, "data": r.json()}
                return {"ok": False, "error": self._extract_error_detail(r, "Registration failed.")}
        except httpx.RequestError:
            self.last_transport = "in-process"
            if not consent:
                return {"ok": False, "error": "You must agree to the Privacy Policy and Terms."}
            try:
                user = AuthManager.register_user(email, password, role="user")
                token = AuthManager.create_access_token(user["id"], user["email"], user["role"])
                return {"ok": True, "data": {"access_token": token, "token_type": "bearer", "user": user}}
            except ValueError as e:
                return {"ok": False, "error": str(e)}

    def logout(self, token: Optional[str]) -> None:
        if not token:
            return
        try:
            if not self.base_url:
                raise httpx.RequestError("API URL not configured")
            with httpx.Client(timeout=3.0) as client:
                client.post(f"{self.base_url}/auth/logout", headers=self._auth_headers(token))
                self.last_transport = "fastapi"
                return
        except httpx.RequestError:
            self.last_transport = "in-process"
            AuthManager.revoke_token(token)

    def analyze(
        self,
        content: str,
        modality: str,
        consent: bool,
        token: Optional[str] = None,
        current_user: Optional[Dict[str, Any]] = None,
        image_bytes: Optional[bytes] = None,
        image_name: Optional[str] = None,
    ) -> Dict[str, Any]:
        if not consent:
            return {"ok": False, "error": "Form consent is required."}

        headers = self._auth_headers(token)
        try:
            if not self.base_url:
                raise httpx.RequestError("API URL not configured")
            with httpx.Client(timeout=20.0) as client:
                if modality == "auto":
                    r = client.post(
                        f"{self.base_url}/analyze/quick-scan",
                        json={"query": content, "consent": consent},
                        headers=headers,
                    )
                elif modality == "text":
                    r = client.post(
                        f"{self.base_url}/analyze/text",
                        json={"text": content, "consent": consent},
                        headers=headers,
                    )
                elif modality == "url":
                    r = client.post(
                        f"{self.base_url}/analyze/url",
                        json={"url": content, "consent": consent},
                        headers=headers,
                    )
                elif modality == "screenshot":
                    files = {"file": (image_name or "upload.png", image_bytes or b"", "application/octet-stream")}
                    r = client.post(
                        f"{self.base_url}/analyze/screenshot",
                        files=files,
                        data={"consent": str(consent).lower()},
                        headers=headers,
                    )
                else:
                    files = (
                        {"file": (image_name or "upload.png", image_bytes, "application/octet-stream")}
                        if image_bytes
                        else None
                    )
                    r = client.post(
                        f"{self.base_url}/analyze/multimodal",
                        data={"text": content or "", "consent": str(consent).lower()},
                        files=files,
                        headers=headers,
                    )

                if r.status_code == 200:
                    self.last_transport = "fastapi"
                    return {"ok": True, "result": FinalRiskResult(**r.json()), "persisted_by_api": bool(token)}
                if r.status_code in (400, 401, 403, 422, 429) and "application/json" in r.headers.get("content-type", ""):
                    detail = self._extract_error_detail(r, f"API error ({r.status_code})")
                    return {"ok": False, "error": detail}
                # Non-JSON proxy block or 5xx: fall back to in-process engine
                raise httpx.RequestError(f"Non-JSON or upstream error ({r.status_code})")
        except httpx.RequestError:
            self.last_transport = "in-process"
            res = self._get_orchestrator().analyze(
                content=content,
                modality=modality,
                image_bytes=image_bytes,
                image_name=image_name,
            )
            if current_user and current_user.get("id"):
                redacted_evidences = []
                for ev in res.evidences:
                    ev_dict = ev.model_dump()
                    ev_dict["evidence"] = SecurityGuard.redact_pii(ev_dict.get("evidence", ""))
                    redacted_evidences.append(ev_dict)
                DatabaseManager.record_scan(
                    user_id=current_user["id"],
                    modality=modality,
                    content_preview=SecurityGuard.redact_pii(content or (image_name or "Screenshot")),
                    risk_score=res.risk_score,
                    risk_level=res.risk_level,
                    indicators=res.indicators,
                    evidences=redacted_evidences,
                    explanation=SecurityGuard.redact_pii(res.explanation),
                    client_ip_hash=SecurityGuard.hash_identifier("127.0.0.1"),
                )
            return {"ok": True, "result": res, "persisted_by_api": False}

    def get_user_scans(self, token: Optional[str], user_id: str) -> List[Dict[str, Any]]:
        if token:
            try:
                with httpx.Client(timeout=5.0) as client:
                    r = client.get(f"{self.base_url}/user/scans", headers=self._auth_headers(token))
                    if r.status_code == 200:
                        self.last_transport = "fastapi"
                        return r.json().get("scans", [])
            except httpx.RequestError:
                pass
        self.last_transport = "in-process"
        return DatabaseManager.get_user_scans(user_id, limit=50)

    def purge_user_scans(self, token: Optional[str], user_id: str) -> int:
        if token:
            try:
                with httpx.Client(timeout=5.0) as client:
                    r = client.delete(f"{self.base_url}/user/scans", headers=self._auth_headers(token))
                    if r.status_code == 200:
                        self.last_transport = "fastapi"
                        return int(r.json().get("deleted_count", 0))
            except httpx.RequestError:
                pass
        self.last_transport = "in-process"
        return DatabaseManager.delete_user_scans(user_id)

    def get_evaluation_report(self) -> Dict[str, Any]:
        try:
            with httpx.Client(timeout=15.0) as client:
                r = client.get(f"{self.base_url}/evaluation/report")
                if r.status_code == 200:
                    self.last_transport = "fastapi"
                    return r.json()
        except httpx.RequestError:
            pass
        self.last_transport = "in-process"
        return self._get_eval_agent().generate_full_report()
