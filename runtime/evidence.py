from pydantic import BaseModel
from typing import Optional, Dict, Any

class ModelEvidence(BaseModel):
    probability: float
    prediction: str
    active_features: list[str]

class DNSEvidence(BaseModel):
    status: str
    resolved: bool
    latency_ms: float

class RDAPEvidence(BaseModel):
    status: str
    domain_age_days: Optional[int] = None
    latency_ms: float

class RuntimeEvidence(BaseModel):
    status: str
    dns: Optional[DNSEvidence] = None
    rdap: Optional[RDAPEvidence] = None

class FinalDecision(BaseModel):
    ml_probability: float
    ml_prediction: str
    confidence_state: str
    runtime_verification_status: str
    runtime_evidence: RuntimeEvidence
    final_decision: str
    final_severity: str
    decision_source: str
    latency_sec: float
