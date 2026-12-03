from runtime.evidence import ModelEvidence, RuntimeEvidence, FinalDecision
from config.runtime_config import ML_THRESHOLD, is_uncertain
import time

def aggregate_evidence(model_ev: ModelEvidence, runtime_ev: RuntimeEvidence, total_latency: float) -> FinalDecision:
    
    is_phishing = model_ev.probability >= ML_THRESHOLD
    ml_prediction = "PHISHING" if is_phishing else "SAFE"
    
    if is_uncertain(model_ev.probability):
        confidence_state = "UNCERTAIN"
    else:
        confidence_state = "HIGH_CONFIDENCE"
        
    # UI Severity mapping for backward compatibility and internal logic
    if not is_phishing:
        final_severity = "SAFE"
    elif model_ev.probability < 0.75:
        final_severity = "WARNING"
    else:
        final_severity = "CRITICAL"
        
    # Phase 3.10.7-C Rule: OBSERVATIONAL_RUNTIME_EVIDENCE_MODE
    # Runtime evidence must NOT silently override the existing ML prediction.
    final_decision = ml_prediction
    
    return FinalDecision(
        ml_probability=model_ev.probability,
        ml_prediction=ml_prediction,
        confidence_state=confidence_state,
        runtime_verification_status="COMPLETED" if confidence_state == "UNCERTAIN" else "SKIPPED",
        runtime_evidence=runtime_ev,
        final_decision=final_decision,
        final_severity=final_severity,
        decision_source="STAGE_1_ML",
        latency_sec=round(total_latency, 3)
    )
