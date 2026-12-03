from fastapi import FastAPI, HTTPException, Request, BackgroundTasks
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from pydantic import BaseModel
import os
import json
from datetime import datetime, timezone
import time
import threading
import urllib.parse
import re
from fastapi.middleware.cors import CORSMiddleware
import uuid

audit_log_lock = threading.Lock()

# --- New Architecture Imports ---
from phishguard_inference.inference.predictor import PhishGuardPredictor
from contextlib import asynccontextmanager
from security.url_validation import is_safe_url_for_runtime
from config.runtime_config import is_uncertain, ENABLE_DNS_VERIFICATION, ENABLE_RDAP_VERIFICATION
from runtime.evidence import ModelEvidence, RuntimeEvidence
from runtime.dns_verifier import verify_dns
from runtime.rdap_verifier import verify_rdap
from runtime.fusion import aggregate_evidence
from llm_explainer import analyze_url
from audit_retention import purge_expired_audit_logs

predictor = None

@asynccontextmanager
async def lifespan(app: FastAPI):
    global predictor
    print("[i] Démarrage du serveur Uvicorn, chargement de l'architecture C2 Hybrid...")
    
    # 0. Audit Log Retention Purge
    print("[i] Exécution de la purge des logs d'audit (Audit Log Retention Policy)...")
    try:
        stats = purge_expired_audit_logs(dry_run=False)
        print(f"[+] Purge terminée. Config: {stats['retention_days']} jours. Retirés: {stats['would_be_removed']}. Conservés: {stats['would_be_retained']}.")
    except Exception as e:
        print(f"[!] Échec de la purge des logs d'audit au démarrage: {e}")
        
    predictor = PhishGuardPredictor()
    print("[+] Modèle C2 Hybrid (PhishGuardPredictor) chargé et vérifié avec succès.")
    yield
    predictor = None

app = FastAPI(
    title="PhishGuard API", 
    description="API de détection de phishing propulsée par Deep Learning (C2 Hybrid) et XAI (Llama 3)", 
    version="2.0",
    lifespan=lifespan
)

@app.exception_handler(RequestValidationError)
async def validation_exception_handler(request: Request, exc: RequestValidationError):
    print("Validation Error:", exc.errors())
    return JSONResponse(
        status_code=422,
        content={
            "detail": "INVALID_INPUT: Pydantic Validation Error",
            "errors": exc.errors()
        }
    )

app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:5173", "http://127.0.0.1:5173", "http://localhost:8000"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

from auth.routes import router as auth_router
app.include_router(auth_router)

from auth.dependencies import get_current_user, get_optional_user, require_admin
from fastapi import Depends

class URLRequest(BaseModel):
    url: str

def log_analysis(log_data: dict, user_metadata: dict = None):
    if user_metadata:
        log_data["actor"] = user_metadata
    try:
        record_json = json.dumps(log_data, ensure_ascii=False)
        with audit_log_lock:
            with open("phishguard_audit.jsonl", "a", encoding="utf-8") as f:
                f.write(record_json + "\n")
                f.flush()
    except Exception as e:
        print(f"Erreur d'écriture log: {e}")

def read_audit_logs():
    logs = []
    if not os.path.exists("phishguard_audit.jsonl"):
        return logs
    
    with open("phishguard_audit.jsonl", "r", encoding="utf-8") as f:
        for line_number, line in enumerate(f, start=1):
            if not line.strip():
                continue
            try:
                record = json.loads(line)
                logs.append(record)
            except json.JSONDecodeError as e:
                print(f"[WARNING] Skipping malformed record in phishguard_audit.jsonl at line {line_number}: {e}")
                continue
    return logs

@app.get("/api/logs")
def get_logs(current_user=Depends(require_admin)):
    try:
        logs = read_audit_logs()
        logs.reverse()
        return logs
    except Exception as e:
        print(f"Error reading logs: {e}")
        raise HTTPException(status_code=500, detail="Erreur de lecture des logs")

@app.get("/api/history/me")
def get_history_me(current_user=Depends(get_current_user)):
    try:
        all_logs = read_audit_logs()
        logs = []
        for event in all_logs:
            actor = event.get("actor", {})
            if actor.get("authenticated") is True and actor.get("id") == current_user.id:
                logs.append(event)
        logs.reverse()
        return logs
    except Exception as e:
        print(f"Error reading history: {e}")
        raise HTTPException(status_code=500, detail="Erreur de lecture de l'historique")

def get_symbolic_rules(url: str, prob: float, features: list) -> dict:
    parsed = urllib.parse.urlparse(url)
    netloc = parsed.netloc if parsed.netloc else url
    ssl_cert = "Valid HTTPS" if url.startswith("https") else "Missing/HTTP"
    ip_pattern = re.compile(r"^([0-9]{1,3}\.){3}[0-9]{1,3}(:[0-9]+)?$")
    is_ip = bool(ip_pattern.match(netloc)) or "having_IP_Address" in features
    ip_geo = "Suspicious IP" if is_ip else "Standard Routing"
    domain_rep = "Unknown"
    obfuscation = "Detected" if "has_at_symbol" in features or url.count('%') > 3 else "Clean"
    shorteners = ['bit.ly', 'goo.gl', 'tinyurl.com', 'is.gd', 't.co', 'ow.ly']
    is_shortener = "Shortining_Service" in features or any(s in url for s in shorteners)
    redirect_chain = "Suspicious" if is_shortener else "Direct"
    
    return {
        "ssl_certificate": ssl_cert,
        "ip_geolocation": ip_geo,
        "domain_reputation": domain_rep,
        "content_obfuscation": obfuscation,
        "redirect_chain": redirect_chain
    }

from security.static_trust import evaluate_static_trust

@app.post("/api/analyze")
def analyze(payload: URLRequest, req: Request, background_tasks: BackgroundTasks, current_user=Depends(get_current_user)):
    url = payload.url
    total_start = time.perf_counter()
    
    # 0. Security Validation
    if not is_safe_url_for_runtime(url):
        error_response = {"detail": "INVALID_INPUT: Malformed or SSRF Attempt"}
        log_data = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "target_url": url,
            "source_ip": req.client.host if req.client else "127.0.0.1",
            "threat_score": 1.0,
            "action": "BLOCKED",
            "full_xai_payload": error_response
        }
        background_tasks.add_task(log_analysis, log_data, {"id": current_user.id, "display_name": current_user.display_name, "email": current_user.email, "authenticated": True})
        raise HTTPException(status_code=400, detail="INVALID_INPUT: Malformed or SSRF Attempt")

    # 0.5. STATIC TRUST LAYER
    trust_result = evaluate_static_trust(url)
    if trust_result is not None:
        total_latency = time.perf_counter() - total_start
        trust_result["total_latency_sec"] = round(total_latency, 4)
        trust_result["latency_sec"] = round(total_latency, 4) # Compatibility alias
        
        log_data = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "target_url": url,
            "source_ip": req.client.host if req.client else "127.0.0.1",
            "threat_score": 0.0,
            "action": "ALLOWED",
            "full_xai_payload": trust_result
        }
        background_tasks.add_task(log_analysis, log_data, {"id": current_user.id, "display_name": current_user.display_name, "email": current_user.email, "authenticated": True})
        return trust_result
    
    # 1. STAGE 1: Offline Static ML (C2 Hybrid)
    try:
        ml_start = time.perf_counter()
        canonical_url = re.sub(r'^https?://', '', url)
        res = predictor.predict_url(canonical_url)
        ml_latency_sec = time.perf_counter() - ml_start
        if res.get("status") == "failed":
            raise HTTPException(status_code=400, detail=res.get("error"))
            
        prob = res["probability_bad"]
        ml_prediction_str = res["prediction"]
        active_features = [] # C2 n'expose pas de features binaires
        
        model_ev = ModelEvidence(
            probability=prob,
            prediction=ml_prediction_str,
            active_features=active_features
        )
    except HTTPException:
        raise
    except Exception as e:
        import traceback
        traceback.print_exc()
        raise HTTPException(status_code=500, detail="MODEL_ERROR: Unexpected inference failure.")
        
    # 2. STAGE 2: Uncertainty Routing and Runtime Verification
    runtime_ev = RuntimeEvidence(status="SKIPPED")
    if is_uncertain(prob):
        runtime_ev.status = "COMPLETED"
        if ENABLE_DNS_VERIFICATION:
            runtime_ev.dns = verify_dns(url)
        if ENABLE_RDAP_VERIFICATION:
            runtime_ev.rdap = verify_rdap(url)
            
    # 3. Evidence Aggregation (Fusion)
    final_decision_obj = aggregate_evidence(model_ev, runtime_ev, ml_latency_sec)
    
    # Extract properties for response building
    symbolic_rules = get_symbolic_rules(url, prob, active_features)
    
    # Base backward-compatible response
    response_data = {
        "threat_level": final_decision_obj.final_severity,
        "attack_vector": "None",
        "executive_summary": "Validation rapide. Le domaine est mathématiquement sain.",
        "recommended_action": "ALLOW",
        "malware_probability": prob,
        "ml_latency_sec": round(ml_latency_sec, 4),
        "llm_latency_sec": None,
        "total_latency_sec": None,
        "latency_sec": None,
        "top_features": active_features[:3],
        "symbolic_rules": symbolic_rules,
        
        # New Internal Phase 3.10.7-C Fields
        "internal": {
            "ml_prediction": final_decision_obj.ml_prediction,
            "confidence_state": final_decision_obj.confidence_state,
            "runtime_verification_status": final_decision_obj.runtime_verification_status,
            "runtime_evidence": final_decision_obj.runtime_evidence.model_dump(),
            "final_decision": final_decision_obj.final_decision,
            "decision_source": "ML_MODEL",
            "ml_model_invoked": True
        }
    }
    
    action_log = "ALLOWED"
    
    # 4. Optional LLM Integration (Strictly for UI explanation)
    if final_decision_obj.final_severity in ["WARNING", "CRITICAL"]:
        attention_mask_info = "none"
        llm_start = time.perf_counter()
        try:
            json_report = analyze_url(url, attention_mask_info=attention_mask_info)
            response_data["attack_vector"] = json_report.get("attack_vector", "Unknown")
            response_data["executive_summary"] = json_report.get("executive_summary", "Menace analysée par XAI.")
            
            if final_decision_obj.final_severity == "WARNING":
                response_data["recommended_action"] = "FLAGGED"
                action_log = "FLAGGED"
            else:
                response_data["recommended_action"] = "BLOCK_AND_ALERT"
                action_log = "BLOCKED"
        except Exception as e:
            # Degrade gracefully if LLM fails
            response_data["executive_summary"] = f"Menace {final_decision_obj.final_severity}. (XAI LLM Error)"
            if final_decision_obj.final_severity == "WARNING":
                response_data["recommended_action"] = "FLAGGED"
                action_log = "FLAGGED"
            else:
                response_data["recommended_action"] = "BLOCK_AND_ALERT"
                action_log = "BLOCKED"
        finally:
            response_data["llm_latency_sec"] = round(time.perf_counter() - llm_start, 4)

    # 5. Logging
    total_latency_sec = time.perf_counter() - total_start
    response_data["total_latency_sec"] = round(total_latency_sec, 4)
    response_data["latency_sec"] = round(total_latency_sec, 4) # compatibility alias
    
    log_data = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "target_url": url,
        "source_ip": req.client.host if req.client else "127.0.0.1",
        "threat_score": prob,
        "action": action_log,
        "full_xai_payload": response_data
    }
    background_tasks.add_task(log_analysis, log_data, {"id": current_user.id, "display_name": current_user.display_name, "email": current_user.email, "authenticated": True})
    
    return response_data

if __name__ == "__main__":
    import uvicorn
    uvicorn.run("api:app", host="127.0.0.1", port=8000, reload=False)
