with open('api.py', 'r', encoding='utf-8') as f:
    content = f.read()

# Fix Lifespan ordering and injection
old_fastapi = '''app = FastAPI(
    title="PhishGuard API", 
    description="API de détection de phishing propulsée par Deep Learning (ExtraTrees) et XAI (Llama 3)", 
    version="2.0"
)'''

new_fastapi = '''@asynccontextmanager
async def lifespan(app: FastAPI):
    global predictor
    print("[i] Démarrage du serveur Uvicorn, chargement de l'architecture C2 Hybrid...")
    predictor = PhishGuardPredictor()
    print("[+] Modèle C2 Hybrid (PhishGuardPredictor) chargé et vérifié avec succès.")
    yield
    predictor = None

app = FastAPI(
    title="PhishGuard API", 
    description="API de détection de phishing propulsée par Deep Learning (C2 Hybrid) et XAI (Llama 3)", 
    version="2.0",
    lifespan=lifespan
)'''

content = content.replace(old_fastapi, new_fastapi)

old_lifespan_def = '''@asynccontextmanager
async def lifespan(app: FastAPI):
    global predictor
    print("[i] Démarrage du serveur Uvicorn, chargement de l'architecture C2 Hybrid...")
    predictor = PhishGuardPredictor()
    print("[+] Modèle C2 Hybrid (PhishGuardPredictor) chargé et vérifié avec succès.")
    yield
    predictor = None'''

parts = content.split(old_lifespan_def)
if len(parts) == 3:
    content = parts[0] + old_lifespan_def + parts[1] + parts[2]

old_sec_val = '''    if not is_safe_url_for_runtime(url):
        error_response = {
            "threat_level": "INVALID",
            "attack_vector": "Malformed or SSRF Attempt",
            "executive_summary": "URL bloquée par sécurité (ex: IP privée, format invalide).",
            "recommended_action": "REJECT"
        }
        log_data = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "target_url": url,
            "source_ip": req.client.host if req.client else "127.0.0.1",
            "threat_score": 1.0,
            "action": "BLOCKED",
            "full_xai_payload": error_response
        }
        background_tasks.add_task(log_analysis, log_data)
        from fastapi.responses import JSONResponse
        return JSONResponse(status_code=400, content=error_response)'''

new_sec_val = '''    if not is_safe_url_for_runtime(url):
        error_response = {"detail": "INVALID_INPUT: Malformed or SSRF Attempt"}
        log_data = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "target_url": url,
            "source_ip": req.client.host if req.client else "127.0.0.1",
            "threat_score": 1.0,
            "action": "BLOCKED",
            "full_xai_payload": error_response
        }
        background_tasks.add_task(log_analysis, log_data)
        raise HTTPException(status_code=400, detail="INVALID_INPUT: Malformed or SSRF Attempt")'''

content = content.replace(old_sec_val, new_sec_val)

with open('api.py', 'w', encoding='utf-8') as f:
    f.write(content)
