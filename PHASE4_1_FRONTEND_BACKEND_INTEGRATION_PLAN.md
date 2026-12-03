# PHASE 4.1 — FRONTEND / BACKEND PRODUCTION INTEGRATION PLAN

## 1. Current Frontend Architecture
- **Framework**: React + Vite + TailwindCSS.
- **Language**: JavaScript (JSX).
- **Structure**: A single monolithic `App.jsx` component (~800 lines) handling routing, state, layout, and API calls.
- **Dependency**: No state management libraries (Redux) or complex routing. Simple `fetch` is used.

## 2. Current Backend API Contract
- **Endpoint**: `POST /api/analyze`
- **Model Loading**: The `PhishGuardPredictor` (C2 Hybrid) is loaded safely via the FastAPI `lifespan` exactly once per worker process.
- **CORS**: Currently explicitly wide-open `allow_origins=["*"]`.

## 3. Actual Request Schema (Backend)
```json
{
  "url": "string"
}
```

## 4. Actual Response Schema (Backend 200 OK)
```json
{
  "threat_level": "SAFE" | "WARNING" | "CRITICAL",
  "attack_vector": "string",
  "executive_summary": "string",
  "recommended_action": "ALLOW" | "FLAGGED" | "BLOCK_AND_ALERT",
  "malware_probability": 0.xx,
  "latency_sec": 0.xx,
  "top_features": [],
  "symbolic_rules": {
    "ssl_certificate": "...",
    "ip_geolocation": "...",
    "domain_reputation": "...",
    "content_obfuscation": "...",
    "redirect_chain": "..."
  },
  "internal": { ... }
}
```
*Note: Backend may also return HTTP 400 for validation errors or SSRF, and 500 for inference crashes.*

## 5. Mock Data Audit
**Major Findings in `App.jsx`:**
1. **Fabricated Probability**: The UI currently injects fake probabilities if the backend response seems uncertain: `rawProb = isCritical ? 0.85 : isWarning ? 0.45 : 0.05`. This violates the strict "DO NOT fabricate probabilities" rule.
2. **Fabricated ML Explanations**: The UI contains a "Mathematical Justification" and "Attention Mechanism" section that hardcodes fake numbers (e.g., `Entropy: isCritical ? '95%' : '12%'`). This violates the "DO NOT fabricate feature importance" rule.
3. **Empty Features Fallback**: Currently, when `top_features` is empty, the UI displays an inaccurate `"No suspicious features detected"`.

## 6. Existing API Communication Audit
- The API URL `http://localhost:8000/api/analyze` is hardcoded directly inside `App.jsx` multiple times (in `handleAnalyze` and `handleBatchScan`).
- There is no centralized API client, which increases duplication and makes environment variable injection messy.

## 7. Required Frontend Modifications
- **Environment Variables**: Use `import.meta.env.VITE_API_BASE_URL` to replace the hardcoded `http://localhost:8000`. Create a `.env` file containing `VITE_API_BASE_URL=http://localhost:8000`.
- **API Client**: Extract `fetch` logic into a new centralized utility: `src/services/api.js`.
- **Remove Fabricated ML Explanations**: Completely delete the UI components for "Attention Mechanism (Transformers)" and "Mathematical Justification" that rely on hardcoded ternary operators, as they deceive the user.
- **Top Features Fallback**: Modify the empty state for `top_features` to display: `"Feature-level attribution is not available for this production model."` instead of the current message.
- **Symbolic Rules Labeling**: Ensure symbolic rules are cleanly labeled as "Heuristic Observations" and completely decoupled visually from the "ML Prediction".
- **Probability Source of Truth**: Strip out the fallback probability logic. The UI must strictly render the exact `malware_probability` provided by the backend API.
- **Loading State & Cancellation**: Implement `AbortController` in `src/services/api.js` to cancel pending requests if a user rapidly submits multiple URLs, preventing race conditions.

## 8. Required Backend Modifications
- **CORS Configuration**: Modify `api.py` to replace the overly permissive `allow_origins=["*"]` with explicit development origins: `["http://localhost:5173", "http://127.0.0.1:5173"]`.

## 9. Environment Variable Strategy
Create `phishguard-dashboard/.env`:
```env
VITE_API_BASE_URL=http://localhost:8000
```
This safely abstracts the backend URL without leaking secrets.

## 10. Security Considerations
- The frontend will not be responsible for SSRF or deep URL structure validation; it will simply pass the URL to the API and cleanly handle HTTP 400 responses.
- CORS will be tightened.
- Removed fabricated visual data ensures the dashboard represents true scientific reality, preventing security analysts from making decisions based on frontend hallucination.

## 11. Exact Files to Create
- `phishguard-dashboard/.env`
- `phishguard-dashboard/src/services/api.js`

## 12. Exact Files to Modify
- `phishguard-dashboard/src/App.jsx`
- `api.py` (Only for CORS configuration)

## 13. Exact Files That Must Remain Untouched
- `final_test.csv`
- `development_train.csv`
- `phishguard_inference/` directory and all `.joblib`/`.json` artifacts inside.
- FastAPI inference and predictor logic inside `api.py`.

## 14. Integration Testing Strategy (Synthetic Only)
Once implemented, I will test using the Vite development server and FastAPI backend with:
1. `https://google.com` (Valid Safe)
2. `http://suspicious-login-update.com/verify` (Valid Suspicious)
3. Empty URL string (Client validation test)

## 15. Risks and Limitations
- The backend relies heavily on the `analyze_url` (Llama 3 XAI) function which introduces significant latency. The frontend loading state must gracefully handle potential 5-10 second response times without timing out.

# ============================================================
PHASE: 4.1

MODE: IMPLEMENTATION_PLAN_ONLY

MODEL_RETRAINED: NO
MODEL_MODIFIED: NO
THRESHOLD_MODIFIED: NO
HYPERPARAMETER_TUNING_PERFORMED: NO
FEATURE_ENGINEERING_PERFORMED: NO
CALIBRATION_PERFORMED: NO

FINAL_TEST_LOADED: NO
FINAL_TEST_READ: NO
FINAL_TEST_USED: NO
FINAL_TEST_MODIFIED: NO

DEVELOPMENT_TRAIN_LOADED: NO
DEVELOPMENT_TRAIN_READ: NO
DEVELOPMENT_TRAIN_USED: NO
DEVELOPMENT_DATASET_MODIFIED: NO

PRODUCTION_MODEL_ARTIFACT_MODIFIED: NO

FRONTEND_MODIFIED: NO
BACKEND_MODIFIED: NO
API_MODIFIED: NO

INTEGRATION_TESTS_EXECUTED: NO

AUTOMATIC_EXECUTION_STARTED: NO
AUTOMATIC_NEXT_PHASE_STARTED: NO

STATUS: AWAITING_USER_APPROVAL
# ============================================================
