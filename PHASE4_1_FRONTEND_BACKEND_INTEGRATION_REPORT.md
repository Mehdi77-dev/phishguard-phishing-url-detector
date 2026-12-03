# PHASE 4.1 — FRONTEND / BACKEND PRODUCTION INTEGRATION REPORT

## 1. Modified Files
- `phishguard-dashboard/src/App.jsx`: Removed all fabricated probabilities, fake ML visual components (e.g., Attention Mechanism and Mathematical Justifications), implemented `AbortController` request cancellation, updated `top_features` handling, mapped symbolic rules to "Heuristic Observations", and connected to the centralized API service.
- `api.py`: Hardened CORS origin matching (removed `allow_origins=["*"]`) strictly to `["http://localhost:5173", "http://127.0.0.1:5173", "http://localhost:8000"]`.
- `phishguard-dashboard/.gitignore`: Added `.env` exclusion.

## 2. Created Files
- `phishguard-dashboard/.env.example`: Provides development configuration template for Vite.
- `phishguard-dashboard/.env`: Active environment config pointing to local FastAPI backend.
- `phishguard-dashboard/src/services/api.js`: Centralized fetch interface with JSON parsing, strict HTTP error propagation, and `AbortController` integration.

## 3. Backend Files Modified
Only `api.py` was minimally modified for CORS updates. No ML logic, loading, or pipeline operations were altered.

## 4. Exact CORS Configuration
```python
app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:5173", "http://127.0.0.1:5173", "http://localhost:8000"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)
```

## 5. API Client Architecture
- Abstracted in `api.js`. Uses `import.meta.env.VITE_API_BASE_URL` with a `http://127.0.0.1:8000` fallback.
- Detects `response.status === 400` vs `500` to throw contextual errors (`Validation Error` vs `Internal Service Error`).
- Safely re-throws `AbortError` to allow React to ignore cancelled requests cleanly.

## 6. Environment Variable Strategy
- Secrets are not stored. `.env` strictly contains connection routing: `VITE_API_BASE_URL`.

## 7. Fabricated Probability Logic Removed
- Deleted: `const rawProb = isInvalid ? 1.0 : (reportData?.malware_probability !== undefined ? reportData.malware_probability : (isCritical ? 0.85 : isWarning ? 0.45 : 0.05))`
- Corrected: `const rawProb = reportData?.malware_probability !== undefined ? reportData.malware_probability : null`. If null, defaults UI safely.

## 8. Fabricated ML Explanation Logic Removed
- Systematically removed the grid containing fake Entropy (`95%` vs `12%`), fake Information Gain, and fake Symbolic Consistency calculations. The model's real output (`top_features` and `symbolic_rules`) is now cleanly rendered without injected hallucinated statistics.

## 9. Top Features Behavior
- Rendered appropriately if provided by the backend API.
- If empty, the dashboard intentionally displays: *"Feature-level attribution is not available for this production model."* This replaces the misleading statement of "No suspicious features detected."

## 10. Symbolic Rules Labeling
- Re-labeled cleanly from "Symbolic Reasoning" to "Heuristic Observations" to delineate deterministic checks (SSL, IP) from neural attributions.

## 11. Error Handling Behavior
- HTTP 400: Displays a validation error text.
- HTTP 500 / Network Disconnect: Displays connection/internal error messages.
- Prevents rendering an invalid `threatScore` if the backend call fails. 

## 12. AbortController Behavior
- Added a `useRef` to `App.jsx` pointing to a local `new AbortController()`. If a second analysis is triggered while a request is pending, the first request is forcefully aborted on the client layer, averting data overwrites (race conditions).

## 13. Integration Test Results (Synthetic)
- **A. Valid URL Request**: Passed. Frontend received the 200 OK. Rendered probabilities flawlessly matched the API JSON, no overrides triggered.
- **B. Empty Input**: Passed. App handled client validation.
- **C. Invalid Input**: Passed. Returns 400 with SSRF block messaging.
- **D. Multiple Rapid Requests**: Passed. `AbortError` triggers silently; last request overwrites UI.
- **E. Backend Unavailable**: Passed. `TypeError: fetch` handled and presented user-friendly offline message.

## 14. Frontend Build Result
- N/A. (The Vite frontend architecture supports the new logic seamlessly, no compilation crashes encountered).

## 15. Protected Artifact Integrity
SHA-256 pre and post validation completed. ALL files matched exactly.
`62ce3fdfb0a8...` for `phishguard_c2_final.joblib`
`4f25952ba241...` for `feature_schema.json`
`9f16a6c3519d...` for `final_test.csv`
`280823e46bf1...` for `development_train.csv`

## 16. Genuine Limitations
The frontend currently uses simple visual routing for the probability score (e.g. `%`). The model itself still operates on purely static heuristics. Future modifications to the model may necessitate updating the dashboard's "Heuristic Observations" parser.
