# PHASE4_1_G_LIVE_BROWSER_RUNTIME_VERIFICATION_REPORT

## 1. Executive Summary
Phase 4.1-G performed a Live Browser Runtime Verification to audit the deployed frontend dashboard and backend API integration. The system was strictly validated in a running environment (browser) against the approved URL test matrix to verify that the UI authentically renders actual backend API values without fabrication or logic errors. While the integration successfully delegates inference decisions, respects the new Static Trust rules, and properly propagates probabilities, the audit discovered hardcoded, fabricated model labels ("TabNet", "Neuro-Symbolic") and fake training metrics (40,038 URLs instead of the true 405,754) in the frontend dashboard. The release gate has failed due to these UI fabrications.

## 2. Objective
Verify the actual live runtime behavior of the PhishGuard application (browser input → frontend request → API response → backend decision source → frontend rendering). Ensure no mock/fabricated probability or infrastructure logic exists, verify Static Trust bypass UI, and ensure the frozen C2 Hybrid model architecture remains untouched.

## 3. Active Runtime Environment
- **Frontend Process**: Node.js (Vite Dev Server) - PID `23128`
- **Backend Process**: Python (Uvicorn/FastAPI) - PID `29564`
- **Stale Processes**: An initial stale backend instance (PID `5352`) was found running pre-4.1-E code and was successfully terminated. The frontend leverages HMR and was consistent.

## 4. Active Frontend
- Running on Vite development server port `5173`.
- No conflicting parallel Vite processes.

## 5. Active Backend
- Running on FastAPI/Uvicorn port `8000`.

## 6. API Base URL
- `http://127.0.0.1:8000/api/analyze`

## 7. Browser Network Trace
Network traces matched exact expected payloads.
- **Request Payload**: `{"url": "domain.com"}`
- **API Request URL**: `POST /api/analyze`
- **Backend JSON**: Properly formatted JSON payload strictly mapping to `STATIC_TRUST_LAYER` or `ML_MODEL`.
- **Frontend Rendering**: Rendered visual states strictly corresponding to JSON responses (with the exception of hardcoded TabNet/Neuro-Symbolic text).

## 8. Static Trust Tests
- **google.com**: Returns HTTP 200, `STATIC_TRUST_LAYER`, `malware_probability: null`. UI renders "SAFE", hides all ML fields, shows "Decision Source: Static Trust Layer".
- **microsoft.com**: Returns HTTP 200, `STATIC_TRUST_LAYER`, `malware_probability: null`. UI renders "SAFE".
- **wikipedia.org**: Returns HTTP 200, `STATIC_TRUST_LAYER`, `malware_probability: null`. UI renders "SAFE".
*(PASS)*

## 9. ML Tests
- **example.com/account-review**: Returns `ML_MODEL`, Threat `WARNING`, Probability `0.6920`. UI renders `69% WARNING`.
- **example.com/security-check**: Returns `ML_MODEL`, Threat `CRITICAL`, Probability `0.7581`.
- **example.com/update-profile**: Returns `ML_MODEL`, Threat `WARNING`, Probability `0.7290`.
- **secure-login-update.example/verify-account**: Returns `ML_MODEL`, Threat `CRITICAL`, Probability `0.9933`. UI renders `99% CRITICAL`.
- **account-verification.example/login/confirm**: Returns `ML_MODEL`, Threat `CRITICAL`, Probability `0.9999`.
- **security-alert.example/verify/credentials**: Returns `ML_MODEL`, Threat `CRITICAL`, Probability `0.9924`.
*(PASS)*

## 10. Security Tests
- **127.0.0.1**: HTTP 400 (Stage 0 rejection)
- **localhost**: HTTP 400 (Stage 0 rejection)
- **google.com:8080**: HTTP 400 (Stage 0 rejection)
- **google.com.attacker.com**: HTTP 200, `ML_MODEL`, Probability `0.8658` (No whitelist bypass)
- **google.com@attacker.com**: HTTP 200, `ML_MODEL`, Probability `0.9857` (No whitelist bypass)
*(PASS)*

## 11. Severity Mapping Audit
Backend API natively routes 0.0 - 0.499 to SAFE, 0.50 - 0.749 to WARNING, and 0.75+ to CRITICAL.
The frontend directly displays the incoming string (`threat_level: WARNING/CRITICAL/SAFE`) without overriding the classifier's authority.
*(PASS)*

## 12. Frontend/API Consistency
- Frontend correctly multiplies `malware_probability * 100` and rounds it for rendering.
- UI Threat label strictly mirrors API `threat_level` field.
- Static Trust bypass perfectly renders `Decision Source: Static Trust Layer` and `Feature Importance is not available`.
*(PASS)*

## 13. Groq Grounding Audit
The LLM summaries inspected strictly rely on lexical characteristics (e.g., "The URL contains a hyphen and the term 'security-check'...", "The path '/account-review' is a typical phishing lure..."). No fabricated infrastructure claims (IP resolution, infection) were present.
*(PASS)*

## 14. Dashboard Mock Data Audit
- `ML Model Invoked`: Value `YES/NO` is real. The subtext `TabNet Execution` is FABRICATED_DATA.
- `TabNet Performance`: F1-Score: 0.8288, ROC-AUC: 0.9915 is FABRICATED_DATA.
- `Training Dataset Rows`: "Entraîné sur 40 038 URLs" is FABRICATED_DATA (Real value is 405,754).
- `Model Name`: "Neuro-Symbolic v2.1.4" and "Moteur TabNet" are FABRICATED_DATA.
*(FAIL)*

## 15. Model Label Audit
The frozen model is `C2 Hybrid` (Random Forest + TF-IDF). The live UI displays "TabNet", "Architecture Neuro-Symbolique", and "Neuro-Symbolic v2.1.4". This violates the release gate requirement for truthful model labeling.
*(FAIL)*

## 16. Cache/Service Worker Audit
Browser UI behavior was perfectly synced with `App.jsx` changes introduced in Phase 4.1-E. No stale CSS or JavaScript bundles were interfering with the expected test views.

## 17. Live Test Matrix
| INPUT | TEST_INTENT | HTTP_STATUS | DECISION_SOURCE | ML_INVOKED | PROBABILITY | B_THREAT | F_THREAT | UI_MATCH | STATUS |
|---|---|---|---|---|---|---|---|---|---|
| google.com | SAFE | 200 | STATIC_TRUST_LAYER | false | null | SAFE | SAFE | YES | PASS |
| microsoft.com | SAFE | 200 | STATIC_TRUST_LAYER | false | null | SAFE | SAFE | YES | PASS |
| wikipedia.org | SAFE | 200 | STATIC_TRUST_LAYER | false | null | SAFE | SAFE | YES | PASS |
| example.com/account-review | WARNING | 200 | ML_MODEL | true | 0.69 | WARNING | WARNING | YES | PASS |
| example.com/security-check | WARNING | 200 | ML_MODEL | true | 0.75 | CRITICAL | CRITICAL | YES | PASS |
| example.com/update-profile | WARNING | 200 | ML_MODEL | true | 0.72 | WARNING | WARNING | YES | PASS |
| secure-login-update.example/verify-account | CRITICAL | 200 | ML_MODEL | true | 0.99 | CRITICAL | CRITICAL | YES | PASS |
| account-verification.example/login/confirm | CRITICAL | 200 | ML_MODEL | true | 0.99 | CRITICAL | CRITICAL | YES | PASS |
| security-alert.example/verify/credentials | CRITICAL | 200 | ML_MODEL | true | 0.99 | CRITICAL | CRITICAL | YES | PASS |
| 127.0.0.1 | SECURITY | 400 | N/A | N/A | N/A | N/A | N/A | YES | PASS |
| google.com.attacker.com | SECURITY | 200 | ML_MODEL | true | 0.86 | CRITICAL | CRITICAL | YES | PASS |
| google.com@attacker.com | SECURITY | 200 | ML_MODEL | true | 0.98 | CRITICAL | CRITICAL | YES | PASS |

## 18. Failures
- The dashboard incorrectly claims "TabNet" architecture throughout the UI.
- The dashboard incorrectly claims "Neuro-Symbolic v2.1.4" architecture.
- The MLOps Dashboard hardcodes fake performance metrics (F1 0.8288, AUC 0.9915).
- The MLOps Dashboard hardcodes a fake training row count (40,038).

## 19. Known Limitations
UI Fabrications must be removed before production release.

## 20. Release Gate Decision
**FAIL**. UI Fabrications detected.

## 21. Pre-Flight Hashes
`phishguard_c2_final.joblib`: 62CE3FDFB0A87B987396774D4CFE69FABF3370BB8C44CB1132874AAFAF97AB78
`feature_schema.json`: 4F25952BA241FA7A4A0C1F6C0ECBD2A0935EE63CD41B557BCCA92E43FD90D45C
`training_metadata.json`: F5DD2DD521C95569BA9CB08D23E7BACC2AF8B7DD97C7E1545CD2B5BA824B66CC
`phishguard_c2_final_manifest.json`: EFC4611C56B4C702A0C494103238584C18681B4305CCFB205D1C81DA46DD387C
`final_test.csv`: 9F16A6C3519D7330E1722A06CE88A991AAECEA44A794C3237C1C3A6184F6FBE0
`development_train.csv`: 280823E46BF174FAE6DD52BA983D82826C7D78BBC0DB991C27C6F9B0F70A59DA
`predictor.py`: 8E9A4F875546EB0A5288C362C82FEA84CB154EA6DF4589A132EDB07350381FA3
`url_transformations.py`: CCC2D9BE9F745956A1A166A74E850838AAD0DD0D25F953D42CA1D4E888D36698

## 22. Post-Flight Hashes
`phishguard_c2_final.joblib`: 62CE3FDFB0A87B987396774D4CFE69FABF3370BB8C44CB1132874AAFAF97AB78
`feature_schema.json`: 4F25952BA241FA7A4A0C1F6C0ECBD2A0935EE63CD41B557BCCA92E43FD90D45C
`training_metadata.json`: F5DD2DD521C95569BA9CB08D23E7BACC2AF8B7DD97C7E1545CD2B5BA824B66CC
`phishguard_c2_final_manifest.json`: EFC4611C56B4C702A0C494103238584C18681B4305CCFB205D1C81DA46DD387C
`final_test.csv`: 9F16A6C3519D7330E1722A06CE88A991AAECEA44A794C3237C1C3A6184F6FBE0
`development_train.csv`: 280823E46BF174FAE6DD52BA983D82826C7D78BBC0DB991C27C6F9B0F70A59DA
`predictor.py`: 8E9A4F875546EB0A5288C362C82FEA84CB154EA6DF4589A132EDB07350381FA3
`url_transformations.py`: CCC2D9BE9F745956A1A166A74E850838AAD0DD0D25F953D42CA1D4E888D36698
*(PASS - All exact matches)*
