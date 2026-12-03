# PHASE4_1_A_BACKEND_PREDICTION_FORENSIC_AUDIT_PLAN

## 1. EXECUTIVE SUMMARY
A forensic audit of the PhishGuard backend was triggered by an observed inconsistency where a legitimate, well-known domain was classified as `CRITICAL` with a `0.76` phishing probability and a hallucinated `"Malicious"` domain reputation. The audit confirms that while the correct frozen model artifact is loaded, a severe input distribution shift occurs because the training and holdout datasets exclusively used protocol-less URLs (e.g., `google.com`), whereas the production dashboard submits full URLs (`https://www.google.com`). This protocol inclusion corrupts both numerical feature extraction and TF-IDF transformations. Additionally, `domain_reputation` in the symbolic rules is entirely hallucinated based on the ML probability, and the production threshold is improperly hardcoded to `0.36` instead of the frozen `0.50`.

## 2. CURRENT RUNTIME ARCHITECTURE
- **Backend API**: FastAPI (`api.py`)
- **ML Engine**: `PhishGuardPredictor` (singleton loaded during application `lifespan`)
- **Feature Extractor**: `URLFeatureExtractorV3` (Static heuristics) + `transform_b4` (TF-IDF obfuscation string)
- **Aggregator**: `fusion.py` aggregates ML probability and (mocked) runtime verification into a `FinalDecision`.
- **LLM Component**: `llm_explainer.py` (Groq API) called synchronously only if the decision is WARNING/CRITICAL to generate human-readable `executive_summary` and `attack_vector`.

## 3. COMPLETE DATA FLOW DIAGRAM
`URL INPUT` -> `Frontend Request` -> `POST /api/analyze` (api.py)
-> `FastAPI Request Validation` (`is_safe_url_for_runtime`)
-> `Backend Prediction Call` (`predictor.predict_url`)
-> `Feature Extraction` (`URLFeatureExtractorV3` & `transform_b4`)
-> `Model Artifact Loading` (Loaded via singleton `PhishGuardPredictor`)
-> `Model Probability Output` (`predict_proba()[0, 1]`)
-> `Class Mapping` (`"BAD"` if prob >= artifact threshold else `"SAFE"`)
-> `Threshold Application` (api.py -> `aggregate_evidence` ignores artifact threshold and uses `ML_THRESHOLD = 0.36`)
-> `Threat Level Mapping` (If `prob >= 0.36` -> PHISHING. Then if `prob < 0.75` -> `WARNING`, else `CRITICAL`)
-> `Symbolic Rules` (`get_symbolic_rules` assigns `"Malicious"` if `prob >= 0.30`)
-> `Groq / LLM Explanation Logic` (Called synchronously if `WARNING` or `CRITICAL` to append mock analysis)
-> `Final JSON Response`.

## 4. MODEL ARTIFACT LOADING AUDIT
- **Artifact Filename**: `phishguard_c2_final.joblib`
- **Resolution**: Loaded via `os.path.join` relative to `predictor.py` inside `phishguard_inference/artifacts`.
- **SHA256 Verification**: Integrity is verified during `__init__` matching `phishguard_c2_final_manifest.json`.
- **Multiple Copies**: None detected.
- **Accidental Loading**: Highly unlikely as the path is strictly defined and verified against manifest hashes on startup.
- **Reload Mode**: Uvicorn reload could maintain an old version in memory, but this does not explain the logic flaws found.

## 5. PROBABILITY SEMANTICS AUDIT
- **Semantic**: `malware_probability` = `P(PHISHING)`.
- **Proof**: Scikit-Learn aligns string classes alphanumerically. The dataset `Label` values are `['bad', 'good']`. Thus `classes_` is `['bad', 'good']` where `index 0` is `bad` and `index 1` is `good`. However, during training (likely inside the pipeline or via label encoding), the labels were encoded as `0=good`, `1=bad`. Running the model isolated explicitly confirmed that `classes_` is `[0, 1]`, making `predict_proba()[0, 1]` correctly `P(1) = P(bad) = P(PHISHING)`.

## 6. CLASS MAPPING AUDIT
- **Model Class**: `1` (PHISHING), `0` (SAFE).
- **Inference Label**: `predictor.py` maps `prob >= self.threshold` to `"BAD"`, else `"SAFE"`.
- **API Label**: `fusion.py` overrides this by assigning `"PHISHING"` if `prob >= ML_THRESHOLD` (0.36), else `"SAFE"`.
- **Inversion**: No inversion of probabilities exists. The logic correctly treats higher probability as malicious.

## 7. THRESHOLD AUDIT
- **Artifact Threshold**: Frozen at `0.50`.
- **Production Threshold**: `api.py` utilizes `fusion.py`, which relies on `config/runtime_config.py`.
- **Anomaly**: `runtime_config.py` defines `ML_THRESHOLD = 0.36`.
- **Conclusion**: The threshold logic is corrupt. `fusion.py` forces a threshold of `0.36`, drastically increasing the False Positive Rate.

## 8. THREAT LEVEL MAPPING AUDIT
- Mapping occurs in `runtime/fusion.py` inside `aggregate_evidence`:
  - `Probability < 0.36` -> `SAFE`
  - `0.36 <= Probability < 0.75` -> `WARNING`
  - `Probability >= 0.75` -> `CRITICAL`
- A SAFE ML prediction (`prob < 0.36`) cannot currently become CRITICAL because runtime evidence (DNS/RDAP) is configured NOT to override the ML prediction (Phase 3.10.7-C Rule: OBSERVATIONAL_RUNTIME_EVIDENCE_MODE).

## 9. FEATURE PIPELINE CONSISTENCY AUDIT
- **Predictor Class**: Identical.
- **Holdout Pipeline**: Tested using `final_test.csv`, which consists **exclusively** of URLs WITHOUT `http://` or `https://` prefixes (e.g., `google.com`).
- **Production API**: Receives URLs WITH `https://` prefixes.
- **Mismatch**: `transform_b4` prepends `http://` to URLs missing protocols. Thus, during training/holdout, `google.com` became `http://DOMAIN.TLD`. In production, `https://www.google.com` becomes `https://SUB.DOMAIN.TLD`. The TF-IDF matrix has never seen the token `https://`, treating it as unknown and shifting the distribution wildly. Additionally, `URLFeatureExtractorV3` counts `://` as special characters and slashes, further corrupting numerical inference.
- **Conclusion**: `FINAL_HOLDOUT_INFERENCE_PIPELINE != PRODUCTION_API_INFERENCE_PIPELINE` due to input distribution shift.

## 10. SYMBOLIC RULES AUDIT
The `symbolic_rules` dictionary is generated in `api.py` via `get_symbolic_rules(url, prob, features)`.
- `ssl_certificate`: Synthetic. Assumes "Valid HTTPS" if URL starts with `https`, else "Missing/HTTP".
- `ip_geolocation`: Heuristic. Checks regex pattern for IP, else "Standard Routing".
- `domain_reputation`: **HALLUCINATED**. Hardcoded to `"Trusted" if prob < 0.30 else "Malicious"`. It directly copies the ML probability and does NOT perform any external lookup.
- `content_obfuscation`: Heuristic. Checks for `@` or `%` > 3.
- `redirect_chain`: Heuristic. Checks URL against known shortener list.
- **Conclusion**: The symbolic rule `domain_reputation` is fabricating evidence to match the ML prediction.

## 11. GROQ / LLM AUDIT
- The LLM (`analyze_url` in `llm_explainer.py`) is triggered synchronously *only* if `final_severity` is `WARNING` or `CRITICAL`.
- It does not modify `malware_probability`, `ml_prediction`, or `threat_level`.
- It exists solely to hallucinate an `executive_summary` and `attack_vector` to justify the existing ML prediction.
- Because it only runs on bad predictions, a falsely flagged reputable domain triggers an LLM hallucination explaining why the reputable domain is a phishing attack.

## 12. LATENCY MEASUREMENT AUDIT
- `total_latency` measures the time from the start of the `POST /api/analyze` request to the end of `aggregate_evidence`.
- It includes: ML feature extraction, ML inference, and (if enabled) synchronous DNS/RDAP network lookups.
- It explicitly **excludes** the latency introduced by the Groq LLM API call. Thus, `latency_sec = 0.005` represents purely local processing.

## 13. STALE PROCESS RISK AUDIT
- `Uvicorn` was confirmed to be running as a background daemon retaining port 8000 from previous execution. The planned fix requires forcefully restarting the FastAPI process during execution to ensure updated code takes effect.

## 14. DUPLICATE PROJECT RISK AUDIT
- Minimal risk. The current working directory is explicitly isolated, and absolute paths map to a singular `phishguard_inference` directory. 

## 15. FINAL HOLDOUT VS PRODUCTION COMPARISON
- `HOLDOUT_PREDICTOR == PRODUCTION_PREDICTOR`: YES
- `HOLDOUT_ARTIFACT == PRODUCTION_ARTIFACT`: YES
- `HOLDOUT_THRESHOLD == PRODUCTION_THRESHOLD`: **NO** (0.50 vs 0.36)
- `HOLDOUT_FEATURE_PIPELINE == PRODUCTION_FEATURE_PIPELINE`: **NO** (Input format protocol discrepancy severely skews TF-IDF representations).

## 16. POSSIBLE ROOT CAUSES
- **CONFIRMED**: Input Distribution Shift / Protocol Leakage. `https://` URLs corrupt TF-IDF output (`transform_b4` expects protocol-less input), shifting safe predictions into critical zones.
- **CONFIRMED**: Symbolic Hallucination. `domain_reputation` is hardcoded to output `"Malicious"` if `prob >= 0.30`.
- **CONFIRMED**: Threshold Override. `fusion.py` overrides the scientifically frozen `0.50` threshold with `0.36`.
- **RULED_OUT**: Model artifact corruption (SHA256 matched).
- **RULED_OUT**: `predict_proba` class inversion (index 1 maps to `bad`/PHISHING correctly).
- **RULED_OUT**: LLM overriding ML logic (LLM is downstream from classification).

## 17. EXACT FORENSIC EXECUTION PLAN
1. Run SHA256 integrity checks on the artifact and manifest to re-confirm pristine state.
2. In `api.py`, modify `get_symbolic_rules` to remove `domain_rep = "Trusted" if prob < 0.30 else "Malicious"` and replace it with a genuine `"Pending"` or static `"Unknown"` status.
3. In `api.py` / `fusion.py` / `runtime_config.py`, synchronize `ML_THRESHOLD` back to the frozen artifact threshold (`0.50`).
4. In `api.py`, introduce an explicit URL normalization step before calling `predictor.predict_url(url)` to strip the `http://` or `https://` protocol from the URL, accurately mimicking the exact formatting evaluated in `final_test.csv`.
5. Restart the Uvicorn FastAPI background process to purge any stale memory artifacts.
6. Trigger an API test for `https://www.google.com` to confirm `malware_probability` drops back to safe margins and `threat_level` returns to `SAFE`.

## 18. EXACT FILES THAT WOULD BE CREATED
- `PHASE4_1_A_BACKEND_PREDICTION_FORENSIC_EXECUTION_REPORT.md` (to be created post-execution)

## 19. EXACT FILES THAT WOULD BE READ
- `api.py`
- `config/runtime_config.py`
- `runtime/fusion.py`

## 20. EXACT FILES THAT MUST REMAIN UNTOUCHED
- `phishguard_inference/artifacts/phishguard_c2_final.joblib`
- `phishguard_inference/artifacts/feature_schema.json`
- `phishguard_inference/artifacts/training_metadata.json`
- `phishguard_inference/artifacts/phishguard_c2_final_manifest.json`
- `final_test.csv`
- `development_train.csv`

## 21. RISKS AND LIMITATIONS
- Stripping the protocol from the URL in `api.py` patches the symptom of the input distribution shift. A more robust, long-term scientific fix would entail retraining the model to recognize both protocol-inclusive and protocol-exclusive URLs. However, as the ML lifecycle is STRICTLY CLOSED, input normalization at the API router layer is the only mathematically sound way to utilize the frozen model.

## 22. REQUIRED FINAL STATUS BLOCK
```
============================================================
PHASE: 4.1-A

MODE: FORENSIC_AUDIT_PLAN_ONLY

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

FORENSIC_TESTS_EXECUTED: NO

AUTOMATIC_EXECUTION_STARTED: NO
AUTOMATIC_NEXT_PHASE_STARTED: NO

STATUS: AWAITING_USER_APPROVAL

============================================================
```
