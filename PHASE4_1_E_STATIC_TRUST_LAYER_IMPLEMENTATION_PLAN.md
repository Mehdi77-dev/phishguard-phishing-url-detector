# PHASE4_1_E_STATIC_TRUST_LAYER_IMPLEMENTATION_PLAN

## 1. CURRENT ARCHITECTURE
The current architecture in `api.py` sequentially performs:
1. Basic Security Validation (`is_safe_url_for_runtime`)
2. Offline Static ML Inference (PhishGuardPredictor)
3. Uncertainty Routing (DNS/RDAP)
4. Evidence Fusion
5. LLM Explanation (if threat is high)

Currently, all valid URLs are evaluated by the frozen C2 ML model, which is vulnerable to feature collapse on pathless root domains due to the `transform_b4` anonymization.

## 2. EXACT STATIC TRUST INTEGRATION POINT
The Static Trust Layer will be integrated in `api.py` **between Stage 0 (Security Validation) and Stage 1 (ML Inference)**.
If the URL matches a trusted root domain, the execution will short-circuit and return a Static Trust Response immediately, completely bypassing the ML model and subsequent runtime checks.

## 3. URL PARSING STRATEGY
To safely parse URLs without altering the input that the ML model expects, the Static Trust logic will:
- Prepend `http://` if a scheme is missing (exclusively for static trust evaluation).
- Use `urllib.parse.urlparse` to extract the `hostname`, `path`, `query`, `fragment`, `username`, `password`, and `port`.

## 4. CANONICAL HOSTNAME MATCHING
The extracted `hostname` will be converted to lowercase. If it begins with `www.`, the prefix will be stripped for matching purposes (allowing both `google.com` and `www.google.com`). The resulting canonical domain will be strictly checked against an exact match in the `config/trusted_root_domains.json` list.

## 5. ROOT-DOMAIN ELIGIBILITY CONDITIONS
A request is eligible for Static Trust INTERCEPTION if and only if **ALL** the following are true:
- **Path is empty:** `parsed.path.strip('/') == ""`
- **Query is empty:** `parsed.query == ""`
- **Fragment is empty:** `parsed.fragment == ""`
- **No UserInfo:** `parsed.username is None and parsed.password is None`
- **No Port specified:** `parsed.port is None`
- **No Punycode:** `not parsed.hostname.startswith("xn--")`
- **Exact Match:** The normalized hostname exists in the static trust list.

## 6. TRUST-LIST ARCHITECTURE
A new configuration file `config/trusted_root_domains.json` will be created with an explicitly versioned small subset of trusted domains.
Initial list: `["google.com", "microsoft.com", "github.com", "apple.com", "amazon.com", "wikipedia.org", "youtube.com", "bing.com", "linkedin.com", "facebook.com"]`

## 7. ML BYPASS MECHANISM
If the conditions are met, the API will construct the response explicitly containing `"decision_source": "STATIC_TRUST_LAYER"` and `malware_probability: null`, skipping Stage 1 through 4 completely.

## 8. RESPONSE SCHEMA CHANGES
The API response will introduce the `decision_source` field, explicit `static_trust` reasoning object, and allow `malware_probability` and `latency_sec` to be `null` when bypassing ML.

## 9. FRONTEND RENDERING CHANGES
In `App.jsx`, the UI will conditionally render based on `decision_source`. 
- If `decision_source === "STATIC_TRUST_LAYER"`, the UI will display "Decision Source: Static Trust Layer" and explicitly state "ML Model: Not Invoked". It will hide metrics like confidence and feature importance to avoid fabricating data.
- Otherwise, it will render the standard ML dashboard.

## 10. SECURITY SPOOFING PROTECTIONS
The strict URL decomposition (rejecting paths, queries, credentials) prevents subdomain spoofing (`google.com.attacker.com`), prefix spoofing (`attacker-google.com`), credential spoofing (`google.com@attacker.com`), and open redirect paths (`google.com/redirect?url=malicious`).

## 11. TEST MATRIX
A sterile script `tests/phase4_1_e_static_trust_tests/test_trust_layer.py` will be created to verify:
1. `google.com` -> BYPASS
2. `https://www.google.com` -> BYPASS
3. `google.com/about` -> ML_MODEL
4. `google.com?q=phish` -> ML_MODEL
5. `google.com#section` -> ML_MODEL
6. `google.com.attacker.com` -> ML_MODEL
7. `attacker-google.com` -> ML_MODEL
8. `google.com@attacker.com` -> ML_MODEL
9. `127.0.0.1` -> ML_MODEL
10. `google.com:8080` -> ML_MODEL

## 12. FILES TO CREATE
- `config/trusted_root_domains.json`
- `security/static_trust.py`
- `tests/phase4_1_e_static_trust_tests/test_trust_layer.py`

## 13. FILES TO MODIFY
- `api.py` (Add integration point)
- `frontend/src/App.jsx` (Frontend conditional rendering)

## 14. FILES THAT REMAIN FROZEN
- `phishguard_c2_final.joblib`
- `feature_schema.json`
- `training_metadata.json`
- `phishguard_c2_final_manifest.json`
- `development_train.csv`
- `final_test.csv`
- `phishguard_inference/inference/predictor.py`
- `phishguard_inference/inference/transform_b4.py`

## 15. SCIENTIFIC INTEGRITY GUARANTEES
- The frozen model weights, thresholds, datasets, and transformations remain strictly 100% untouched. 
- Hash verification guarantees exact preservation.

## 16. ROLLBACK STRATEGY
If tests fail, removing the short-circuit block in `api.py` instantly restores the system to Phase 4.1-D state.

## 17. PRE-FLIGHT HASHES
| Artifact | SHA256 Hash |
|---|---|
| `phishguard_c2_final.joblib` | `62CE3FDFB0A87B987396774D4CFE69FABF3370BB8C44CB1132874AAFAF97AB78` |
| `feature_schema.json` | `4F25952BA241FA7A4A0C1F6C0ECBD2A0935EE63CD41B557BCCA92E43FD90D45C` |
| `training_metadata.json` | `F5DD2DD521C95569BA9CB08D23E7BACC2AF8B7DD97C7E1545CD2B5BA824B66CC` |
| `phishguard_c2_final_manifest.json` | `EFC4611C56B4C702A0C494103238584C18681B4305CCFB205D1C81DA46DD387C` |
| `final_test.csv` | `9F16A6C3519D7330E1722A06CE88A991AAECEA44A794C3237C1C3A6184F6FBE0` |
| `development_train.csv` | `280823E46BF174FAE6DD52BA983D82826C7D78BBC0DB991C27C6F9B0F70A59DA` |
