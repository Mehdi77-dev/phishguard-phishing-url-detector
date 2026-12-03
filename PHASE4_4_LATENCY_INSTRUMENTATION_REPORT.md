# Latency Instrumentation Update Report

The latency telemetry has been completely refactored to provide truthful, precise timing measurements for every phase of the backend pipeline. All changes were isolated strictly to timing and logging, with absolutely no modifications to the ML model, thresholds, Static Trust rules, or Groq logic.

## Exact Files Modified
1. `api.py`: Refactored all timing logic to use `time.perf_counter()` and exposed the three new metrics.
2. `security/static_trust.py`: Updated the static trust fallback payload to supply `ml_latency_sec=None`, `llm_latency_sec=None`, and accept the new `total_latency_sec`.
3. `phishguard-dashboard/src/App.jsx`: Updated the main UI to display the true Total Latency in the log view.
4. `phishguard-dashboard/src/components/DashboardView.jsx`: Updated the dashboard operational meta to display the true Total Latency.
5. `tests/test_latency.py` (New): Created to formally verify the new telemetry boundaries.

## Old Latency Behavior
- **Timer Start:** `api.py` line 147 (before Static Trust).
- **Timer Stop:** `api.py` line 209 (after local ML, but BEFORE the Groq network call).
- **Result:** The `latency_sec` field routinely reported impossible values like `0.003s` for requests that actually took over 3 seconds, because the entire LLM explanation phase was silently excluded from the timer. Static Trust requests returned `None`.

## New Timing Boundaries
The system now uses `time.perf_counter()` for high-precision elapsed time and exposes three distinct metrics:

1. **`ml_latency_sec`**: Measures strictly from immediately before `predictor.predict_url` to immediately after it completes. It isolatedly measures C2 Hybrid inference (including V3 + B4 TF-IDF extraction).
2. **`llm_latency_sec`**: Measures strictly the synchronous Groq explanation network call and parsing in `analyze_url()`.
3. **`total_latency_sec`**: Measures the absolute full duration of `/api/analyze` from the exact moment the payload is parsed until exactly before the final JSON dictionary is serialized. (Backward compatibility for `latency_sec` is maintained as an alias of this field).

## Validation Results

The implementation was validated using the three defined paths via a direct FastAPI `TestClient`:

### A. STATIC TRUST (Target: `https://google.com`)
- **Threat Level:** SAFE
- **Decision Source:** STATIC_TRUST_LAYER
- **ML Latency:** `null`
- **LLM Latency:** `null`
- **Total Latency:** `0.0001s`
*Correctly bypassed ML and LLM, measuring only the static list lookup.*

### B. ML SAFE WITHOUT GROQ (Target: `https://example.com/`)
- **Threat Level:** SAFE
- **Decision Source:** ML_MODEL
- **ML Latency:** `0.0251s`
- **LLM Latency:** `null`
- **Total Latency:** `0.0277s`
*Correctly measured the blazing fast C2 inference and correctly skipped the LLM.*

### C. WARNING/CRITICAL WITH GROQ (Target: `http://login-secure-update-account.com/`)
- **Threat Level:** CRITICAL
- **Decision Source:** ML_MODEL
- **ML Latency:** `0.0030s`
- **LLM Latency:** `3.8327s`
- **Total Latency:** `3.8359s`
*Accurately captured the massive latency spike introduced by the LLM (3.83s), which was completely hidden in the old implementation.*

## Final Confirmations
- **Frontend Truthfulness:** The frontend dashboard and log viewer have been programmatically updated to display `total_latency_sec`. It is clearly labelled as "Total Latency" / "Latency (Total)".
- **System Integrity:** The scientific and security behavior remains 100% unchanged. The C2 Hybrid model, decision boundaries, Prompt Injection hardening, and Static Trust layer logic were completely untouched.

You may now safely proceed with the formal `<5` second benchmark using accurate telemetry.
