# Formal Latency Benchmark Report

This document details the formal latency benchmark executed on the complete PhishGuard pipeline, inclusive of the local C2 Hybrid Inference engine, Static Trust Layer, and the external Groq (LLM) XAI explainer. The benchmark was conducted strictly for measurement purposes, utilizing the newly corrected and validated latency telemetry. No modifications were made to the core logic, models, or pipeline flow during this test.

## 1. Test Environment
- **Server:** Real FastAPI application running via Uvicorn locally on port 8000.
- **Client Protocol:** Real HTTP requests over the network loopback using Python `requests.Session()`.
- **Authentication:** Standard HttpOnly cookie/session flow using a valid test account (`analyst@phishguard.local`). RBAC was fully enforced.
- **Warm-Up:** Executed 3 non-recorded warm-up requests per path to prime models, weights, and Python modules into memory.

## 2. Sample Size & Execution Categories
The requests were distributed across the three distinct logical execution paths of the architecture:

- **A. STATIC TRUST** (`https://google.com`): 20 requests
- **B. ML SAFE WITHOUT GROQ** (`https://example.com/`): 20 requests
- **C. WARNING / CRITICAL + GROQ** (`http://login-secure-update-account.com/`): 30 requests (Largest sample to account for external network variance).

**Failures/Timeouts:** 0 failures recorded. All 70 benchmark requests and 9 warm-up requests completed successfully with HTTP 200.

---

## 3. Metrics Table

### A. STATIC TRUST
| Metric | Client-Observed (End-to-End) | Backend Total | Backend ML | Backend LLM |
| :--- | :--- | :--- | :--- | :--- |
| **Min** | 0.0053s | - | - | - |
| **Mean** | 0.0064s | 0.0001s | Null | Null |
| **Median (P50)** | 0.0063s | - | - | - |
| **P90** | 0.0071s | - | - | - |
| **P95** | 0.0072s | 0.0001s | - | - |
| **Max** | 0.0073s | - | - | - |
| **Std Dev** | 0.0005s | - | - | - |
*Target < 5s:* **100.0%**

### B. ML SAFE WITHOUT GROQ
| Metric | Client-Observed (End-to-End) | Backend Total | Backend ML | Backend LLM |
| :--- | :--- | :--- | :--- | :--- |
| **Min** | 0.0071s | - | - | - |
| **Mean** | 0.0083s | 0.0024s | 0.0023s | Null |
| **Median (P50)** | 0.0083s | - | - | - |
| **P90** | 0.0092s | - | - | - |
| **P95** | 0.0095s | 0.0030s | 0.0029s | - |
| **Max** | 0.0102s | - | - | - |
| **Std Dev** | 0.0008s | - | - | - |
*Target < 5s:* **100.0%**

### C. WARNING/CRITICAL WITH GROQ
| Metric | Client-Observed (End-to-End) | Backend Total | Backend ML | Backend LLM |
| :--- | :--- | :--- | :--- | :--- |
| **Min** | 0.4092s | - | - | - |
| **Mean** | 1.1639s | 1.1577s | 0.0028s | 1.1546s |
| **Median (P50)** | 0.7164s | - | - | - |
| **P90** | 2.0777s | - | - | - |
| **P95** | 2.4116s | 2.4055s | 0.0038s | 2.4017s |
| **Max** | 2.6754s | - | - | - |
| **Std Dev** | 0.7159s | - | - | - |
*Target < 5s:* **100.0%**

---

## 4. Analysis & Correlation Checks

1. **ML vs LLM Latency Contribution:** 
   In the worst-case scenario (WARNING/CRITICAL + Groq), the C2 Hybrid inference phase (ML) completes in an average of **~0.0028 seconds** (less than 3 milliseconds). The XAI LLM component requires an average of **1.1546 seconds**, meaning the LLM network call represents **over 99%** of the pipeline's backend latency for flagged requests.
   
2. **Correlation Logic Verified:** 
   - `total_latency_sec` (1.1577s) >= `ml_latency_sec` (0.0028s) 
   - `total_latency_sec` (1.1577s) >= `llm_latency_sec` (1.1546s)
   - `client_observed_latency` (1.1639s) > `total_latency_sec` (1.1577s) (difference of ~6ms for HTTP overhead)

---

## 5. Conclusion

**The `<5 second` latency target is met under tested conditions.**

Across all execution categories, 100% of the requests were fulfilled in under 5 seconds, even in the absolute worst-case scenario leveraging the synchronous external LLM call. The C2 Hybrid engine is blazingly fast, taking less than 3 milliseconds to extract features and predict the probability.

### Statement for Internship Presentation

"Sur 70 analyses mesurées (dont 30 via Groq), le temps de réponse client médian pour une analyse critique avec XAI était de 0,71 s et le P95 de 2,41 s. 100% des analyses ont été réalisées en moins de 5 secondes, respectant largement notre cahier des charges. L'inférence locale C2 représente seulement quelques millisecondes (~0,0028 s), tandis que l'appel au LLM constitue la principale source de latence (en moyenne ~1,15 s)."
