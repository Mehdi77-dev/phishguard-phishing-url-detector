# PhishGuard — Hybrid ML & XAI Phishing URL Detection Platform

**PhishGuard** is an end-to-end phishing URL detection and SOC analyst triage platform combining a static **C2 Hybrid Machine Learning model**, a **Static Trust Layer**, **runtime DNS/RDAP evidence verification**, **Groq LLM-powered Explainable AI (XAI)**, and a **React + Tailwind SOC Dashboard**.

---

## 🎯 Objectives

- Detect malicious and phishing URLs at sub-millisecond Stage-1 ML latency without relying on brittle blocklists alone.
- Reduce false positives on high-reputation domains via a deterministic **Static Trust Layer**.
- Enrich uncertain predictions with live **DNS** and **RDAP** domain intelligence (**Evidence Fusion**).
- Provide human-readable, prompt-injection-hardened **XAI executive summaries** via the **Groq API** for `WARNING` and `CRITICAL` alerts.
- Deliver an authenticated **SOC Dashboard** for single-URL scanning, batch scanning, and audit log inspection.

---

## ✨ Features

- **C2 Hybrid Inference Engine** (`phishguard_inference/`): Dedicated lexical & structural URL feature extraction + production `phishguard_c2_final.joblib` model.
- **Security & SSRF Protection** (`security/url_validation.py`): Blocks malformed URLs and SSRF attempts before inference or network lookups.
- **Static Trust Layer** (`security/static_trust.py`): Fast allowlist validation against `config/trusted_root_domains.json`.
- **Runtime Evidence Fusion** (`runtime/`): Uncertainty-gated DNS & RDAP verification aggregated with ML confidence.
- **Prompt-Injection-Hardened XAI** (`llm_explainer.py`): Sanitizes query strings, userinfo, and fragments before sending untrusted URLs to Groq. Degrades gracefully with a clear configuration message if `GROQ_API_KEY` is missing.
- **JWT Session Auth & Audit Logging** (`auth/`, `audit_retention.py`): Argon2 password hashing, HttpOnly cookie JWT sessions, and automated audit log retention.
- **React + Vite Dashboard** (`phishguard-dashboard/`): Interactive UI for SOC analysts.

---

## 🛠️ Technologies & Tools

- **Backend**: Python 3.11+, FastAPI, Uvicorn, Pydantic, Scikit-Learn, Joblib, Pandas, NumPy
- **Security & Auth**: `passlib[argon2]`, `python-jose[cryptography]`, SQLite (`auth.db`)
- **XAI / LLM**: Groq Python SDK (`groq`), `python-dotenv`
- **Frontend**: React 19, Vite, Tailwind CSS, React Router
- **Testing**: `pytest`, FastAPI `TestClient`

---

## ⚙️ Installation & Setup

### 1. Backend Setup

```bash
python -m venv .venv
# Windows: .venv\Scripts\activate
# Linux/macOS: source .venv/bin/activate

pip install -r phishguard_inference/requirements.txt
pip install fastapi uvicorn groq python-dotenv tldextract requests pytest
```

### 2. Environment Configuration

Copy `.env.example` to `.env` in the repository root and fill in your credentials:

```bash
cp .env.example .env
```

Edit `.env`:
```env
GROQ_API_KEY=your_actual_groq_api_key
PHISHGUARD_AUTH_SECRET=your_random_jwt_signing_secret
PHISHGUARD_DEMO_EMAIL=analyst@phishguard.local
PHISHGUARD_DEMO_PASSWORD=your_strong_demo_password
```

Initialize the local SQLite authentication database:

```bash
python init_auth.py
```

Run the FastAPI backend:

```bash
uvicorn api:app --host 127.0.0.1 --port 8000
```

> **Note**: If `GROQ_API_KEY` is missing or invalid, the backend still starts cleanly and ML classification works normally, while XAI explanations return a clear configuration notice instead of crashing.

### 3. Frontend Setup (`phishguard-dashboard/`)

```bash
cd phishguard-dashboard
cp .env.example .env
npm install
npm run dev
```

Open `http://localhost:5173` in your browser.

---

## 🧪 Running Tests

```bash
pytest tests/test_url_sanitization.py tests/test_api.py
```
