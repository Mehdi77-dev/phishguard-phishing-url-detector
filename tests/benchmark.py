import time
import requests
import statistics
import numpy as np
import warnings
import json
import os
import sys

# Filter warnings from requests if necessary
warnings.filterwarnings('ignore')

URL_ANALYZE = "http://localhost:8000/api/analyze"
URL_LOGIN = "http://localhost:8000/api/auth/login"

CREDENTIALS = {
    "email": os.environ.get("PHISHGUARD_DEMO_EMAIL", "analyst@phishguard.local"),
    "password": os.environ.get("PHISHGUARD_DEMO_PASSWORD", "")
}

# A: Static Trust
A_URLS = ["https://google.com"] * 20

# B: ML Safe
B_URLS = ["https://example.com/"] * 20

# C: Warning/Critical
C_URLS = ["http://login-secure-update-account.com/"] * 30

def login():
    session = requests.Session()
    try:
        res = session.post(URL_LOGIN, json=CREDENTIALS)
        if res.status_code != 200:
            raise Exception(f"Login failed: {res.text}")
        return session
    except requests.exceptions.ConnectionError:
        print("[!] Connection Error: Is the API running on localhost:8000?")
        sys.exit(1)

def run_benchmark(session, category_name, url_list, is_warmup=False):
    results = []
    failures = 0
    
    print(f"\n[{'WARM-UP' if is_warmup else 'BENCHMARK'}] Starting {category_name} ({len(url_list)} requests)")
    for i, url in enumerate(url_list):
        t0 = time.perf_counter()
        try:
            res = session.post(URL_ANALYZE, json={"url": url}, timeout=15.0)
            t1 = time.perf_counter()
            client_latency = t1 - t0
            
            if res.status_code != 200:
                print(f"  [!] Request {i+1} failed with status {res.status_code}: {res.text}")
                failures += 1
                continue
                
            data = res.json()
            if not is_warmup:
                results.append({
                    "client_latency": client_latency,
                    "total_latency_sec": data.get("total_latency_sec"),
                    "ml_latency_sec": data.get("ml_latency_sec"),
                    "llm_latency_sec": data.get("llm_latency_sec")
                })
        except Exception as e:
            print(f"  [!] Request {i+1} exception: {e}")
            failures += 1
    
    if is_warmup:
        return
        
    if not results:
        return {"failures": failures, "count": 0}
        
    client_latencies = [r["client_latency"] for r in results]
    total_latencies = [r["total_latency_sec"] for r in results if r["total_latency_sec"] is not None]
    ml_latencies = [r["ml_latency_sec"] for r in results if r["ml_latency_sec"] is not None]
    llm_latencies = [r["llm_latency_sec"] for r in results if r["llm_latency_sec"] is not None]
    
    def calc_stats(arr):
        if not arr:
            return None
        return {
            "mean": statistics.mean(arr),
            "min": min(arr),
            "max": max(arr),
            "p50": float(np.percentile(arr, 50)),
            "p90": float(np.percentile(arr, 90)),
            "p95": float(np.percentile(arr, 95)),
            "std": statistics.stdev(arr) if len(arr) > 1 else 0.0
        }
        
    under_5s = sum(1 for x in client_latencies if x < 5.0)
    
    return {
        "count": len(results),
        "failures": failures,
        "client": calc_stats(client_latencies),
        "total": calc_stats(total_latencies),
        "ml": calc_stats(ml_latencies),
        "llm": calc_stats(llm_latencies),
        "pct_under_5s": (under_5s / len(client_latencies)) * 100
    }

def print_stats(name, stats):
    if stats["count"] == 0:
        print(f"\n{name} - NO DATA (Failures: {stats['failures']})")
        return
        
    c = stats["client"]
    t = stats["total"]
    m = stats["ml"]
    l = stats["llm"]
    
    print(f"\n=== {name} ===")
    print(f"Requests: {stats['count']} | Failures: {stats['failures']}")
    print(f"Target < 5s: {stats['pct_under_5s']:.1f}%")
    
    print("\nClient-Observed Latency (End-to-End HTTP):")
    print(f"  Min:  {c['min']:.4f}s")
    print(f"  Mean: {c['mean']:.4f}s")
    print(f"  P50:  {c['p50']:.4f}s")
    print(f"  P90:  {c['p90']:.4f}s")
    print(f"  P95:  {c['p95']:.4f}s")
    print(f"  Max:  {c['max']:.4f}s")
    print(f"  Std:  {c['std']:.4f}s")
    
    if t:
        print(f"\nBackend Total Latency (API internal):")
        print(f"  Mean: {t['mean']:.4f}s  |  P95: {t['p95']:.4f}s")
        
    if m:
        print(f"Backend ML Latency (C2 Hybrid):")
        print(f"  Mean: {m['mean']:.4f}s  |  P95: {m['p95']:.4f}s")
        
    if l:
        print(f"Backend LLM Latency (Groq):")
        print(f"  Mean: {l['mean']:.4f}s  |  P95: {l['p95']:.4f}s")

if __name__ == "__main__":
    session = login()
    
    print("\n--- WARMING UP ---")
    run_benchmark(session, "Warmup Static", A_URLS[:3], True)
    run_benchmark(session, "Warmup Safe", B_URLS[:3], True)
    run_benchmark(session, "Warmup Warning/Critical", C_URLS[:3], True)
    
    print("\n--- RUNNING BENCHMARK ---")
    stats_a = run_benchmark(session, "A. STATIC TRUST", A_URLS)
    stats_b = run_benchmark(session, "B. ML SAFE WITHOUT GROQ", B_URLS)
    stats_c = run_benchmark(session, "C. WARNING/CRITICAL WITH GROQ", C_URLS)
    
    print_stats("A. STATIC TRUST", stats_a)
    print_stats("B. ML SAFE WITHOUT GROQ", stats_b)
    print_stats("C. WARNING/CRITICAL WITH GROQ", stats_c)
    
    with open("benchmark_results.json", "w") as f:
        json.dump({"A": stats_a, "B": stats_b, "C": stats_c}, f, indent=2)
