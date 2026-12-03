from fastapi.testclient import TestClient
import sys
import os

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))
from api import app, get_current_user

client = TestClient(app)

class MockUser:
    id = 1
    display_name = "Admin"
    email = "admin@phishguard.local"
    
app.dependency_overrides[get_current_user] = lambda: MockUser()

def check_latencies(client, name, url):
    print(f"\n=== Testing: {name} ===")
    res = client.post("/api/analyze", json={"url": url})
    if res.status_code != 200:
        print(f"Error {res.status_code}: {res.text}")
    assert res.status_code == 200
    data = res.json()
    
    ml = data.get("ml_latency_sec")
    llm = data.get("llm_latency_sec")
    total = data.get("total_latency_sec")
    tl = data.get("threat_level")
    ds = data.get("internal", {}).get("decision_source")
    
    print(f"URL: {url}")
    print(f"Threat Level: {tl}")
    print(f"Decision Source: {ds}")
    print(f"ML Latency: {ml}")
    print(f"LLM Latency: {llm}")
    print(f"Total Latency: {total}")
    
    return ml, llm, total

def run_tests():
    with TestClient(app) as client:
        # A. STATIC TRUST
        ml, llm, total = check_latencies(client, "A. STATIC TRUST", "https://google.com")
        assert ml is None
        assert llm is None
        assert total > 0
        
        # B. ML SAFE WITHOUT GROQ
        ml, llm, total = check_latencies(client, "B. ML SAFE WITHOUT GROQ", "https://example.com/")
        assert ml > 0
        assert llm is None
        assert total >= ml
        
        # C. WARNING/CRITICAL WITH GROQ
        ml, llm, total = check_latencies(client, "C. WARNING/CRITICAL WITH GROQ", "http://login-secure-update-account.com/")
        assert ml > 0
        assert llm > 0
        assert total >= (ml + llm)

if __name__ == "__main__":
    run_tests()
    print("\nALL SANITY CHECKS PASSED.")
