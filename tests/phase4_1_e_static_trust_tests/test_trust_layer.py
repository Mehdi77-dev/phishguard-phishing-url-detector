import sys
import os

# Add root project path to pythonpath
sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..")))

from fastapi.testclient import TestClient
from api import app
from security.static_trust import evaluate_static_trust

client = TestClient(app)

def test_static_trust_layer():
    print("=" * 60)
    print("PHASE 4.1-E: STATIC TRUST LAYER VALIDATION")
    print("=" * 60)

    # Unit level static trust tests
    print("\n--- A. UNIT TESTS: STATIC TRUST LAYER ---")
    
    test_cases = [
        # 1. Trusted Root
        ("google.com", True),
        ("https://google.com", True),
        ("www.google.com", True),
        ("https://www.google.com", True),
        ("GOOGLE.COM", True),
        ("google.com/", True),
        
        # 2. Path
        ("google.com/about", False),
        ("google.com/login", False),
        
        # 3. Query
        ("google.com?test=1", False),
        
        # 4. Fragment
        ("google.com#section", False),
        
        # 5. Port
        ("google.com:8080", False),
        ("google.com:443", False),
        ("google.com:invalid", False),  # Malformed port
        
        # 6. Subdomain spoof
        ("google.com.attacker.com", False),
        
        # 7. Prefix spoof
        ("attacker-google.com", False),
        
        # 8. UserInfo
        ("google.com@attacker.com", False),
        ("user@google.com", False),
        
        # 9. Punycode
        ("xn--google-8m.com", False),
        
        # 10. IP Addresses
        ("127.0.0.1", False),
        
        # 11. Localhost
        ("localhost", False),
        
        # 12. Double www
        ("www.www.google.com", False)
    ]
    
    passed_unit = 0
    for url, expected in test_cases:
        result = evaluate_static_trust(url)
        is_trusted = result is not None
        if is_trusted == expected:
            print(f"[PASS] {url:<30} -> {'STATIC_TRUST' if is_trusted else 'NOT ELIGIBLE'}")
            passed_unit += 1
        else:
            print(f"[FAIL] {url:<30} -> Expected {expected}, got {is_trusted}")
            
    print(f"Unit Tests: {passed_unit}/{len(test_cases)} Passed")

    # Integration API tests
    print("\n--- B. INTEGRATION TESTS: API ENDPOINT ---")
    
    api_test_cases = [
        # url, expected HTTP status, expected decision_source
        ("google.com", 200, "STATIC_TRUST_LAYER"),
        ("google.com/about", 200, "ML_MODEL"),
        ("127.0.0.1", 400, None), # Should be caught by Stage 0
        ("localhost", 400, None),
    ]
    
    passed_api = 0
    with TestClient(app) as client_ctx:
        for url, status, exp_source in api_test_cases:
            resp = client_ctx.post("/api/analyze", json={"url": url})
            
            if resp.status_code != status:
                print(f"[FAIL] API {url:<20} -> Expected Status {status}, got {resp.status_code}")
                continue
                
            if status == 200:
                data = resp.json()
                source = data.get("internal", {}).get("decision_source")
                if source == exp_source:
                    print(f"[PASS] API {url:<20} -> {source}")
                    passed_api += 1
                else:
                    print(f"[FAIL] API {url:<20} -> Expected {exp_source}, got {source}")
            else:
                print(f"[PASS] API {url:<20} -> Rejected at Stage 0 (Status {status})")
                passed_api += 1
                
    print(f"Integration Tests: {passed_api}/{len(api_test_cases)} Passed")

if __name__ == "__main__":
    test_static_trust_layer()
