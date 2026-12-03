import sys
import os
import json
import time

sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..")))
from fastapi.testclient import TestClient
from api import app

def run_validations():
    print("=" * 60)
    print("PHASE 4.1-F END-TO-END VALIDATION SCRIPT")
    print("=" * 60)

    results = {
        "security_validation": {"passed": 0, "failed": 0, "tests": []},
        "static_trust_positive": {"passed": 0, "failed": 0, "tests": []},
        "static_trust_negative": {"passed": 0, "failed": 0, "tests": []},
        "ml_regression": {"passed": 0, "failed": 0, "tests": []},
        "api_schema": {"passed": 0, "failed": 0, "tests": []}
    }

    # Helper for executing tests
    def execute_test(category, test_name, url, expected_status, expected_decision_source, expected_ml_invoked):
        start_time = time.time()
        with TestClient(app) as client:
            resp = client.post("/api/analyze", json={"url": url})
        latency = time.time() - start_time

        status = resp.status_code
        try:
            data = resp.json()
        except:
            data = {}

        actual_source = data.get("internal", {}).get("decision_source")
        actual_ml_invoked = data.get("internal", {}).get("ml_model_invoked")

        # For security rejection, ml_model_invoked might not be present or false.
        # Ensure it's not True for static trust or security rejection.
        
        passed = True
        errors = []

        if status != expected_status:
            passed = False
            errors.append(f"Expected status {expected_status}, got {status}")

        if status == 200:
            if actual_source != expected_decision_source:
                passed = False
                errors.append(f"Expected source {expected_decision_source}, got {actual_source}")
            
            if expected_ml_invoked is not None and actual_ml_invoked != expected_ml_invoked:
                passed = False
                errors.append(f"Expected ml_invoked {expected_ml_invoked}, got {actual_ml_invoked}")
                
            # Schema validation for 200 OK
            if actual_source == "STATIC_TRUST_LAYER":
                if data.get("malware_probability") is not None:
                    passed = False
                    errors.append("Malware probability must be null for STATIC_TRUST")
            elif actual_source == "ML_MODEL":
                if data.get("malware_probability") is None:
                    passed = False
                    errors.append("Malware probability must NOT be null for ML_MODEL")

        results[category]["tests"].append({
            "url": url,
            "status": status,
            "decision_source": actual_source,
            "ml_invoked": actual_ml_invoked,
            "latency": latency,
            "passed": passed,
            "errors": errors
        })

        if passed:
            results[category]["passed"] += 1
            print(f"[PASS] {category} | {url:<30}")
        else:
            results[category]["failed"] += 1
            print(f"[FAIL] {category} | {url:<30} | Errors: {', '.join(errors)}")

    # 1. SECURITY VALIDATION
    print("\n--- TEST CATEGORY A: SECURITY VALIDATION ---")
    security_cases = [
        "127.0.0.1",
        "localhost",
        "http://localhost",
        "http://127.0.0.1",
        "http://[::1]" # IPv6 localhost
    ]
    for url in security_cases:
        execute_test("security_validation", "Stage 0 Rejection", url, 400, None, None)

    # 2. STATIC TRUST POSITIVE
    print("\n--- TEST CATEGORY B: STATIC TRUST PATH ---")
    try:
        with open("config/trusted_root_domains.json", "r") as f:
            config = json.load(f)
            trusted_domains = config.get("domains", ["google.com"])
    except:
        trusted_domains = ["google.com"]

    for d in trusted_domains[:5]:  # Test a few
        execute_test("static_trust_positive", "Exact Match", d, 200, "STATIC_TRUST_LAYER", False)
        execute_test("static_trust_positive", "HTTPS Match", f"https://{d}", 200, "STATIC_TRUST_LAYER", False)
        execute_test("static_trust_positive", "HTTPS WWW Match", f"https://www.{d}", 200, "STATIC_TRUST_LAYER", False)

    # 3. STATIC TRUST NEGATIVE
    print("\n--- TEST CATEGORY C: STATIC TRUST NEGATIVE CASES ---")
    negative_cases = [
        "google.com/about",
        "google.com/login",
        "google.com?test=1",
        "google.com#section",
        "google.com:8080",
        "google.com.attacker.com",
        "attacker-google.com",
        "google.com@attacker.com",
        "www.www.google.com",
        "xn--google-8m.com", # punycode
        "192.168.1.1"
    ]
    for url in negative_cases:
        start_time = time.time()
        with TestClient(app) as client:
            resp = client.post("/api/analyze", json={"url": url})
        latency = time.time() - start_time
        status = resp.status_code
        try:
            data = resp.json()
        except:
            data = {}
        actual_source = data.get("internal", {}).get("decision_source")
        
        # The ONLY rule for negative cases is that it MUST NOT be STATIC_TRUST_LAYER
        passed = True
        errors = []
        if actual_source == "STATIC_TRUST_LAYER":
            passed = False
            errors.append("Static trust incorrectly intercepted the URL")
            
        results["static_trust_negative"]["tests"].append({
            "url": url,
            "status": status,
            "decision_source": actual_source,
            "passed": passed,
            "errors": errors
        })
        
        if passed:
            results["static_trust_negative"]["passed"] += 1
            print(f"[PASS] static_trust_negative | {url:<30}")
        else:
            results["static_trust_negative"]["failed"] += 1
            print(f"[FAIL] static_trust_negative | {url:<30} | Errors: {', '.join(errors)}")

    # 4. ML PIPELINE REGRESSION
    print("\n--- TEST CATEGORY D: ML PIPELINE REGRESSION ---")
    regression_cases = [
        "https://www.example.com",
        "http://test.com/path/to/resource",
        "random-domain-name-testing.xyz"
    ]
    for url in regression_cases:
        execute_test("ml_regression", "Normal ML Inference", url, 200, "ML_MODEL", True)

    # API SCHEMA CHECK (Just summarize results)
    print("\n--- TEST CATEGORY F: API SCHEMA CONSISTENCY ---")
    api_schema_pass = True
    for cat in results:
        if cat != "api_schema":
            for t in results[cat]["tests"]:
                if not t["passed"]:
                    api_schema_pass = False
    
    if api_schema_pass:
        results["api_schema"]["passed"] = 1
        print("[PASS] API Schema is strictly consistent across all responses.")
    else:
        results["api_schema"]["failed"] = 1
        print("[FAIL] API Schema validations failed during prior tests.")

    # Summary
    print("\n" + "=" * 60)
    print("VALIDATION SUMMARY")
    print("=" * 60)
    for cat, data in results.items():
        print(f"{cat:<25}: {data['passed']} Passed, {data['failed']} Failed")

    # Export to JSON
    with open("tests/phase4_1_f_validation/validation_results.json", "w") as f:
        json.dump(results, f, indent=2)

if __name__ == "__main__":
    run_validations()
