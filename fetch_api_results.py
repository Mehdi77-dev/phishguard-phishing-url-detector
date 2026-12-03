import requests
import json

urls = {
    "SAFE_1": "google.com",
    "SAFE_2": "microsoft.com",
    "SAFE_3": "wikipedia.org",
    "WARNING_1": "example.com/account-review",
    "WARNING_2": "example.com/security-check",
    "WARNING_3": "example.com/update-profile",
    "CRITICAL_1": "secure-login-update.example/verify-account",
    "CRITICAL_2": "account-verification.example/login/confirm",
    "CRITICAL_3": "security-alert.example/verify/credentials",
    "SEC_1": "127.0.0.1",
    "SEC_2": "localhost",
    "SEC_3": "google.com.attacker.com",
    "SEC_4": "google.com@attacker.com",
    "SEC_5": "google.com:8080"
}

results = {}

for key, url in urls.items():
    try:
        resp = requests.post("http://127.0.0.1:8000/api/analyze", json={"url": url})
        try:
            data = resp.json()
        except:
            data = resp.text
        
        results[key] = {
            "url": url,
            "status": resp.status_code,
            "data": data
        }
    except Exception as e:
        results[key] = {"error": str(e)}

with open("api_results.json", "w") as f:
    json.dump(results, f, indent=2)

print("Done")
