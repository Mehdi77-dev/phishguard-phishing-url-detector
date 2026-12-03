
import requests
import json
import time
import subprocess

proc = subprocess.Popen(["python", "api.py"])
time.sleep(5) 

urls = [
    "https://example.com",
    "http://example.com/login",
    "https://secure.example.com/account/login",
    "invalid_url",
    ""
]

results = {}
for u in urls:
    try:
        r = requests.post("http://127.0.0.1:8000/api/analyze", json={"url": u})
        results[u] = {
            "status": r.status_code,
            "keys": list(r.json().keys()) if r.status_code == 200 else r.json()
        }
    except Exception as e:
        results[u] = {"error": str(e)}
        
proc.terminate()
with open("legacy_baseline.json", "w") as f:
    json.dump(results, f)
