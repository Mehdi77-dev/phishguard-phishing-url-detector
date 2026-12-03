import asyncio
from fastapi.testclient import TestClient
from api import app, predictor, URLRequest
import urllib.parse
import re
import os

from phishguard_inference.inference.predictor import PhishGuardPredictor

client = TestClient(app)
test_predictor = PhishGuardPredictor()

def normalize_url(url):
    return re.sub(r'^https?://', '', url)

test_urls = [
    "google.com",
    "www.google.com",
    "https://www.google.com",
    "http://www.google.com",
    "example.com",
    "wikipedia.org",
    "github.com",
    "http://malicious-phishing-example-123.com/login"
]

print(f"{'ORIGINAL_INPUT':<40} {'CANONICAL_INPUT':<40} {'DIRECT_PROB':<15} {'API_PROB':<15} {'DIFF':<15}")
print("-" * 130)

with client:
    for url in test_urls:
        # 1. API Call
        response = client.post("/api/analyze", json={"url": url})
        if response.status_code == 200:
            api_prob = response.json()["malware_probability"]
        else:
            api_prob = -1.0
            
        # 2. Direct Predictor
        canonical = normalize_url(url)
        res = test_predictor.predict_url(canonical)
        if res['status'] == 'success':
            direct_prob = res['probability_bad']
        else:
            direct_prob = -1.0
            
        diff = abs(api_prob - direct_prob)
        print(f"{url:<40} {canonical:<40} {direct_prob:<15.10f} {api_prob:<15.10f} {diff:<15.10e}")
