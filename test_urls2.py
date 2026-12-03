import os
import requests
import json

test_urls = [
    'http://example.com/verify',
    'http://example.net/security',
    'https://example.com/customer-support',
    'https://example.org/account',
    'http://example.com/login-portal',
    'https://example.net/auth',
    'http://example.org/update-settings',
    'https://example.com/profile'
]

s = requests.Session()
s.post(
    'http://localhost:8000/api/auth/login',
    json={
        'email': os.environ.get('PHISHGUARD_DEMO_EMAIL', 'analyst@phishguard.local'),
        'password': os.environ.get('PHISHGUARD_DEMO_PASSWORD', '')
    }
)

for url in test_urls:
    res = s.post('http://localhost:8000/api/analyze', json={'url': url}).json()
    print(f"URL: {url}")
    print(f"  PROB:   {res.get('malware_probability')}")
    print(f"  LEVEL:  {res.get('threat_level')}")
