import os
import requests
import json

test_urls = [
    'http://example.com/account-review',
    'https://example.com/profile-verify',
    'http://192.0.2.10/user-settings',
    'https://example.com/session/login',
    'https://example.net/account/settings',
    'https://example.org/account/login'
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
    print(f"  SOURCE: {res.get('internal', {}).get('decision_source')}")
