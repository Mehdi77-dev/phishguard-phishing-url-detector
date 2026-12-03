import urllib.request
import urllib.parse
import json
import time
from datetime import datetime
from runtime.evidence import RDAPEvidence
from runtime.dns_verifier import extract_hostname
import tldextract

def extract_registered_domain(url: str) -> str:
    hostname = extract_hostname(url)
    if not hostname: return ""
    ext = tldextract.extract(hostname)
    if ext.domain and ext.suffix:
        return f"{ext.domain}.{ext.suffix}"
    return hostname

def parse_date(date_str):
    try:
        # e.g., "1997-09-15T04:00:00Z"
        return datetime.strptime(date_str, "%Y-%m-%dT%H:%M:%SZ")
    except:
        return None

def verify_rdap(url: str) -> RDAPEvidence:
    domain = extract_registered_domain(url)
    if not domain:
        return RDAPEvidence(status="MALFORMED_DOMAIN", latency_ms=0)
        
    # RDAP bootstrap endpoint
    rdap_url = f"https://rdap.org/domain/{domain}"
    
    start = time.time()
    try:
        req = urllib.request.Request(rdap_url, headers={'User-Agent': 'PhishGuard-RDAP/1.0'})
        with urllib.request.urlopen(req, timeout=2.0) as response:
            data = json.loads(response.read().decode())
            
        latency = (time.time() - start) * 1000
        
        events = data.get("events", [])
        creation_date = None
        for event in events:
            if event.get("eventAction") == "registration":
                date_str = event.get("eventDate")
                if date_str:
                    dt = parse_date(date_str)
                    if dt:
                        age_days = (datetime.utcnow() - dt).days
                        return RDAPEvidence(status="SUCCESS", domain_age_days=age_days, latency_ms=latency)
                        
        return RDAPEvidence(status="SUCCESS_NO_AGE", latency_ms=latency)
        
    except urllib.error.HTTPError as e:
        latency = (time.time() - start) * 1000
        if e.code == 429:
            return RDAPEvidence(status="RATE_LIMITED", latency_ms=latency)
        if e.code == 404:
            return RDAPEvidence(status="NOT_FOUND", latency_ms=latency)
        return RDAPEvidence(status=f"HTTP_{e.code}", latency_ms=latency)
    except urllib.error.URLError:
        latency = (time.time() - start) * 1000
        return RDAPEvidence(status="TIMEOUT", latency_ms=latency)
    except Exception:
        latency = (time.time() - start) * 1000
        return RDAPEvidence(status="ERROR", latency_ms=latency)
