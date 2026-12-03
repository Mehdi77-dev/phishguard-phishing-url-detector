import socket
import time
import urllib.parse
from runtime.evidence import DNSEvidence

def extract_hostname(url: str) -> str:
    try:
        if not url.startswith(('http://', 'https://')):
            url = 'http://' + url
        return urllib.parse.urlparse(url).hostname or ""
    except:
        return ""

def verify_dns(url: str) -> DNSEvidence:
    hostname = extract_hostname(url)
    if not hostname:
        return DNSEvidence(status="MALFORMED_DOMAIN", resolved=False, latency_ms=0)
        
    start = time.time()
    try:
        socket.setdefaulttimeout(1.5)
        # Only simple resolution. 
        ip = socket.gethostbyname(hostname)
        latency = (time.time() - start) * 1000
        return DNSEvidence(status="SUCCESS", resolved=True, latency_ms=latency)
    except socket.timeout:
        latency = (time.time() - start) * 1000
        return DNSEvidence(status="TIMEOUT", resolved=False, latency_ms=latency)
    except socket.gaierror:
        latency = (time.time() - start) * 1000
        return DNSEvidence(status="NXDOMAIN", resolved=False, latency_ms=latency)
    except Exception:
        latency = (time.time() - start) * 1000
        return DNSEvidence(status="ERROR", resolved=False, latency_ms=latency)
