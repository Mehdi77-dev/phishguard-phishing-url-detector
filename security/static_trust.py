import json
import os
import urllib.parse

# Load the trusted domains statically when the module is imported
TRUSTED_DOMAINS_FILE = os.path.join(os.path.dirname(__file__), "..", "config", "trusted_root_domains.json")
try:
    with open(TRUSTED_DOMAINS_FILE, "r") as f:
        config = json.load(f)
        TRUSTED_DOMAINS = set(config.get("domains", []))
except Exception as e:
    # If the file is missing or corrupted, fail closed safely
    print(f"Warning: Failed to load trusted_root_domains.json: {e}")
    TRUSTED_DOMAINS = set()

def evaluate_static_trust(url: str):
    """
    Evaluates if a URL is eligible for Static Trust interception.
    A fail-closed policy is applied: Any ambiguity, exception, or non-matching
    criteria will immediately return None, allowing the ML pipeline to process it.
    """
    url_str = str(url).strip()
    
    # 1. Parse URL safely
    # If no protocol is present, urllib.parse may parse hostname as path.
    # Prepend http:// for parsing purposes only (does not modify the ML input).
    if not url_str.startswith(('http://', 'https://', 'ftp://')):
        parse_target = 'http://' + url_str
    else:
        parse_target = url_str

    try:
        parsed = urllib.parse.urlparse(parse_target)
        
        # 2. Strict Root Eligibility Conditions
        # Path must be empty or just '/'
        path = parsed.path.strip("/")
        if path != "":
            return None
            
        # Query must be empty
        if parsed.query != "":
            return None
            
        # Fragment must be empty
        if parsed.fragment != "":
            return None
            
        # UserInfo must be absent
        if parsed.username is not None or parsed.password is not None:
            return None
            
        # Port must be absent
        try:
            if parsed.port is not None:
                return None
        except ValueError:
            # Malformed port explicitly disqualifies and safely returns None
            return None
            
        # 3. Hostname checks
        hostname = parsed.hostname
        if not hostname:
            return None
            
        hostname = hostname.lower()
        
        # Punycode check
        if hostname.startswith("xn--"):
            return None
            
        # IP Address check: handled implicitly because an IP won't match our exact domain list.
        # But we can also be explicit:
        import ipaddress
        try:
            ipaddress.ip_address(hostname)
            return None  # It's an IP address
        except ValueError:
            pass # Not an IP
            
        # 4. Normalization (Strip "www." exactly once)
        if hostname.startswith("www."):
            normalized_hostname = hostname[4:]
        else:
            normalized_hostname = hostname
            
        # 5. Exact Match Verification
        if normalized_hostname in TRUSTED_DOMAINS:
            return {
                "threat_level": "SAFE",
                "recommended_action": "ALLOW",
                "attack_vector": "None",
                "malware_probability": None,
                "ml_latency_sec": None,
                "llm_latency_sec": None,
                "total_latency_sec": None,
                "latency_sec": None,
                "executive_summary": "The URL matched an explicit trusted root-domain rule. The frozen ML model was not invoked.",
                "top_features": [],
                "symbolic_rules": {},
                "internal": {
                    "decision_source": "STATIC_TRUST_LAYER",
                    "ml_model_invoked": False
                }
            }
            
    except Exception:
        # Any unexpected parsing failure disqualifies static trust safely (fail closed)
        return None

    return None
