import urllib.parse
import re
import math
import socket
import concurrent.futures
from collections import Counter
import pandas as pd
from sklearn.base import BaseEstimator, TransformerMixin

def calculate_entropy(text):
    """Calcule l'entropie de Shannon d'une chaîne de caractères."""
    if not text:
        return 0.0
    entropy = 0
    length = len(text)
    counts = Counter(text)
    for count in counts.values():
        p = count / length
        entropy -= p * math.log2(p)
    return entropy

class URLFeatureExtractor(BaseEstimator, TransformerMixin):
    """
    Extracteur de features unifié MLOps (Niveau Ingénieur Data).
    Tolérant aux pannes (Dirty Data / IPv6 invalides).
    """
    def __init__(self, max_workers=20, timeout=1.0):
        self.max_workers = max_workers
        self.timeout = timeout
        
    def fit(self, X, y=None):
        return self
        
    def _check_dns_live(self, url):
        """Méthode threadée : Vérifie l'enregistrement DNS d'un domaine."""
        if not url.startswith('http'):
            url = 'http://' + url
            
        try:
            parsed_url = urllib.parse.urlparse(url)
            hostname = parsed_url.hostname if parsed_url.hostname else parsed_url.netloc
            ip_pattern = re.compile(r"^([0-9]{1,3}\.){3}[0-9]{1,3}(:[0-9]+)?$")
            
            dns_record_live = 0
            
            if not hostname:
                return dns_record_live
                
            if ip_pattern.match(hostname):
                return 1 # C'est déjà une IP, donc "vivant"
                
            socket.setdefaulttimeout(self.timeout)
            try:
                socket.gethostbyname(hostname)
                dns_record_live = 1 # Succès
            except (socket.gaierror, socket.timeout, Exception):
                dns_record_live = 0
                
            return dns_record_live
        except Exception:
            return 0 # Si urlparse échoue (ex: dirty data)

    def transform(self, X):
        features_list = []
        
        # 1. Résolution DNS Concurrente (Multithreading - I/O Bound)
        dns_results = []
        with concurrent.futures.ThreadPoolExecutor(max_workers=self.max_workers) as executor:
            dns_results = list(executor.map(self._check_dns_live, X))
            
        # 2. Extraction des features lexicales (Séquentiel - CPU Bound)
        ip_pattern = re.compile(r"^([0-9]{1,3}\.){3}[0-9]{1,3}(:[0-9]+)?$")
        shortening_domains = ['bit.ly', 'goo.gl', 'tinyurl.com', 'is.gd', 't.co', 'ow.ly']
        suspicious_keywords = [
            'login', 'update', 'secure', 'auth', 'session', 'expired', 'alert', 'warning', 
            'locked', 'suspended', 'recover', 'reset', 'password', 'credential', 'confirm', 
            'validate', 'unblock', 'verify', 'bank', 'account', 'wallet', 'invoice', 'payment', 
            'billing', 'checkout', 'refund', 'transaction', 'transfer', 'card', 'crypto', 
            'btc', 'eth', 'paypal', 'sepa', 'support', 'service', 'admin', 'portal', 'webmail', 
            'helpdesk', 'office', 'microsoft', 'apple', 'google', 'cloud', 'drive', 'document', 
            'share', 'workspace', 'mail', 'post', 'delivery', 'tracking', 'parcel', 'free', 
            'gift', 'prize', 'bonus', 'claim', 'win'
        ]
        
        for i, url in enumerate(X):
            try:
                if not url.startswith('http'):
                    url = 'http://' + url
                    
                parsed_url = urllib.parse.urlparse(url)
                hostname = parsed_url.hostname if parsed_url.hostname else parsed_url.netloc
                netloc = parsed_url.netloc
                url_lower = url.lower()
                
                features_list.append({
                    'url_length': len(url),
                    'has_at_symbol': 1 if '@' in url else -1,
                    'having_IP_Address': 1 if ip_pattern.match(netloc) else -1,
                    'Shortining_Service': 1 if any(service in hostname for service in shortening_domains) else -1,
                    'Prefix_Suffix': 1 if '-' in hostname else -1,
                    'is_https': -1 if parsed_url.scheme.lower() == 'https' else 1,
                    'Entropy_Score': round(calculate_entropy(url), 4),
                    'Sub_Domains': 1 if netloc.count('.') >= 3 else -1,
                    'Suspicious_Words': 1 if any(w in url_lower for w in suspicious_keywords) else -1,
                    'DNS_Record_Live': dns_results[i]
                })
            except Exception:
                # Fallback pour les URLs malformées (ex: IPv6 invalide)
                features_list.append({
                    'url_length': len(url),
                    'has_at_symbol': -1,
                    'having_IP_Address': -1,
                    'Shortining_Service': -1,
                    'Prefix_Suffix': -1,
                    'is_https': -1,
                    'Entropy_Score': -1,
                    'Sub_Domains': -1,
                    'Suspicious_Words': -1,
                    'DNS_Record_Live': 0
                })
            
        return pd.DataFrame(features_list)

if __name__ == "__main__":
    X_test = [
        "https://www.chu-marrakech.ma/contact/",
        "http://site-pirate-fictif-12345.com",
        "invalid_ipv6_url_[::1]"
    ]
    
    print("Exécution de l'Extracteur Cybersécurité Tolérant aux Pannes :\n")
    extractor = URLFeatureExtractor()
    X_transform = extractor.fit_transform(X_test)
    print(X_transform)
