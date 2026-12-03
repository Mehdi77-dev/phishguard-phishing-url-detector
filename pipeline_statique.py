import urllib.parse
import re
import math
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

class URLStaticExtractor(BaseEstimator, TransformerMixin):
    """
    Extracteur personnalisé Scikit-Learn pour extraire les caractéristiques 
    statiques d'une liste d'URLs. Compatible avec les pipelines Scikit-Learn.
    """
    def __init__(self):
        # Initialisation (aucun paramètre requis pour le moment)
        pass
        
    def fit(self, X, y=None):
        """Notre extracteur n'a pas besoin d'entraînement. Retourne self."""
        return self
        
    def transform(self, X):
        """
        Applique l'extraction de caractéristiques sur une liste d'URLs
        et retourne un DataFrame Pandas contenant toutes les features.
        """
        import ipaddress
        features_list = []
        
        for url in X:
            original_url = str(url)
            
            # Normalized URL only for structural parsing
            normalized_url_for_parsing = original_url if "://" in original_url else "http://" + original_url
            try:
                parsed_url = urllib.parse.urlparse(normalized_url_for_parsing)
                hostname = parsed_url.hostname or ""
            except ValueError:
                # Malformed URL, e.g. Invalid IPv6 URL
                hostname = ""
            
            # 1. Longueur de l'URL (Raw string)
            url_length = len(original_url)
            
            # 2. Présence du symbole '@' (Raw string)
            has_at_symbol = 1 if '@' in original_url else -1
            
            # 3. having_IP_Address (Parsed hostname)
            is_ip = False
            try:
                if hostname:
                    ipaddress.ip_address(hostname)
                    is_ip = True
            except ValueError:
                pass
            having_ip_address = 1 if is_ip else -1
            
            # 4. Shortining_Service (Parsed hostname exact/boundary match)
            shortening_domains = ['bit.ly', 'goo.gl', 'tinyurl.com', 'is.gd', 't.co', 'ow.ly']
            shortining_service = -1
            for service in shortening_domains:
                if hostname == service or hostname.endswith("." + service):
                    shortining_service = 1
                    break
            
            # 5. Prefix_Suffix (Parsed hostname)
            prefix_suffix = 1 if '-' in hostname else -1
            
            # 6. is_https (Raw string, preserves original semantic)
            is_https = -1 if original_url.lower().startswith('https://') else 1
            
            # 7. Entropy_Score (Raw string)
            entropy_score = round(calculate_entropy(original_url), 4)
            
            # 8. Sub_Domains (Parsed hostname)
            sub_domains = 1 if hostname.count('.') >= 3 else -1
            
            # 9. Suspicious_Words (Raw string)
            suspicious_keywords = ['login', 'update', 'secure', 'verify', 'account', 'credential', 'urgent']
            url_lower = original_url.lower()
            suspicious_words = 1 if any(word in url_lower for word in suspicious_keywords) else -1
            
            features_list.append({
                'url_length': url_length,
                'has_at_symbol': has_at_symbol,
                'having_IP_Address': having_ip_address,
                'Shortining_Service': shortining_service,
                'Prefix_Suffix': prefix_suffix,
                'is_https': is_https,
                'Entropy_Score': entropy_score,
                'Sub_Domains': sub_domains,
                'Suspicious_Words': suspicious_words
            })
            
        # On retourne un DataFrame Pandas pour garder le nom des colonnes (utile pour SHAP)
        return pd.DataFrame(features_list)

if __name__ == "__main__":
    X_test = [
        "https://www.chu-marrakech.ma/contact/",
        "http://secure.login.update.chu-marrakech.pirate-xqz99.com/verify"
    ]
    
    print("Exécution du Transformer Scikit-Learn URLStaticExtractor :\n")
    extractor = URLStaticExtractor()
    X_transform = extractor.fit_transform(X_test)
    
    print(X_transform)
