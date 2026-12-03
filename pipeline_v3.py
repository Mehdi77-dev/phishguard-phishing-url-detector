import urllib.parse
from collections import Counter
import math
import pandas as pd
from sklearn.base import BaseEstimator, TransformerMixin
import ipaddress
import re

FEATURE_SCHEMA_V3 = [
    "url_length",
    "has_at_symbol",
    "having_IP_Address",
    "Shortining_Service",
    "Prefix_Suffix",
    "Entropy_Score",
    "Sub_Domains",
    "Suspicious_Words",
    
    "hostname_length",
    "path_length",
    "query_length",
    
    "number_of_dots",
    "number_of_hyphens",
    "number_of_slashes",
    "number_of_digits",
    "number_of_special_characters",
    
    "digit_ratio",
    "special_character_ratio",
    "letter_ratio",
    "path_to_url_length_ratio",
    
    "presence_of_query",
    "presence_of_fragment",
    "double_slash_in_path",
    "presence_of_percent_encoding",
    "number_of_subdirectories"
]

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

class URLFeatureExtractorV3(BaseEstimator, TransformerMixin):
    """
    Extracteur de features V3 (strict et déterministe).
    N'utilise aucun LLM, aucun réseau, aucun DNS.
    """
    def __init__(self):
        pass

    def fit(self, X, y=None):
        return self

    def parse_url_safely(self, url):
        url = str(url)
        try:
            if '://' not in url:
                return urllib.parse.urlparse('//' + url)
            return urllib.parse.urlparse(url)
        except ValueError:
            try:
                return urllib.parse.urlparse(url)
            except Exception:
                from urllib.parse import ParseResult
                return ParseResult(scheme='', netloc='', path=url, params='', query='', fragment='')

    def transform(self, X):
        features_list = []
        
        ip_pattern = re.compile(r"^([0-9]{1,3}\.){3}[0-9]{1,3}(:[0-9]+)?$")
        shortening_domains = ['bit.ly', 'goo.gl', 'tinyurl.com', 'is.gd', 't.co', 'ow.ly']
        suspicious_keywords = ['login', 'update', 'secure', 'verify', 'account', 'credential', 'urgent']
        
        for original_url in X:
            original_url = str(original_url)
            
            parsed = self.parse_url_safely(original_url)
            
            # Historical Features Parsing
            normalized_url_for_parsing = original_url if "://" in original_url else "http://" + original_url
            try:
                parsed_old = urllib.parse.urlparse(normalized_url_for_parsing)
                hostname_old = parsed_old.hostname or ""
            except ValueError:
                hostname_old = ""
            
            # --- Historical Features ---
            url_length = len(original_url)
            has_at_symbol = 1 if '@' in original_url else -1
            
            is_ip = False
            try:
                if hostname_old:
                    ipaddress.ip_address(hostname_old)
                    is_ip = True
            except ValueError:
                pass
            having_IP_Address = 1 if is_ip else -1
            
            shortining_service = -1
            for service in shortening_domains:
                if hostname_old == service or hostname_old.endswith("." + service):
                    shortining_service = 1
                    break
                    
            prefix_suffix = 1 if '-' in hostname_old else -1
            entropy_score = round(calculate_entropy(original_url), 4)
            sub_domains = 1 if hostname_old.count('.') >= 3 else -1
            
            url_lower = original_url.lower()
            suspicious_words = 1 if any(word in url_lower for word in suspicious_keywords) else -1
            
            # --- New Structural Length Features ---
            hostname_length = len(parsed.netloc)
            path_length = len(parsed.path)
            query_length = len(parsed.query)
            
            # --- New Lexical Count Features ---
            number_of_dots = original_url.count('.')
            number_of_hyphens = original_url.count('-')
            number_of_slashes = original_url.count('/')
            number_of_digits = sum(c.isdigit() for c in original_url)
            number_of_special_characters = sum(not c.isalnum() for c in original_url)
            
            # --- Ratio Features ---
            ul_max = max(1, url_length)
            digit_ratio = number_of_digits / ul_max
            special_character_ratio = number_of_special_characters / ul_max
            letter_ratio = sum(c.isalpha() for c in original_url) / ul_max
            path_to_url_length_ratio = path_length / ul_max
            
            # --- Structural Boolean & Count Features ---
            presence_of_query = 1 if len(parsed.query) > 0 else 0
            presence_of_fragment = 1 if len(parsed.fragment) > 0 else 0
            double_slash_in_path = 1 if '//' in parsed.path else 0
            presence_of_percent_encoding = 1 if '%' in original_url else 0
            number_of_subdirectories = len([seg for seg in parsed.path.split('/') if seg])
            
            row = {
                "url_length": url_length,
                "has_at_symbol": has_at_symbol,
                "having_IP_Address": having_IP_Address,
                "Shortining_Service": shortining_service,
                "Prefix_Suffix": prefix_suffix,
                "Entropy_Score": entropy_score,
                "Sub_Domains": sub_domains,
                "Suspicious_Words": suspicious_words,
                "hostname_length": hostname_length,
                "path_length": path_length,
                "query_length": query_length,
                "number_of_dots": number_of_dots,
                "number_of_hyphens": number_of_hyphens,
                "number_of_slashes": number_of_slashes,
                "number_of_digits": number_of_digits,
                "number_of_special_characters": number_of_special_characters,
                "digit_ratio": digit_ratio,
                "special_character_ratio": special_character_ratio,
                "letter_ratio": letter_ratio,
                "path_to_url_length_ratio": path_to_url_length_ratio,
                "presence_of_query": presence_of_query,
                "presence_of_fragment": presence_of_fragment,
                "double_slash_in_path": double_slash_in_path,
                "presence_of_percent_encoding": presence_of_percent_encoding,
                "number_of_subdirectories": number_of_subdirectories
            }
            
            ordered_row = {k: row[k] for k in FEATURE_SCHEMA_V3}
            features_list.append(ordered_row)
            
        return pd.DataFrame(features_list)
