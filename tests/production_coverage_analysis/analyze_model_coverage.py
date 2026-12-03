import json
import re
import sys
import os
import pandas as pd
import numpy as np

# Ensure we can import from the root
sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), '../../')))

from phishguard_inference.inference.predictor import PhishGuardPredictor
from phishguard_inference.inference.feature_extraction import URLFeatureExtractorV3
from fastapi.testclient import TestClient
from api import app

from phishguard_inference.inference.url_transformations import transform_b4

def normalize_url(url):
    return re.sub(r'^https?://', '', url)

def get_feature_dict(df_features, tfidf_vector, tfidf_vocab_inv):
    struct_features = [c for c in df_features.columns if c != "url"]
    active_struct = {c: float(df_features[c].iloc[0]) for c in struct_features}
    
    # Extract non-zero TF-IDF features
    active_tfidf = {}
    if tfidf_vector is not None:
        cx = tfidf_vector.tocoo()
        for i, j, v in zip(cx.row, cx.col, cx.data):
            token_name = tfidf_vocab_inv.get(j, f"token_{j}")
            active_tfidf[token_name] = float(v)
            
    return active_struct, active_tfidf

def analyze_url(url, predictor, extractor):
    canonical = normalize_url(url)
    res = predictor.predict_url(canonical)
    
    df = pd.DataFrame([{"url": canonical}])
    features_df = extractor.transform(df["url"])
    
    # Compute TF-IDF
    b4 = transform_b4(canonical)
    tfidf_vector = predictor.tfidf.transform([b4])
    
    # Build inverse vocab mapping
    tfidf_vocab_inv = {v: k for k, v in predictor.tfidf.vocabulary_.items()}
    
    struct, tfidf = get_feature_dict(features_df, tfidf_vector, tfidf_vocab_inv)
    
    return {
        "original_input": url,
        "canonical_input": canonical,
        "ml_probability": float(res["probability_bad"]),
        "threshold": 0.50,
        "binary_prediction": res["prediction"],
        "structural_features": struct,
        "active_tfidf_tokens": tfidf,
        "tfidf_nonzero_count": len(tfidf)
    }

def main():
    predictor = PhishGuardPredictor()
    extractor = URLFeatureExtractorV3()
    client = TestClient(app)
    
    results = {
        "categories": {},
        "protocol_invariance": {},
        "url_length_analysis": {},
        "path_presence_analysis": {},
        "feature_collapse": {},
        "direct_vs_api": {}
    }
    
    categories = {
        "SHORT_BARE_DOMAIN": ["google.com", "bing.com", "apple.com", "microsoft.com", "amazon.com", "wikipedia.org", "github.com"],
        "SHORT_WWW_DOMAIN": ["www.google.com", "www.apple.com", "www.github.com"],
        "DOMAIN_WITH_PATH": ["google.com/about", "google.com/search", "example.com/login", "example.com/account", "github.com/features"],
        "LONG_BENIGN_STRUCTURE": ["example.com/products/category/item", "example.com/company/about/team", "example.com/blog/article/technology"],
        "SYNTHETIC_SUSPICIOUS_STRUCTURE": ["example-security-login.com/verify-account", "secure-account-update.example/confirm", "login-verification.example/secure/update"],
        "RANDOM_SHORT_DOMAIN": ["abc.xyz", "xqz.com", "test123.net", "randomdomain.example"]
    }
    
    for cat_name, urls in categories.items():
        cat_results = []
        for url in urls:
            res = analyze_url(url, predictor, extractor)
            cat_results.append(res)
        results["categories"][cat_name] = cat_results
        
    with client:
        # Protocol Invariance
        protocols = ["google.com", "www.google.com", "http://www.google.com", "https://www.google.com"]
        for url in protocols:
            canonical = normalize_url(url)
            prob = predictor.predict_url(canonical)["probability_bad"]
            
            # API Prediction
            try:
                api_res = client.post("/api/analyze", json={"url": url})
                if api_res.status_code == 200:
                    api_prob = api_res.json().get("malware_probability", -1.0)
                else:
                    api_prob = -1.0
            except Exception:
                api_prob = -1.0
                
            results["protocol_invariance"][url] = {
                "original_input": url,
                "canonical_input": canonical,
                "direct_prob": float(prob),
                "api_prob": float(api_prob),
                "diff": float(abs(prob - api_prob))
            }
            
        # URL Length Analysis
        lengths = ["a.com", "ab.com", "abc.com", "abcd.com", "abcdefgh.com", "averylongdomainnamewithoutpaths.com"]
        for url in lengths:
            results["url_length_analysis"][url] = analyze_url(url, predictor, extractor)
            
        # Path Presence
        paths = ["example.com", "example.com/a", "example.com/login", "example.com/account", "example.com/products/item"]
        for url in paths:
            results["path_presence_analysis"][url] = analyze_url(url, predictor, extractor)
            
        # Feature Collapse
        collapse_urls = ["google.com", "bing.com", "microsoft.com", "randomdomain.example"]
        for url in collapse_urls:
            results["feature_collapse"][url] = analyze_url(url, predictor, extractor)
            
        # Direct Predictor vs API (Already did some in protocol invariance, adding more)
        test_subset = ["microsoft.com", "example.com/login", "google.com"]
        for url in test_subset:
            canonical = normalize_url(url)
            prob = predictor.predict_url(canonical)["probability_bad"]
            prediction = predictor.predict_url(canonical)["prediction"]
            try:
                api_res = client.post("/api/analyze", json={"url": url})
                if api_res.status_code == 200:
                    api_prob = api_res.json().get("malware_probability", -1.0)
                    api_threat = api_res.json().get("threat_level", "UNKNOWN")
                else:
                    api_prob = -1.0
                    api_threat = "ERROR"
            except Exception:
                api_prob = -1.0
                api_threat = "ERROR"
                
            results["direct_vs_api"][url] = {
                "original_input": url,
                "direct_prob": float(prob),
                "api_prob": float(api_prob),
                "direct_prediction": prediction,
                "api_threat_level": api_threat,
                "diff": float(abs(prob - api_prob))
            }

    with open("tests/production_coverage_analysis/synthetic_url_matrix.json", "w") as f:
        json.dump(results, f, indent=4)
        
    print("Diagnostics completed.")

if __name__ == "__main__":
    main()
