import json
import re
import sys
import os

# Ensure we can import from the root
sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), '../../')))

from phishguard_inference.inference.predictor import PhishGuardPredictor
from phishguard_inference.inference.feature_extraction import URLFeatureExtractorV3
import pandas as pd

def normalize_url(url):
    return re.sub(r'^https?://', '', url)

def main():
    predictor = PhishGuardPredictor()
    extractor = URLFeatureExtractorV3()
    
    diagnostic_results = {
        "Q1_Normalization": {},
        "Q2_Feature_Extraction": {},
        "Q3_TFIDF_Representation": {},
        "Q4_Controlled_Comparison": {},
        "Q5_Structural_Experiments": {},
        "Q6_Short_Domain_Behavior": {}
    }

    # Q1. Normalization Verification
    q1_urls = [
        "google.com", "www.google.com", "https://google.com", 
        "https://www.google.com", "http://google.com", "http://www.google.com"
    ]
    for url in q1_urls:
        canonical = normalize_url(url)
        res = predictor.predict_url(canonical)
        diagnostic_results["Q1_Normalization"][url] = {
            "original_input": url,
            "canonical_input": canonical,
            "predictor_input": canonical,
            "ml_probability": res["probability_bad"],
            "binary_prediction": res["prediction"]
        }

    # Helper function for detailed extraction
    def diagnose_url(url):
        canonical = normalize_url(url)
        res = predictor.predict_url(canonical)
        
        # Manually extract features to see exactly what the model sees
        # We need to format the input as expected by transform_b4 or the feature extractor
        df = pd.DataFrame([{"url": canonical}])
        features_df = extractor.transform(df)
        
        # TF-IDF representation
        tfidf_features = [c for c in features_df.columns if c.startswith("tfidf_")]
        active_tfidf = {c: features_df[c].iloc[0] for c in tfidf_features if features_df[c].iloc[0] > 0}
        
        # Structural features
        struct_features = [c for c in features_df.columns if not c.startswith("tfidf_") and c != "url"]
        active_struct = {c: float(features_df[c].iloc[0]) for c in struct_features}
        
        return {
            "original_input": url,
            "canonical_input": canonical,
            "ml_probability": res["probability_bad"],
            "threshold": 0.50,
            "binary_prediction": res["prediction"],
            "active_structural_features": active_struct,
            "active_tfidf_tokens": active_tfidf
        }

    # Q2, Q3, Q4. Controlled Comparison & Feature/TF-IDF Analysis
    controlled_urls = [
        "google.com", "microsoft.com", "github.com", "wikipedia.org", 
        "mozilla.org", "python.org", "openai.com",
        "example.com", "example.org", "example.net"
    ]
    for url in controlled_urls:
        diag = diagnose_url(url)
        diagnostic_results["Q4_Controlled_Comparison"][url] = diag
        diagnostic_results["Q2_Feature_Extraction"][url] = diag["active_structural_features"]
        diagnostic_results["Q3_TFIDF_Representation"][url] = diag["active_tfidf_tokens"]

    # Q5. Structural URL Experiments (example.com variations)
    structural_urls = [
        "example.com",
        "example.com/login",
        "example.com/verify",
        "example.com/account",
        "example.com/security-update",
        "example.com/secure-login",
        "example.com/a",
        "example.com/very/long/path/with/multiple/segments"
    ]
    for url in structural_urls:
        diagnostic_results["Q5_Structural_Experiments"][url] = diagnose_url(url)

    # Q6. Short Domain Behavior
    short_domain_urls = [
        "example.com", "example.org", "google.com", 
        "github.com", "wikipedia.org", "microsoft.com"
    ]
    for url in short_domain_urls:
        diagnostic_results["Q6_Short_Domain_Behavior"][url] = diagnose_url(url)

    with open("tests/production_behavior_diagnostic/diagnostic_results.json", "w") as f:
        json.dump(diagnostic_results, f, indent=4)
        
    print("Diagnostics completed. Results saved to diagnostic_results.json")

if __name__ == "__main__":
    main()
