import pandas as pd
import json
import urllib.parse
import re

def has_path(url):
    try:
        url_str = str(url)
        # Add http:// if missing just for parsing safely
        if not url_str.startswith(('http://', 'https://')):
            url_str = 'http://' + url_str
        parsed = urllib.parse.urlparse(url_str)
        # If path is just "/" or empty, it's a bare domain
        path = parsed.path.strip("/")
        return len(path) > 0 or len(parsed.query) > 0 or len(parsed.fragment) > 0
    except Exception:
        return True # Default to True if error, to be safe

def analyze_dataset(file_path):
    df = pd.read_csv(file_path)
    
    # Analyze bare domains vs domains with paths
    df['has_path'] = df['URL'].apply(has_path)
    
    # Label distribution
    df['is_phishing'] = df['Label'].apply(lambda x: str(x).lower() == 'bad')
    
    total = len(df)
    bare_domains = df[df['has_path'] == False]
    path_urls = df[df['has_path'] == True]
    
    bare_phishing = bare_domains['is_phishing'].sum()
    bare_safe = len(bare_domains) - bare_phishing
    
    path_phishing = path_urls['is_phishing'].sum()
    path_safe = len(path_urls) - path_phishing
    
    results = {
        "dataset": file_path,
        "total_urls": total,
        "bare_domains_count": int(len(bare_domains)),
        "path_urls_count": int(len(path_urls)),
        "bare_domains": {
            "phishing_count": int(bare_phishing),
            "safe_count": int(bare_safe),
            "phishing_percentage": float(bare_phishing / len(bare_domains)) if len(bare_domains) > 0 else 0
        },
        "path_urls": {
            "phishing_count": int(path_phishing),
            "safe_count": int(path_safe),
            "phishing_percentage": float(path_phishing / len(path_urls)) if len(path_urls) > 0 else 0
        }
    }
    return results

def main():
    dev_results = analyze_dataset("development_train.csv")
    test_results = analyze_dataset("final_test.csv")
    
    with open("tests/phase4_1_d_architecture_audit/dataset_analysis.json", "w") as f:
        json.dump({"development_train": dev_results, "final_test": test_results}, f, indent=4)
        
    print("Dataset analysis complete.")

if __name__ == "__main__":
    main()
