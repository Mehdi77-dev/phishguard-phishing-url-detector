import pandas as pd
import numpy as np
import json
from pipeline_statique import URLStaticExtractor

def main():
    results = {}
    
    print("Loading datasets...")
    dev_raw = pd.read_csv("development_train.csv")
    test_raw = pd.read_csv("final_test.csv")
    
    dev_v1 = pd.read_csv("development_train_features.csv")
    dev_v2 = pd.read_csv("development_train_features_v2.csv")
    test_v2 = pd.read_csv("final_test_features_v2.csv")
    
    # A. Row counts
    results['row_counts'] = {
        'dev_raw': len(dev_raw),
        'dev_v2': len(dev_v2),
        'test_raw': len(test_raw),
        'test_v2': len(test_v2)
    }
    
    # B & C. Preservation
    results['preservation'] = {
        'dev_url_match': bool((dev_raw['URL'] == dev_v2['URL']).all()),
        'dev_label_match': bool((dev_raw['Label'] == dev_v2['Label']).all()),
        'test_url_match': bool((test_raw['URL'] == test_v2['URL']).all()),
        'test_label_match': bool((test_raw['Label'] == test_v2['Label']).all())
    }
    
    features = ['url_length', 'has_at_symbol', 'having_IP_Address', 'Shortining_Service', 'Prefix_Suffix', 'is_https', 'Entropy_Score', 'Sub_Domains', 'Suspicious_Words']
    discrete = ['has_at_symbol', 'having_IP_Address', 'Shortining_Service', 'Prefix_Suffix', 'is_https', 'Sub_Domains', 'Suspicious_Words']
    continuous = ['url_length', 'Entropy_Score']
    
    # D & E. Missing values and Infinity
    results['dev_nans'] = dev_v2[features].isnull().sum().to_dict()
    results['dev_infs'] = np.isinf(dev_v2[continuous]).sum().to_dict()
    results['test_nans'] = test_v2[features].isnull().sum().to_dict()
    results['test_infs'] = np.isinf(test_v2[continuous]).sum().to_dict()
    
    # F. Discrete distributions
    dist = {}
    for col in discrete:
        dist[col] = dev_v2[col].value_counts().to_dict()
    results['discrete_dist'] = dist
    
    # G. Continuous features
    cont = {}
    for col in continuous:
        cont[col] = {
            'min': float(dev_v2[col].min()),
            'max': float(dev_v2[col].max()),
            'mean': float(dev_v2[col].mean()),
            'median': float(dev_v2[col].median()),
            'std': float(dev_v2[col].std())
        }
    results['continuous_dist'] = cont
    
    # STEP 7. Before/After Parsing Impact
    impact = {}
    structural_features = ['having_IP_Address', 'Shortining_Service', 'Prefix_Suffix', 'is_https', 'Sub_Domains']
    for col in structural_features:
        changed = (dev_v1[col] != dev_v2[col]).sum()
        impact[col] = {
            'old_dist': dev_v1[col].value_counts().to_dict(),
            'new_dist': dev_v2[col].value_counts().to_dict(),
            'changed_count': int(changed),
            'changed_pct': float(changed / len(dev_v2) * 100)
        }
    results['parsing_impact'] = impact
    
    # STEP 8. Semantic validation
    examples = [
        "google.com",
        "https://google.com",
        "http://example.com",
        "sub.domain.example.com",
        "192.168.1.1",
        "http://192.168.1.1",
        "bit.ly/test",
        "notbit.ly.evil.com",
        "example-site.com"
    ]
    ext = URLStaticExtractor()
    ex_df = ext.transform(examples)
    ex_df['URL'] = examples
    results['semantic_examples'] = ex_df.to_dict('records')
    
    # STEP 9. Conflicting Label
    conflicting = dev_raw[dev_raw['URL'] == 'tommyhumphreys.com/']
    results['conflicting_url'] = {
        'count': len(conflicting),
        'labels': conflicting['Label'].tolist(),
        'good_count': int((conflicting['Label'] == 'good').sum()),
        'bad_count': int((conflicting['Label'] == 'bad').sum())
    }
    
    class NpEncoder(json.JSONEncoder):
        def default(self, obj):
            if isinstance(obj, np.integer): return int(obj)
            if isinstance(obj, np.floating): return float(obj)
            if isinstance(obj, np.ndarray): return obj.tolist()
            if pd.isna(obj): return None
            return super(NpEncoder, self).default(obj)
            
    with open("audit_v2_results.json", "w") as f:
        json.dump(results, f, indent=2, cls=NpEncoder)

if __name__ == "__main__":
    main()
