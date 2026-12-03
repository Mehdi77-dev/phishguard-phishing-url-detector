import pandas as pd
import json
import time
from pipeline_statique import URLStaticExtractor

print("Loading development_train.csv...")
train_df = pd.read_csv("development_train.csv")
print(f"Loaded {len(train_df)} rows.")

print("Loading final_test.csv...")
test_df = pd.read_csv("final_test.csv")
print(f"Loaded {len(test_df)} rows.")

extractor = URLStaticExtractor()

print("Extracting features for development_train...")
start = time.time()
# The extractor expects an iterable of URLs and returns a DataFrame
train_features = extractor.transform(train_df['URL'].values)
print(f"Done in {time.time() - start:.2f}s")

print("Extracting features for final_test...")
start = time.time()
test_features = extractor.transform(test_df['URL'].values)
print(f"Done in {time.time() - start:.2f}s")

# Combine URL, features, Label
train_final = pd.concat([train_df[['URL']], train_features, train_df[['Label']]], axis=1)
test_final = pd.concat([test_df[['URL']], test_features, test_df[['Label']]], axis=1)

print("Saving extracted datasets...")
train_final.to_csv("development_train_features.csv", index=False)
test_final.to_csv("final_test_features.csv", index=False)
print("Saved development_train_features.csv and final_test_features.csv")

# Data Quality Audit
results = {
    'dev_rows': len(train_final),
    'test_rows': len(test_final),
    'num_features': len(train_features.columns),
    'feature_order': list(train_features.columns),
    'dev_missing': train_features.isnull().sum().to_dict(),
    'test_missing': test_features.isnull().sum().to_dict(),
    'dev_min': train_features.min().to_dict(),
    'dev_max': train_features.max().to_dict(),
    'dev_unique': train_features.nunique().to_dict(),
    'dev_dtypes': {c: str(d) for c, d in train_features.dtypes.items()},
    'test_dtypes': {c: str(d) for c, d in test_features.dtypes.items()}
}

class NpEncoder(json.JSONEncoder):
    def default(self, obj):
        import numpy as np
        if isinstance(obj, np.integer): return int(obj)
        if isinstance(obj, np.floating): return float(obj)
        if isinstance(obj, np.ndarray): return obj.tolist()
        return super(NpEncoder, self).default(obj)

print("Writing audit stats to file...")
with open("extraction_audit.json", "w") as f:
    json.dump(results, f, indent=2, cls=NpEncoder)

print("Extraction script completed.")
