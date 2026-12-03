import pandas as pd
import time
from pipeline_statique import URLStaticExtractor

def main():
    print("Loading datasets...")
    train_df = pd.read_csv("development_train.csv")
    test_df = pd.read_csv("final_test.csv")
    
    extractor = URLStaticExtractor()
    
    print("Extracting features for development_train V2...")
    start = time.time()
    train_features = extractor.transform(train_df['URL'].values)
    print(f"Done in {time.time() - start:.2f}s")
    
    print("Extracting features for final_test V2...")
    start = time.time()
    test_features = extractor.transform(test_df['URL'].values)
    print(f"Done in {time.time() - start:.2f}s")
    
    train_v2 = pd.concat([train_df[['URL']], train_features, train_df[['Label']]], axis=1)
    test_v2 = pd.concat([test_df[['URL']], test_features, test_df[['Label']]], axis=1)
    
    print("Saving v2 datasets...")
    train_v2.to_csv("development_train_features_v2.csv", index=False)
    test_v2.to_csv("final_test_features_v2.csv", index=False)
    print("V2 Extraction complete.")

if __name__ == "__main__":
    main()
