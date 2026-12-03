import os
import json
import hashlib
import numpy as np
import scipy.sparse
import joblib

from .feature_extraction import URLFeatureExtractorV3
from .url_transformations import transform_b4

class PhishGuardPredictor:
    def __init__(self, artifacts_dir=None):
        if artifacts_dir is None:
            artifacts_dir = os.path.join(os.path.dirname(os.path.dirname(__file__)), 'artifacts')
            
        self.artifacts_dir = artifacts_dir
        self.manifest_path = os.path.join(artifacts_dir, 'phishguard_c2_final_manifest.json')
        self.joblib_path = os.path.join(artifacts_dir, 'phishguard_c2_final.joblib')
        self.schema_path = os.path.join(artifacts_dir, 'feature_schema.json')
        self.metadata_path = os.path.join(artifacts_dir, 'training_metadata.json')
        
        if not self.verify_artifact_integrity():
            raise RuntimeError("CRITICAL: Artifact integrity verification failed. Safely halting initialization.")
            
        try:
            self.artifact = joblib.load(self.joblib_path)
            self.scaler = self.artifact['scaler']
            self.tfidf = self.artifact['tfidf_vectorizer']
            self.classifier = self.artifact['classifier']
            self.threshold = self.artifact['threshold']
            self.feature_schema = self.artifact['numerical_feature_schema']
            self.model_version = self.artifact['artifact_version']
        except Exception as e:
            raise RuntimeError(f"CRITICAL: Failed to load artifact: {str(e)}")
            
        self.extractor = URLFeatureExtractorV3()
        
    def _sha256_file(self, filepath):
        if not os.path.exists(filepath): return None
        h = hashlib.sha256()
        with open(filepath, 'rb') as f:
            for chunk in iter(lambda: f.read(4096), b""): h.update(chunk)
        return h.hexdigest()
        
    def verify_artifact_integrity(self):
        if not os.path.exists(self.manifest_path):
            return False
            
        with open(self.manifest_path, 'r') as f:
            manifest = json.load(f)
            
        if self._sha256_file(self.joblib_path) != manifest.get('model_sha256'): return False
        if self._sha256_file(self.schema_path) != manifest.get('feature_schema_sha256'): return False
        if self._sha256_file(self.metadata_path) != manifest.get('training_metadata_sha256'): return False
        return True
        
    def predict_url(self, url):
        if url is None:
            return {"error": "INVALID_INPUT: URL cannot be None.", "status": "failed"}
        if not isinstance(url, str):
            return {"error": "INVALID_INPUT: URL must be a string.", "status": "failed"}
            
        url = url.strip()
        if url == "":
            return {"error": "INVALID_INPUT: URL cannot be empty.", "status": "failed"}
        if len(url) > 10000:
            return {"error": "INVALID_INPUT: URL exceeds maximum length (10000).", "status": "failed"}
            
        try:
            df_feat = self.extractor.transform([url])
            x_num = df_feat.values.astype(np.float32)
            b4 = transform_b4(url)
            
            x_num_scaled = self.scaler.transform(x_num)
            x_tfidf = self.tfidf.transform([b4])
            
            x_c2 = scipy.sparse.hstack([scipy.sparse.csr_matrix(x_num_scaled), x_tfidf], format='csr')
            
            prob = float(self.classifier.predict_proba(x_c2)[0, 1])
            pred_str = "BAD" if prob >= self.threshold else "SAFE"
            
            return {
                "url": url,
                "probability_bad": prob,
                "prediction": pred_str,
                "threshold": self.threshold,
                "model_version": self.model_version,
                "status": "success"
            }
        except Exception as e:
            return {"error": f"INTERNAL_ERROR: Inference failed {str(e)}", "status": "failed"}
