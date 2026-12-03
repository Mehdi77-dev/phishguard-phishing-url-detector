import joblib
import pandas as pd
from pipeline_v3 import URLFeatureExtractorV3
import os

class Stage1Predictor:
    def __init__(self):
        model_path = r'C:\Users\Mahdi\.gemini\antigravity-ide\brain\8ac0ec28-a5ee-485a-ba3a-de90fce71d57\artifacts\phase3\production\07_et_v3.joblib'
        self.clf = joblib.load(model_path)
        self.extractor = URLFeatureExtractorV3()
        self.phishing_index = list(self.clf.classes_).index(1) if 1 in self.clf.classes_ else 1
        
    def predict(self, url: str):
        features_df = self.extractor.transform([url])
        X = features_df.values
        
        probabilities = self.clf.predict_proba(X)[0]
        prob = float(probabilities[self.phishing_index])
        
        feature_names = list(features_df.columns)
        active_features = [f for i, f in enumerate(feature_names) if features_df.iloc[0, i] == 1]
        
        return prob, active_features
