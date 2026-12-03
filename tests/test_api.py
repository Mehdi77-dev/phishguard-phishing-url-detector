
import pytest
from fastapi.testclient import TestClient
import json
import os
import sys
import numpy as np
sys.path.insert(0, os.path.abspath('.'))
from api import app
from phishguard_inference.inference.predictor import PhishGuardPredictor

# Need to set up TestClient inside lifespan context
@pytest.fixture
def client():
    with TestClient(app) as c:
        yield c

with open("tests/fixtures_regression.json") as f:
    fixtures = json.load(f)

def test_availability(client):
    res = client.get("/docs")
    assert res.status_code == 200

def test_valid_request(client):
    for url in fixtures["valid"]:
        res = client.post("/api/analyze", json={"url": url})
        assert res.status_code == 200
        data = res.json()
        assert "threat_level" in data
        assert "malware_probability" in data
        assert isinstance(data["malware_probability"], float)
        assert 0.0 <= data["malware_probability"] <= 1.0
        assert "top_features" in data
        assert data["top_features"] == []
        
def test_direct_c2_vs_api_consistency(client):
    predictor = PhishGuardPredictor()
    for url in fixtures["valid"] + fixtures["suspicious"]:
        direct_res = predictor.predict_url(url)
        direct_prob = direct_res["probability_bad"]
        
        api_res = client.post("/api/analyze", json={"url": url})
        api_prob = api_res.json()["malware_probability"]
        
        assert np.isclose(direct_prob, api_prob, atol=1e-7)

def test_invalid_input(client):
    for url in fixtures["malformed"] + fixtures["empty"]:
        res = client.post("/api/analyze", json={"url": url})
        assert res.status_code == 400
        data = res.json()
        assert "detail" in data
        assert "INVALID_INPUT" in data["detail"]
        
def test_no_legacy_fallback():
    import sys
    assert 'ml.stage1_predictor' not in sys.modules, "Stage1Predictor must NOT be loaded"
