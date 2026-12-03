import os
import shutil
import tempfile
import pytest
from phishguard_inference.inference.predictor import PhishGuardPredictor

def test_artifact_corruption_integrity():
    # 1. Create a temporary copy of the artifact set
    original_artifacts = "phishguard_inference/artifacts"
    temp_dir = tempfile.mkdtemp()
    temp_artifacts = os.path.join(temp_dir, "artifacts")
    shutil.copytree(original_artifacts, temp_artifacts)
    
    # 2. Corrupt ONLY the temporary copy
    joblib_path = os.path.join(temp_artifacts, "phishguard_c2_final.joblib")
    with open(joblib_path, "ab") as f:
        f.write(b"CORRUPTED_DATA_INJECTION")
        
    # 3. Instantiate the predictor against the corrupted temporary artifact
    # 4. Verify integrity validation fails (RuntimeError or Exception)
    with pytest.raises(Exception) as exc_info:
        # Override the artifact directory for this instance
        predictor = PhishGuardPredictor(artifacts_dir=temp_artifacts)
        
    assert "Integrity validation failed" in str(exc_info.value) or "hash mismatch" in str(exc_info.value).lower() or "integrity" in str(exc_info.value).lower()
    
    # Clean up
    shutil.rmtree(temp_dir)
