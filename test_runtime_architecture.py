import unittest
from security.url_validation import is_safe_url_for_runtime
from config.runtime_config import is_uncertain, ML_THRESHOLD, UNCERTAINTY_MARGIN
from runtime.dns_verifier import verify_dns
from runtime.rdap_verifier import verify_rdap
from runtime.fusion import aggregate_evidence
from runtime.evidence import ModelEvidence, RuntimeEvidence

class TestTwoStageArchitecture(unittest.TestCase):

    def test_security_validation(self):
        # Must Reject SSRF/Internal IPs
        self.assertFalse(is_safe_url_for_runtime("http://localhost"))
        self.assertFalse(is_safe_url_for_runtime("http://127.0.0.1/admin"))
        self.assertFalse(is_safe_url_for_runtime("http://0.0.0.0"))
        self.assertFalse(is_safe_url_for_runtime("http://[::1]"))
        self.assertFalse(is_safe_url_for_runtime("http://10.0.0.5/api"))
        self.assertFalse(is_safe_url_for_runtime("http://172.16.0.5"))
        self.assertFalse(is_safe_url_for_runtime("https://192.168.1.1"))
        self.assertFalse(is_safe_url_for_runtime("http://169.254.169.254/latest/meta-data/"))
        
        # Must Accept Valid URLs
        self.assertTrue(is_safe_url_for_runtime("https://google.com"))
        self.assertTrue(is_safe_url_for_runtime("http://example.org/path?q=1"))
        self.assertTrue(is_safe_url_for_runtime("example.com")) # Implicit http wrapper

    def test_routing_logic(self):
        # Threshold is 0.36, Margin is 0.15 => Uncertainty Zone: 0.21 to 0.51
        self.assertFalse(is_uncertain(0.10)) # HIGH_CONFIDENCE SAFE
        self.assertFalse(is_uncertain(0.20)) # HIGH_CONFIDENCE SAFE
        self.assertTrue(is_uncertain(0.21))  # UNCERTAIN SAFE-SIDE
        self.assertTrue(is_uncertain(0.35))  # UNCERTAIN SAFE-SIDE
        self.assertTrue(is_uncertain(0.36))  # UNCERTAIN PHISHING-SIDE
        self.assertTrue(is_uncertain(0.40))  # UNCERTAIN PHISHING-SIDE
        self.assertTrue(is_uncertain(0.51))  # UNCERTAIN PHISHING-SIDE
        self.assertFalse(is_uncertain(0.52)) # HIGH_CONFIDENCE PHISHING
        self.assertFalse(is_uncertain(0.90)) # HIGH_CONFIDENCE PHISHING

    def test_dns_verification(self):
        # Valid
        ev = verify_dns("https://google.com")
        self.assertEqual(ev.status, "SUCCESS")
        self.assertTrue(ev.resolved)
        
        # Nonexistent
        ev = verify_dns("https://thisdomainwillneverexist12345999.com")
        self.assertEqual(ev.status, "NXDOMAIN")
        self.assertFalse(ev.resolved)
        
        # Malformed
        ev = verify_dns("http://")
        self.assertEqual(ev.status, "MALFORMED_DOMAIN")

    def test_rdap_verification(self):
        # Valid (Google is old)
        ev = verify_rdap("https://google.com")
        self.assertIn(ev.status, ["SUCCESS", "SUCCESS_NO_AGE", "RATE_LIMITED"])
        
        # Nonexistent
        ev = verify_rdap("https://thisdomainwillneverexist12345999.com")
        self.assertIn(ev.status, ["NOT_FOUND", "RATE_LIMITED", "ERROR"])

    def test_fusion_and_failure_tolerance(self):
        # Test that evidence aggregation correctly ignores failed runtime stages and defaults to ML prediction
        model_ev = ModelEvidence(probability=0.40, prediction="PHISHING", active_features=[])
        runtime_ev = RuntimeEvidence(status="COMPLETED") # DNS/RDAP failed/empty
        
        final_dec = aggregate_evidence(model_ev, runtime_ev, 1.5)
        self.assertEqual(final_dec.ml_prediction, "PHISHING")
        self.assertEqual(final_dec.final_decision, "PHISHING") # Must not override
        self.assertEqual(final_dec.decision_source, "STAGE_1_ML")
        self.assertEqual(final_dec.confidence_state, "UNCERTAIN")

if __name__ == "__main__":
    unittest.main()
