import sys
import os

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))
from llm_explainer import sanitize_url_for_llm, _defense_in_depth_redact

def run_tests():
    test_cases = [
        # A) email and password query parameters
        ("https://example.com/login?email=user@chu.ma&password=Secret123", "https://example.com/login?email=[REDACTED]&password=[REDACTED]"),
        # B) token query parameter
        ("https://example.com/reset?token=ABCDEF123456789", "https://example.com/reset?token=[REDACTED]"),
        # C) oauth code query parameter
        ("https://example.com/callback?code=oauth-secret-code", "https://example.com/callback?code=[REDACTED]"),
        # D) userinfo embedded in URL
        ("https://user:password@example.com/login", "https://example.com/login"),
        # E) URL fragment with session token
        ("https://example.com/page#session_token=SECRET", "https://example.com/page#[REDACTED]"),
        # F) regular query parameters
        ("https://example.com/path?lang=fr&id=12345", "https://example.com/path?lang=[REDACTED]&id=[REDACTED]"),
        # G) base URL only
        ("https://example.com/", "https://example.com/"),
        # H) JWT in query parameter (handled by regex or query redact)
        ("https://example.com/path?jwt=eyJhbGciOiJIUzI1NiJ9.fake.signature", "https://example.com/path?jwt=[REDACTED]"),
    ]

    print("Running URL sanitization tests...")
    all_passed = True
    for original, expected in test_cases:
        sanitized = sanitize_url_for_llm(original)
        
        # Test exact match
        if sanitized != expected:
            print(f"FAIL: {original}")
            print(f"  Expected: {expected}")
            print(f"  Got:      {sanitized}")
            all_passed = False
        else:
            print(f"PASS: {original} -> {sanitized}")

    # Defense in depth regex test
    print("\nRunning defense in depth regex tests...")
    
    did_cases = [
        ("Some text with user@chu.ma email", "Some text with [REDACTED] email"),
        ("Token eyJhbGciOiJIUzI1NiJ9.fake.signature is here", "Token [REDACTED] is here"),
        ("Bearer 1234567890abcdef1234567890abcdef123", "Bearer [REDACTED]"), # long hex string
    ]
    
    for original, expected in did_cases:
        sanitized = _defense_in_depth_redact(original)
        if sanitized != expected:
            print(f"FAIL: {original}")
            print(f"  Expected: {expected}")
            print(f"  Got:      {sanitized}")
            all_passed = False
        else:
            print(f"PASS: {original} -> {sanitized}")

    if all_passed:
        print("\nALL TESTS PASSED")
    else:
        print("\nSOME TESTS FAILED")
        sys.exit(1)

if __name__ == '__main__':
    run_tests()
