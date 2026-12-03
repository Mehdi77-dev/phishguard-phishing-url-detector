import os
import json
from unittest.mock import patch, MagicMock

import sys
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from api import read_audit_logs, get_history_me

# Mock dependencies
class MockUser:
    def __init__(self, user_id):
        self.id = user_id

def test_audit_reader():
    TEST_FILE = "test_audit_temp.jsonl"
    
    # Clean up any existing
    if os.path.exists(TEST_FILE):
        os.remove(TEST_FILE)

    def write_file(content):
        with open(TEST_FILE, "w", encoding="utf-8") as f:
            f.write(content)

    print("Running Tests...")

    try:
        # Patch the file path in api module
        with patch('api.os.path.exists', side_effect=lambda p: True if p == "phishguard_audit.jsonl" else os.path.exists(p)):
            with patch('api.open', side_effect=lambda p, *args, **kwargs: open(TEST_FILE, *args, **kwargs) if p == "phishguard_audit.jsonl" else open(p, *args, **kwargs)):
                
                # Test 1: all-valid
                write_file('{"id": 1, "actor": {"id": 1, "authenticated": true}}\n{"id": 2, "actor": {"id": 2, "authenticated": true}}\n')
                logs = read_audit_logs()
                assert len(logs) == 2
                print("Test 1 Passed: all-valid JSONL")

                # Test 2: one malformed between valid
                write_file('{"id": 1, "actor": {"id": 1, "authenticated": true}}\nBAD_LINE\n{"id": 2, "actor": {"id": 2, "authenticated": true}}\n')
                logs = read_audit_logs()
                assert len(logs) == 2
                print("Test 2 Passed: one malformed skipped")

                # Test 3: empty line
                write_file('{"id": 1}\n\n{"id": 2}\n')
                logs = read_audit_logs()
                assert len(logs) == 2
                print("Test 3 Passed: empty line ignored")

                # Test 4: malformed final/truncated
                write_file('{"id": 1}\n{"id": 2, "actor":')
                logs = read_audit_logs()
                assert len(logs) == 1
                print("Test 4 Passed: truncated line skipped")

                # Test 5: My History filtering
                write_file('{"id": 1, "actor": {"id": 1, "authenticated": true}}\n{"id": 2, "actor": {"id": 2, "authenticated": true}}\n{"id": 3, "actor": {"id": 1, "authenticated": true}}\n')
                user1 = MockUser(1)
                user2 = MockUser(2)
                
                history_u1 = get_history_me(current_user=user1)
                assert len(history_u1) == 2
                assert history_u1[0]["id"] == 3 # Reversed
                assert history_u1[1]["id"] == 1
                
                history_u2 = get_history_me(current_user=user2)
                assert len(history_u2) == 1
                assert history_u2[0]["id"] == 2
                
                print("Test 5 Passed: My History filtering")
                print("ALL TESTS PASSED")

    finally:
        if os.path.exists(TEST_FILE):
            os.remove(TEST_FILE)

if __name__ == "__main__":
    test_audit_reader()
