import sys
import os
import json
from datetime import datetime, timezone, timedelta

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))
from audit_retention import purge_expired_audit_logs

def test_audit_purge():
    test_file = "test_phishguard_audit.jsonl"
    os.environ["AUDIT_RETENTION_DAYS"] = "90"
    
    now = datetime.now(timezone.utc)
    
    # Generate test cases
    cases = [
        {"desc": "120 days", "ts": (now - timedelta(days=120)).isoformat(), "expected": "REMOVE", "malformed": False, "missing_ts": False, "invalid_ts": False},
        {"desc": "91 days", "ts": (now - timedelta(days=91, minutes=1)).isoformat(), "expected": "REMOVE", "malformed": False, "missing_ts": False, "invalid_ts": False},
        {"desc": "89 days", "ts": (now - timedelta(days=89)).isoformat(), "expected": "KEEP", "malformed": False, "missing_ts": False, "invalid_ts": False},
        {"desc": "30 days", "ts": (now - timedelta(days=30)).isoformat(), "expected": "KEEP", "malformed": False, "missing_ts": False, "invalid_ts": False},
        {"desc": "today", "ts": now.isoformat(), "expected": "KEEP", "malformed": False, "missing_ts": False, "invalid_ts": False},
        {"desc": "malformed JSON", "expected": "KEEP", "malformed": True, "missing_ts": False, "invalid_ts": False},
        {"desc": "missing timestamp", "expected": "KEEP", "malformed": False, "missing_ts": True, "invalid_ts": False},
        {"desc": "invalid timestamp", "ts": "invalid-time", "expected": "KEEP", "malformed": False, "missing_ts": False, "invalid_ts": True},
    ]
    
    with open(test_file, "w", encoding="utf-8") as f:
        for c in cases:
            if c["malformed"]:
                f.write('{"timestamp": "2023-01-01", "event": "broken\n')
            else:
                event = {"event": c["desc"]}
                if not c["missing_ts"]:
                    event["timestamp"] = c.get("ts")
                f.write(json.dumps(event) + "\n")
                
    # Run dry run first
    stats = purge_expired_audit_logs(dry_run=True, log_file_path=test_file)
    print("\n--- DRY RUN STATS ---")
    print(json.dumps(stats, indent=2))
    
    # Verify exact PASS/FAIL results
    print("\n--- ACTUAL PURGE TEST ---")
    purge_expired_audit_logs(dry_run=False, log_file_path=test_file)
    
    with open(test_file, "r", encoding="utf-8") as f:
        lines = f.readlines()
        
    kept_descriptions = []
    for line in lines:
        if "broken" in line:
            kept_descriptions.append("malformed JSON")
        else:
            try:
                event = json.loads(line)
                kept_descriptions.append(event.get("event", "unknown"))
            except Exception:
                pass
                
    all_passed = True
    for c in cases:
        desc = c["desc"]
        expected = c["expected"]
        is_kept = desc in kept_descriptions
        
        status = "FAIL"
        if (expected == "KEEP" and is_kept) or (expected == "REMOVE" and not is_kept):
            status = "PASS"
        else:
            all_passed = False
            
        print(f"[{status}] {desc} -> {expected}")
        
    if os.path.exists(test_file):
        os.remove(test_file)
        
    print(f"\nOverall Temporary-File Test: {'PASS' if all_passed else 'FAIL'}")

if __name__ == "__main__":
    test_audit_purge()
