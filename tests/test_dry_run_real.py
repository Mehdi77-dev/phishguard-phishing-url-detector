import sys
import os
import json

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))
from audit_retention import purge_expired_audit_logs

def dry_run_real():
    print("--- REAL AUDIT FILE DRY-RUN ---")
    stats = purge_expired_audit_logs(dry_run=True, log_file_path="phishguard_audit.jsonl")
    
    print("\nDRY-RUN RESULTS:")
    print(f"Retention Period: {stats['retention_days']} days")
    print(f"Exact Cutoff Timestamp: {stats['cutoff_timestamp']}")
    print(f"Total Physical Lines: {stats['total_lines']}")
    print(f"Valid Dated Records: {stats['valid_dated_records']}")
    print(f"Records that WOULD be removed: {stats['would_be_removed']}")
    print(f"Records that WOULD be retained: {stats['would_be_retained']}")
    print(f"Malformed Records: {stats['malformed_records']}")
    print(f"Missing Timestamp Records: {stats['missing_timestamp_records']}")
    print(f"Invalid Timestamp Records: {stats['invalid_timestamp_records']}")
    
if __name__ == "__main__":
    dry_run_real()
