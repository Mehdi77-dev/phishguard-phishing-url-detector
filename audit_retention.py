import os
import json
import shutil
from datetime import datetime, timezone, timedelta

def get_audit_retention_days() -> int:
    """
    Returns the configured audit retention period in days.
    Defaults to 90 if missing, invalid, or <= 0.
    """
    val = os.getenv("AUDIT_RETENTION_DAYS", "90")
    try:
        days = int(val)
        if days <= 0:
            return 90
        return days
    except ValueError:
        return 90

def purge_expired_audit_logs(dry_run=False, log_file_path="phishguard_audit.jsonl"):
    """
    Purges expired audit logs. If dry_run is True, returns statistics without modifying the file.
    """
    retention_days = get_audit_retention_days()
    cutoff_time = datetime.now(timezone.utc) - timedelta(days=retention_days)
    
    stats = {
        "retention_days": retention_days,
        "cutoff_timestamp": cutoff_time.isoformat(),
        "total_lines": 0,
        "valid_dated_records": 0,
        "would_be_removed": 0,
        "would_be_retained": 0,
        "malformed_records": 0,
        "missing_timestamp_records": 0,
        "invalid_timestamp_records": 0
    }
    
    if not os.path.exists(log_file_path):
        return stats
        
    temp_file_path = log_file_path + ".tmp"
    backup_file_path = "phishguard_audit.backup.jsonl"
    
    # Check if backup needs to be created (only for the main file, on real run)
    if not dry_run and log_file_path == "phishguard_audit.jsonl" and not os.path.exists(backup_file_path):
        try:
            shutil.copy2(log_file_path, backup_file_path)
        except Exception as e:
            print(f"Failed to create backup: {e}")
            
    lines_to_keep = []
    
    try:
        with open(log_file_path, "r", encoding="utf-8") as f:
            for line in f:
                stripped = line.strip()
                if not stripped:
                    continue
                
                stats["total_lines"] += 1
                
                try:
                    event = json.loads(stripped)
                    if "timestamp" not in event:
                        stats["missing_timestamp_records"] += 1
                        stats["would_be_retained"] += 1
                        lines_to_keep.append(line)
                        continue
                        
                    try:
                        ts = datetime.fromisoformat(event["timestamp"])
                        stats["valid_dated_records"] += 1
                        
                        if ts < cutoff_time:
                            stats["would_be_removed"] += 1
                            # Exclude from lines_to_keep
                        else:
                            stats["would_be_retained"] += 1
                            lines_to_keep.append(line)
                            
                    except ValueError:
                        stats["invalid_timestamp_records"] += 1
                        stats["would_be_retained"] += 1
                        lines_to_keep.append(line)
                        
                except json.JSONDecodeError:
                    stats["malformed_records"] += 1
                    stats["would_be_retained"] += 1
                    lines_to_keep.append(line)
                    
        if not dry_run:
            with open(temp_file_path, "w", encoding="utf-8") as temp_f:
                for line in lines_to_keep:
                    temp_f.write(line)
                temp_f.flush()
                os.fsync(temp_f.fileno())
                
            os.replace(temp_file_path, log_file_path)
            
    except Exception as e:
        print(f"Error during audit log purge: {e}")
        # Ensure temp file is cleaned up if it was created
        if not dry_run and os.path.exists(temp_file_path):
            try:
                os.remove(temp_file_path)
            except Exception:
                pass
                
    return stats
