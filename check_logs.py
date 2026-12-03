import json
from datetime import datetime

malformed_lines = 0
missing_timestamp = 0
invalid_timestamp = 0
total_lines = 0

with open("phishguard_audit.jsonl", "r", encoding="utf-8") as f:
    for line in f:
        line = line.strip()
        if not line:
            continue
        total_lines += 1
        try:
            event = json.loads(line)
            if "timestamp" not in event:
                missing_timestamp += 1
            else:
                try:
                    ts = datetime.fromisoformat(event["timestamp"])
                except ValueError:
                    invalid_timestamp += 1
        except json.JSONDecodeError:
            malformed_lines += 1

print(f"Total lines: {total_lines}")
print(f"Malformed JSON lines: {malformed_lines}")
print(f"Missing timestamp: {missing_timestamp}")
print(f"Invalid timestamp format: {invalid_timestamp}")
