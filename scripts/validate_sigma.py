import glob
import os
import sys
import yaml

REQUIRED = ["id", "title", "status", "level", "logsource", "detection"]

errors = []
for path in glob.glob("rules/**/*.yml", recursive=True):
    with open(path) as f:
        data = yaml.safe_load(f)
    if not isinstance(data, dict):
        errors.append(f"{path}: not a mapping")
        continue
    for key in REQUIRED:
        if key not in data and key not in (data.get("metadata") or {}):
            errors.append(f"{path}: missing {key}")

if errors:
    for e in errors:
        print(e)
    sys.exit(1)
print("All sigma rules valid")
