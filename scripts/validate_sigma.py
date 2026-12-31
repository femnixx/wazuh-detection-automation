import glob
import sys
import uuid
import yaml

ALLOWED_LEVELS = {"informational", "low", "medium", "high", "critical"}
REQUIRED_TOP_KEYS = {"id", "status", "level", "metadata", "tags", "logsource", "detection"}

def strip_trailing_whitespace(path: str) -> bool:
    """Remove trailing whitespace from every line in path. Returns True if changed."""
    try:
        with open(path, "r", encoding="utf-8") as f:
            lines = f.readlines()
    except OSError:
        return False
    cleaned = []
    for line in lines:
        if line.endswith("\n"):
            cleaned.append(line[:-1].rstrip(" \t") + "\n")
        else:
            cleaned.append(line.rstrip(" \t"))
    if cleaned == lines:
        return False
    with open(path, "w", encoding="utf-8") as f:
        f.writelines(cleaned)
    return True


def validate_file(path: str) -> list[str]:
    errors = []
    if strip_trailing_whitespace(path):
        errors.append(f"Trailing whitespace removed")
    try:
        with open(path, "r", encoding="utf-8") as f:
            doc = yaml.safe_load(f)
    except Exception as exc:
        return [f"YAML parse error: {exc}"]

    if not isinstance(doc, dict):
        return ["File does not parse into a valid YAML dictionary."]

    missing = REQUIRED_TOP_KEYS - set(doc.keys())
    if missing:
        errors.append(f"Missing required top-level keys: {sorted(missing)}")

    # Validate UUID
    rule_id = str(doc.get("id", ""))
    try:
        uuid.UUID(rule_id)
    except ValueError:
        errors.append(f"Invalid UUID in 'id': '{rule_id}'")

    # Validate severity level
    level = str(doc.get("level", "")).lower()
    if level not in ALLOWED_LEVELS:
        errors.append(f"Invalid level '{level}'. Must be one of {sorted(ALLOWED_LEVELS)}")

    # Validate Wazuh 5.0 metadata wrapper
    metadata = doc.get("metadata")
    if not isinstance(metadata, dict) or not metadata.get("title"):
        errors.append("Missing 'metadata.title' required for Wazuh 5.0 rules.")

    # Validate logsource & detection
    logsource = doc.get("logsource")
    if not isinstance(logsource, dict) or not logsource.get("product"):
        errors.append("Missing 'logsource.product'.")

    detection = doc.get("detection")
    if not isinstance(detection, dict) or "condition" not in detection:
        errors.append("Missing 'detection.condition'.")

    return errors

def main() -> int:
    rule_files = sorted(glob.glob("rules/**/*.yml", recursive=True) + glob.glob("rules/**/*.yaml", recursive=True))
    if not rule_files:
        print("No Sigma rule files found under rules/.")
        return 1

    failed = False
    for path in rule_files:
        errs = validate_file(path)
        if errs:
            failed = True
            print(f"[FAIL] {path}")
            for err in errs:
                print(f"   - {err}")
        else:
            print(f"[PASS] {path}")

    return 1 if failed else 0

if __name__ == "__main__":
    sys.exit(main())
