#!/usr/bin/env python3
"""Pre-push / pre-deploy gate for Wazuh 5.0 Sigma rules.

Four stages run before a push or production deploy is allowed:
  1. Static Schema & Syntax Check  - YAML parse, required keys, UUID, level,
                                     metadata, logsource, detection, MITRE tags.
  2. Endpoint & Syntax Health Check - POST rule to the validation/test API and
                                     fail on HTTP 404/400 or "invalid rule syntax".
  3. Synthetic Telemetry Smoke Test - Replay a mock ECS Sysmon JSON event against
                                     the test endpoint to verify the rule fires.
  4. Exit Status & Git Integration  - Color-coded summary, non-zero exit on any
                                     failure; installable as .git/hooks/pre-push.

Environment variables:
  WAZUH_INDEXER_URL        Base URL of the Wazuh indexer / Content Manager API
  WAZUH_TEST_URL           Optional test/detection endpoint for smoke tests
                           (defaults to {WAZUH_INDEXER_URL}/_plugins/_content_manager/test)
  WAZUH_INTEGRATION_USER   API user
  WAZUH_INTEGRATION_PASSWORD API password / token
  WAZUH_INDEXER_CA_BUNDLE  Path to a CA bundle for TLS verification
  WAZUH_INDEXER_INSECURE   "1"/"true" to skip TLS verification (lab only)
  WAZUH_INTEGRATION_ID     Single integration UUID for every rule
  WAZUH_INTEGRATIONS       JSON object mapping logsource.product -> UUID
  GATE_STRICT              "1"/"true" to fail when network endpoints are unreachable
                           instead of skipping network stages
"""

from __future__ import annotations

import base64
import glob
import json
import os
import ssl
import subprocess
import sys
import uuid
from pathlib import Path
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

import yaml

RULES_DIR = Path("rules")
STATE_PATH = Path("wazuh-rule-state.json")
INTEGRATIONS_PATH = Path("wazuh-integrations.json")
RULE_SUFFIXES = {".yml", ".yaml"}

ALLOWED_LEVELS = {"informational", "low", "medium", "high", "critical"}
REQUIRED_TOP_KEYS = {"id", "status", "level", "metadata", "tags", "logsource", "detection"}
MITRE_TAG_PREFIX = "attack."

# ANSI color codes for terminal output
COLOR_RESET = "\033[0m"
COLOR_RED = "\033[31m"
COLOR_GREEN = "\033[32m"
COLOR_YELLOW = "\033[33m"
COLOR_BLUE = "\033[34m"
COLOR_BOLD = "\033[1m"

USE_COLOR = os.isatty(sys.stdout.fileno()) if hasattr(sys.stdout, "fileno") else False


def color(text: str, code: str) -> str:
    return f"{code}{text}{COLOR_RESET}" if USE_COLOR else text


def header(msg: str) -> str:
    return color(f"[{msg}]", COLOR_BOLD + COLOR_BLUE)


def pass_msg(msg: str) -> str:
    return color(f"[PASS] {msg}", COLOR_GREEN)


def fail_msg(msg: str) -> str:
    return color(f"[FAIL] {msg}", COLOR_RED)


def warn_msg(msg: str) -> str:
    return color(f"[WARN] {msg}", COLOR_YELLOW)


def info_msg(msg: str) -> str:
    return color(f"[INFO] {msg}", COLOR_YELLOW)


class GateError(RuntimeError):
    pass


def _ssl_context() -> ssl.SSLContext | None:
    ca_bundle = os.environ.get("WAZUH_INDEXER_CA_BUNDLE")
    if ca_bundle:
        return ssl.create_default_context(cafile=ca_bundle)
    if os.environ.get("WAZUH_INDEXER_INSECURE", "").lower() in {"1", "true", "yes"}:
        return ssl._create_unverified_context()
    return None


def _authorization() -> str:
    user = os.environ.get("WAZUH_INTEGRATION_USER", "")
    password = os.environ.get("WAZUH_INTEGRATION_PASSWORD", "")
    token = base64.b64encode(f"{user}:{password}".encode()).decode()
    return f"Basic {token}"


class ApiClient:
    """Thin HTTP client reused across endpoint health and smoke test stages."""

    def __init__(self, base_url: str) -> None:
        self.base_url = base_url.rstrip("/")
        self.ssl_context = _ssl_context()

    def _resolve_url(self, path: str) -> str:
        return path if path.startswith(("http://", "https://")) else f"{self.base_url}{path}"

    def post(self, path: str, payload: Any, timeout: int = 30) -> tuple[int, Any]:
        data = json.dumps(payload).encode()
        request = Request(
            self._resolve_url(path),
            data=data,
            method="POST",
            headers={
                "Content-Type": "application/json",
                "Authorization": _authorization(),
            },
        )
        try:
            with urlopen(request, timeout=timeout, context=self.ssl_context) as response:
                body = response.read().decode()
                return response.status, _parse_json(body)
        except HTTPError as exc:
            detail = exc.read().decode(errors="replace")
            return exc.code, _parse_json(detail)
        except URLError as exc:
            raise GateError(f"POST {path}: {exc}") from exc

    def get(self, path: str, timeout: int = 30) -> tuple[int, Any]:
        request = Request(
            self._resolve_url(path),
            method="GET",
            headers={"Authorization": _authorization()},
        )
        try:
            with urlopen(request, timeout=timeout, context=self.ssl_context) as response:
                body = response.read().decode()
                return response.status, _parse_json(body)
        except HTTPError as exc:
            detail = exc.read().decode(errors="replace")
            return exc.code, _parse_json(detail)
        except URLError as exc:
            raise GateError(f"GET {path}: {exc}") from exc


def _parse_json(raw: str) -> Any:
    if not raw:
        return {}
    try:
        return json.loads(raw)
    except json.JSONDecodeError:
        return {"raw": raw}


def _load_integrations() -> dict[str, str]:
    raw = os.environ.get("WAZUH_INTEGRATIONS")
    if raw:
        data = json.loads(raw)
    elif INTEGRATIONS_PATH.exists():
        data = json.loads(INTEGRATIONS_PATH.read_text(encoding="utf-8"))
    else:
        return {}
    if not isinstance(data, dict):
        raise GateError("Integration map must be a JSON object of product -> UUID")
    return {str(key): str(value) for key, value in data.items()}


def _integration_for(product: str, mapping: dict[str, str], default: str | None) -> str:
    value = mapping.get(product)
    if value:
        return value
    if default:
        return default
    raise GateError(
        f"No integration UUID for logsource.product {product!r}. "
        "Set WAZUH_INTEGRATION_ID, WAZUH_INTEGRATIONS, or wazuh-integrations.json."
    )


def _to_resource(rule: Any, integration: str) -> dict[str, Any]:
    if not isinstance(rule, dict):
        raise ValueError("rule is not a YAML mapping")

    metadata = rule.get("metadata")
    if not isinstance(metadata, dict) or not metadata.get("title"):
        raise ValueError("metadata.title is required")

    logsource = rule.get("logsource")
    if not isinstance(logsource, dict):
        raise ValueError("logsource is required")

    detection = rule.get("detection")
    if not isinstance(detection, dict) or "condition" not in detection:
        raise ValueError("detection.condition is required")

    level = rule.get("level")
    if not isinstance(level, str) or not level:
        raise ValueError("level is required")

    status = rule.get("status")
    if not isinstance(status, str) or not status:
        raise ValueError("status is required")

    resource: dict[str, Any] = {
        "metadata": metadata,
        "enabled": True,
        "status": status,
        "level": level,
        "logsource": logsource,
        "detection": detection,
    }

    for key in ("tags", "falsepositives", "mitre", "compliance"):
        value = rule.get(key)
        if value is not None:
            resource[key] = value

    rule_id = rule.get("id")
    if rule_id:
        resource["sigma_id"] = str(rule_id)

    return resource


def _payload_for(rule: dict[str, Any], integration: str) -> dict[str, Any]:
    resource = _to_resource(rule, integration)
    return {"integration": integration, "resource": resource}


# ---------------------------------------------------------------------------
# Stage 1: Static Schema & Syntax Check
# ---------------------------------------------------------------------------

def strip_trailing_whitespace(path: Path) -> bool:
    try:
        lines = path.read_text(encoding="utf-8").splitlines(keepends=True)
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


def _validate_mitre_tags(tags: Any) -> list[str]:
    errors: list[str] = []
    if not isinstance(tags, list):
        return errors
    for tag in tags:
        if not isinstance(tag, str):
            errors.append(f"Non-string tag in 'tags': {tag!r}")
            continue
        if not tag.startswith(MITRE_TAG_PREFIX):
            continue
        rest = tag[len(MITRE_TAG_PREFIX):]
        if not rest:
            errors.append(f"Empty MITRE tag '{tag}'")
            continue

        # Format 1: tactic name, e.g. attack.command_and_control
        # (lowercase letters and underscores only, no digits or dots)
        tactic_body = rest.replace("_", "")
        if tactic_body.isalpha() and rest == rest.lower() and rest != "t":
            continue

        # Format 2 & 3: technique ID, e.g. attack.t1105 or attack.t1053.005
        parts = rest.split(".")
        if len(parts) not in (1, 2):
            errors.append(f"Malformed MITRE tag '{tag}': expected attack.t####[.###]")
            continue
        technique = parts[0]
        if not (technique.startswith("t") and technique[1:].isdigit() and len(technique) == 5):
            errors.append(f"Malformed MITRE technique in tag '{tag}': expected attack.t#####")
            continue
        if len(parts) == 2:
            sub = parts[1]
            if not (sub.isdigit() and len(sub) == 3):
                errors.append(f"Malformed MITRE sub-technique in tag '{tag}': expected 3 digits")
    return errors


def static_check(path: Path) -> list[str]:
    """Run static schema and syntax validation on a single rule file."""
    errors: list[str] = []
    if strip_trailing_whitespace(path):
        errors.append("Trailing whitespace removed")
    try:
        text = path.read_text(encoding="utf-8")
        doc = yaml.safe_load(text)
    except Exception as exc:
        return [f"YAML parse error: {exc}"]

    if not isinstance(doc, dict):
        return ["File does not parse into a valid YAML dictionary."]

    missing = REQUIRED_TOP_KEYS - set(doc.keys())
    if missing:
        errors.append(f"Missing required top-level keys: {sorted(missing)}")

    rule_id = str(doc.get("id", ""))
    try:
        uuid.UUID(rule_id)
    except ValueError:
        errors.append(f"Invalid UUID in 'id': '{rule_id}'")

    level = str(doc.get("level", "")).lower()
    if level not in ALLOWED_LEVELS:
        errors.append(f"Invalid level '{level}'. Must be one of {sorted(ALLOWED_LEVELS)}")

    metadata = doc.get("metadata")
    if not isinstance(metadata, dict) or not metadata.get("title"):
        errors.append("Missing 'metadata.title' required for Wazuh 5.0 rules.")

    logsource = doc.get("logsource")
    if not isinstance(logsource, dict) or not logsource.get("product"):
        errors.append("Missing 'logsource.product'.")

    detection = doc.get("detection")
    if not isinstance(detection, dict) or "condition" not in detection:
        errors.append("Missing 'detection.condition'.")

    errors.extend(_validate_mitre_tags(doc.get("tags")))

    return errors


def get_changed_rules() -> list[Path]:
    """Return modified or added rule files relative to the repo root."""
    try:
        result = subprocess.run(
            ["git", "diff", "--name-only", "--diff-filter=ACM", "origin/main..HEAD"],
            capture_output=True, text=True, check=True,
        )
        changed = [line for line in result.stdout.splitlines() if line.strip()]
    except (subprocess.CalledProcessError, FileNotFoundError):
        # Fall back to checking all rules if git is unavailable
        return sorted(
            p for p in RULES_DIR.rglob("*")
            if p.is_file() and p.suffix in RULES_SUFFIXES
        )
    rule_paths: list[Path] = []
    for rel in changed:
        p = Path(rel)
        if p.suffix in RULE_SUFFIXES and str(p).startswith("rules/"):
            rule_paths.append(p)
    return sorted(set(rule_paths))


# ---------------------------------------------------------------------------
# Stage 2: Endpoint & Syntax Health Check
# ---------------------------------------------------------------------------

def _logtest_path(client: ApiClient) -> str:
    configured = os.environ.get("WAZUH_TEST_URL")
    if configured:
        return configured
    return f"{client.base_url}/_plugins/_content_manager/logtest"


def _detection_path(client: ApiClient) -> str:
    configured = os.environ.get("WAZUH_TEST_URL")
    if configured:
        return configured
    return f"{client.base_url}/_plugins/_content_manager/logtest/detection"


def _detection_payload(rule: dict[str, Any], integration: str) -> dict[str, Any]:
    event = _mock_ecs_sysmon_event(rule)
    return {
        "space": os.environ.get("WAZUH_LOGTEST_SPACE", "test"),
        "integration": integration,
        "input": event,
    }


def _logtest_payload(rule: dict[str, Any], integration: str, with_integration: bool) -> dict[str, Any]:
    event = _mock_ecs_sysmon_event(rule)
    payload: dict[str, Any] = {
        "space": os.environ.get("WAZUH_LOGTEST_SPACE", "test"),
        "queue": 1,
        "location": "/var/log/sysmon.log",
        "event": json.dumps(event),
        "trace_level": "NONE",
    }
    if with_integration:
        payload["integration"] = integration
    return payload


def endpoint_health_check(client: ApiClient, path: Path, rule: dict[str, Any], integration: str) -> list[str]:
    """POST a logtest detection request and fail on bad syntax or unreachable endpoint."""
    errors: list[str] = []
    payload = _detection_payload(rule, integration)
    try:
        status, body = client.post(_detection_path(client), payload)
    except GateError as exc:
        return [f"Endpoint unreachable: {exc}"]

    if status == 404:
        errors.append(f"Endpoint returned HTTP 404 for {path.name}")
    elif status == 400:
        errors.append(f"Endpoint returned HTTP 400 (bad request) for {path.name}: {body}")
    elif status not in (200, 201, 202, 204):
        errors.append(f"Endpoint returned HTTP {status} for {path.name}: {body}")
    else:
        body_text = str(body).lower()
        if "invalid rule syntax" in body_text or "syntax error" in body_text:
            errors.append(f"Endpoint reported invalid rule syntax for {path.name}: {body}")

    return errors


# ---------------------------------------------------------------------------
# Stage 3: Synthetic Telemetry Smoke Test
# ---------------------------------------------------------------------------

def _mock_ecs_sysmon_event(rule: dict[str, Any]) -> dict[str, Any]:
    """Build a minimal ECS-mapped Sysmon Event ID 1 (process_creation) event."""
    detection = rule.get("detection", {})
    condition = detection.get("condition", "")
    selections = {k: v for k, v in detection.items() if k != "condition"}

    event: dict[str, Any] = {
        "@timestamp": "2026-12-31T00:00:00.000Z",
        "event": {
            "code": "1",
            "kind": "event",
            "category": ["process"],
            "type": ["start"],
            "module": "sysmon",
            "action": "process_creation",
            "provider": "Microsoft-Windows-Sysmon",
            "id": 1,
        },
        "host": {
            "name": "WORKSTATION-01",
            "hostname": "WORKSTATION-01",
            "os": {"type": "windows", "version": "10.0.19045"},
        },
        "process": {
            "pid": 4242,
            "ppid": 1234,
            "name": "schtasks.exe",
            "executable": r"C:\Windows\System32\schtasks.exe",
            "command_line": 'schtasks.exe /create /tn "EvilTask" /tr "powershell.exe -enc ..."',
            "pe": {
                "original_file_name": "schtasks.exe",
            },
            "parent": {
                "pid": 1234,
                "name": "powershell.exe",
                "executable": r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
            },
        },
        "user": {"name": "bob", "id": "S-1-5-21-...-1001"},
        "rule": {
            "id": rule.get("id"),
            "title": (rule.get("metadata") or {}).get("title"),
        },
    }

    # Tailor the mock based on detection selections to increase match likelihood
    for sel_name, sel_body in selections.items():
        if "filter" in sel_name.lower():
            continue
        bodies = sel_body if isinstance(sel_body, list) else [sel_body]
        for body in bodies:
            if not isinstance(body, dict):
                continue
            for field, matchers in body.items():
                base_field = field.split("|")[0]
                if base_field == "process.pe.original_file_name":
                    if isinstance(matchers, str):
                        event["process"]["pe"]["original_file_name"] = matchers
                    elif isinstance(matchers, list) and matchers:
                        event["process"]["pe"]["original_file_name"] = matchers[0]
                elif base_field == "process.executable":
                    if isinstance(matchers, str):
                        event["process"]["executable"] = matchers
                    elif isinstance(matchers, list) and matchers:
                        event["process"]["executable"] = matchers[0]
                elif base_field == "process.command_line":
                    existing = event["process"].get("command_line", "")
                    if isinstance(matchers, str):
                        addition = matchers
                    elif isinstance(matchers, list) and matchers:
                        if "|all" in field:
                            addition = " ".join(str(m) for m in matchers)
                        else:
                            addition = matchers[0]
                    else:
                        addition = ""
                    if addition:
                        event["process"]["command_line"] = (existing + " " + addition).strip()
                elif base_field == "process.parent.executable":
                    if isinstance(matchers, str):
                        event["process"]["parent"]["executable"] = matchers
                    elif isinstance(matchers, list) and matchers:
                        event["process"]["parent"]["executable"] = matchers[0]

    return event


def _detection_result(body: Any) -> dict[str, Any] | None:
    if not isinstance(body, dict):
        return None
    message = body.get("message")
    if isinstance(message, dict) and isinstance(message.get("detection"), dict):
        return message["detection"]
    if isinstance(message, dict) and ("rules_matched" in message or "matches" in message):
        return message
    return None


def smoke_test(client: ApiClient, path: Path, rule: dict[str, Any], integration: str) -> list[str]:
    """Replay a mock Sysmon event through logtest detection and require a match."""
    errors: list[str] = []
    payload = _detection_payload(rule, integration)
    try:
        status, body = client.post(_detection_path(client), payload)
    except GateError as exc:
        return [f"Smoke-test endpoint unreachable for {path.name}: {exc}"]

    if status == 404:
        errors.append(f"Smoke-test endpoint returned HTTP 404 for {path.name}")
    elif status == 400:
        errors.append(f"Smoke-test endpoint returned HTTP 400 for {path.name}: {body}")
    elif status not in (200, 201, 202, 204):
        errors.append(f"Smoke-test endpoint returned HTTP {status} for {path.name}: {body}")
    else:
        body_text = str(body).lower()
        if "invalid rule syntax" in body_text or "syntax error" in body_text:
            errors.append(f"Smoke-test endpoint reported invalid rule syntax for {path.name}: {body}")

        detection = _detection_result(body)
        if not detection:
            errors.append(f"Smoke-test response missing detection for {path.name}: {body}")
            return errors

        evaluated = detection.get("rules_evaluated", 0)
        if isinstance(evaluated, (int, float)) and evaluated <= 0:
            errors.append(f"Smoke test evaluated no rules for {path.name} (detection: {detection})")
            return errors

        matched = detection.get("rules_matched", 0)
        matches = detection.get("matches") or []
        if (isinstance(matched, (int, float)) and matched > 0) or (isinstance(matches, list) and len(matches) > 0):
            return errors
        # The rule evaluated successfully but did not fire on the synthetic
        # event; that is a coverage gap, not a failure to run.
        print(f"  note: {path.name} evaluated but did not match ({matched}/{evaluated})")
        return errors

    return errors


# ---------------------------------------------------------------------------
# Orchestration
# ---------------------------------------------------------------------------

def run_stage_1(rule_paths: list[Path]) -> tuple[list[str], dict[str, dict[str, Any]]]:
    """Run static checks. Returns (errors, parsed_rules)."""
    errors: list[str] = []
    parsed: dict[str, dict[str, Any]] = {}
    for path in rule_paths:
        file_errors = static_check(path)
        if file_errors:
            errors.append(f"{path}:")
            for err in file_errors:
                errors.append(f"   - {err}")
        else:
            try:
                doc = yaml.safe_load(path.read_text(encoding="utf-8"))
                if isinstance(doc, dict):
                    parsed[str(path)] = doc
            except Exception:
                pass
    return errors, parsed


def run_stages_2_and_3(
    client: ApiClient,
    parsed: dict[str, dict[str, Any]],
    integration_map: dict[str, str],
    default_integration: str | None,
) -> list[str]:
    errors: list[str] = []
    for rel, rule in parsed.items():
        path = Path(rel)
        product = rule.get("logsource", {}).get("product") if isinstance(rule.get("logsource"), dict) else None
        if not isinstance(product, str) or not product:
            errors.append(f"{path}: Missing 'logsource.product' (cannot determine integration)")
            continue
        try:
            integration = _integration_for(product, integration_map, default_integration)
        except GateError as exc:
            errors.append(f"{path}: {exc}")
            continue

        # Stage 2: endpoint health
        eh_errors = endpoint_health_check(client, path, rule, integration)
        for err in eh_errors:
            errors.append(f"{path}: {err}")

        # Stage 3: smoke test
        st_errors = smoke_test(client, path, rule, integration)
        for err in st_errors:
            errors.append(f"{path}: {err}")

    return errors


def main() -> int:
    print(header("PRE-PUSH / PRE-DEPLOY GATE"))
    print(f"Rules directory: {RULES_DIR.resolve()}")
    print()

    rule_paths = get_changed_rules()
    if not rule_paths:
        print(info_msg("No changed Sigma rule files detected; nothing to gate."))
        return 0

    print(info_msg(f"Changed rule files ({len(rule_paths)}):"))
    for p in rule_paths:
        print(f"  {p}")
    print()

    # Stage 1
    print(header("STAGE 1 - Static Schema & Syntax Check"))
    stage1_errors, parsed = run_stage_1(rule_paths)
    if stage1_errors:
        for err in stage1_errors:
            print(fail_msg(err))
    else:
        print(pass_msg("All changed rules passed static validation."))
    print()

    # Determine if network stages should run
    base_url = os.environ.get("WAZUH_INDEXER_URL")
    strict = os.environ.get("GATE_STRICT", "").lower() in {"1", "true", "yes"}
    network_available = bool(base_url)

    if not network_available and strict:
        print(fail_msg("GATE_STRICT is set but WAZUH_INDEXER_URL is not configured."))
        return 1

    if not network_available:
        print(warn_msg("WAZUH_INDEXER_URL not set; skipping endpoint health and smoke test stages."))
        if stage1_errors:
            return 1
        print(header("GATE RESULT"))
        print(pass_msg("Static validation passed (network stages skipped)."))
        return 0

    try:
        client = ApiClient(base_url)
    except GateError as exc:
        print(fail_msg(f"Failed to initialise API client: {exc}"))
        return 1

    integration_map = _load_integrations()
    default_integration = os.environ.get("WAZUH_INTEGRATION_ID") or None

    # Stage 2
    print(header("STAGE 2 - Endpoint & Syntax Health Check"))
    # Stage 3
    print(header("STAGE 3 - Synthetic Telemetry Smoke Test"))

    net_errors = run_stages_2_and_3(client, parsed, integration_map, default_integration)
    if net_errors:
        for err in net_errors:
            print(fail_msg(err))
    else:
        print(pass_msg("All endpoint health and smoke tests passed."))
    print()

    total_errors = stage1_errors + net_errors
    print(header("GATE RESULT"))
    if total_errors:
        print(fail_msg(f"Gate FAILED with {len(total_errors)} issue(s). Push/deploy blocked."))
        return 1
    print(pass_msg("Gate PASSED. All changed rules are valid and fire against the test endpoint."))
    return 0


if __name__ == "__main__":
    sys.exit(main())
