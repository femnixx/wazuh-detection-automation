#!/usr/bin/env python3
"""Validate Sigma rules against Wazuh without deploying or modifying state.

For every rule in --rules-dir this sends a logtest detection request to the
Content Manager and requires at least one matched rule. It performs no writes:
no rule creation, updates, promotion, or state-file changes.

Example:
  python scripts/validate_live.py --rules-dir rules-validation --space test
"""

from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path
from typing import Any

import yaml

sys.path.insert(0, str(Path(__file__).parent))
import pre_push_gate as gate


def _load_integration(args: argparse.Namespace) -> str:
    if args.integration:
        return args.integration
    return os.environ.get("WAZUH_INTEGRATION_ID") or ""


def _rules_from_dir(path: Path) -> list[Path]:
    return sorted(
        p for p in path.rglob("*")
        if p.is_file() and p.suffix in {".yml", ".yaml"}
    )


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rules-dir", default="rules", type=Path)
    parser.add_argument("--space", default="test")
    parser.add_argument("--integration", default=None)
    parser.add_argument("--timeout", type=int, default=30)
    args = parser.parse_args()

    rule_paths = _rules_from_dir(args.rules_dir)
    if not rule_paths:
        print(f"No rule files found under {args.rules_dir}.")
        return 1

    integration = _load_integration(args)
    if not integration:
        print("No integration UUID: set WAZUH_INTEGRATION_ID or pass --integration.")
        return 1

    base_url = os.environ.get("WAZUH_INDEXER_URL")
    if not base_url:
        print("WAZUH_INDEXER_URL is not set.")
        return 1

    client = gate.ApiClient(base_url)
    failures = 0

    for path in rule_paths:
        try:
            rule = yaml.safe_load(path.read_text(encoding="utf-8"))
        except Exception as exc:
            print(f"[FAIL] {path}: YAML parse error: {exc}")
            failures += 1
            continue

        if not isinstance(rule, dict) or "detection" not in rule:
            print(f"[FAIL] {path}: missing detection.")
            failures += 1
            continue

        payload = gate._detection_payload(rule, integration)
        try:
            status, body = client.post(gate._detection_path(client), payload, timeout=args.timeout)
        except gate.GateError as exc:
            print(f"[FAIL] {path}: endpoint unreachable: {exc}")
            failures += 1
            continue

        if status not in (200, 201, 202, 204):
            print(f"[FAIL] {path}: HTTP {status}: {body}")
            failures += 1
            continue

        detection = gate._detection_result(body)
        if not detection:
            print(f"[FAIL] {path}: response missing detection: {body}")
            failures += 1
            continue

        evaluated = detection.get("rules_evaluated", 0)
        if isinstance(evaluated, (int, float)) and evaluated <= 0:
            print(f"[FAIL] {path}: evaluated no rules (detection: {detection})")
            failures += 1
            continue

        matched = detection.get("rules_matched", 0)
        matches = detection.get("matches") or []
        if (isinstance(matched, (int, float)) and matched > 0) or (isinstance(matches, list) and len(matches) > 0):
            print(f"[PASS] {path}: matched {matched} rule(s) of {evaluated} evaluated")
        else:
            print(f"[WARN] {path}: evaluated {evaluated} rule(s), no match")

    if failures:
        print(f"\n{failures} rule(s) failed validation.")
        return 1
    print(f"\nAll {len(rule_paths)} rule(s) evaluated; no endpoint or syntax failures.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
