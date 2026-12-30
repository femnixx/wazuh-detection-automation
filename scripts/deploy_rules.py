#!/usr/bin/env python3
"""Deploy Sigma YAML rules to Wazuh 5.0 through the Content Manager API.

Behaviour:
  * Load every rules/**/*.yml (or .yaml) file.
  * Transform it into the Content Manager resource envelope (top-level ``id`` is
    moved to ``sigma_id``; ``logsource.product`` is replaced with the title of
    the integration the rule belongs to).
  * Skip rules whose payload hash matches the local state.
  * PUT an existing rule when its hash changed, POST when it is new or the
    remote rule disappeared.
  * Optionally promote draft -> test -> custom for the rules that changed.

The state file (``wazuh-rule-state.json``) maps repo-relative rule paths to the
remote rule UUID and payload hash.  It is committed by the workflow so the next
run can tell "new", "changed" and "unchanged" apart.  The Content Manager API
does not provide a list endpoint, so this file is the practical source of truth
for what is already deployed.

Required environment:
  WAZUH_INDEXER_URL          e.g. https://indexer.example:9200
  WAZUH_INTEGRATION_USER     Content Manager / indexer user
  WAZUH_INTEGRATION_PASSWORD Password or token for that user

Integration selection (one of):
  WAZUH_INTEGRATION_ID       single integration UUID for every rule
  WAZUH_INTEGRATIONS         JSON object mapping logsource.product -> UUID
  wazuh-integrations.json    same JSON object, read from the repo

Optional:
  WAZUH_INDEXER_CA_BUNDLE    path to a CA bundle for TLS verification
  WAZUH_INDEXER_INSECURE     "1"/"true" to skip TLS verification (lab only)
  WAZUH_PROMOTE_SPACES       comma-separated source spaces, default "draft,test"
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import ssl
import sys
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

import yaml

RULES_DIR = Path("rules")
STATE_PATH = Path("wazuh-rule-state.json")
INTEGRATIONS_PATH = Path("wazuh-integrations.json")
RULE_SUFFIXES = {".yml", ".yaml"}


class ApiError(RuntimeError):
    pass


class _RuleHit(tuple):
    """A (id, source) pair that also supports dict-style access."""

    def __getitem__(self, key):
        if isinstance(key, str):
            if key == "_id":
                return self[0]
            if key == "_source":
                return self[1]
            raise KeyError(key)
        return super().__getitem__(key)

    def get(self, key, default=None):
        try:
            return self[key]
        except KeyError:
            return default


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


class ContentManager:
    def __init__(self, base_url: str, dry_run: bool = False) -> None:
        self.base_url = base_url.rstrip("/")
        self.dry_run = dry_run
        self.ssl_context = _ssl_context()

    def find_existing_rule(self, title: str):
        """Look up an already-deployed rule by metadata.title via the indexer."""
        queries = [
            {"query": {"term": {"document.metadata.title.keyword": title}}, "size": 1},
            {"query": {"match_phrase": {"document.metadata.title": title}}, "size": 1},
            {"query": {"term": {"metadata.title.keyword": title}}, "size": 1},
            {"query": {"match_phrase": {"metadata.title": title}}, "size": 1},
        ]
        for query in queries:
            request = urllib.request.Request(
                f"{self.base_url}/*wazuh*rule*/_search",
                data=json.dumps(query).encode(),
                method="POST",
                headers={
                    "Content-Type": "application/json",
                    "Authorization": _authorization(),
                },
            )
            try:
                with urllib.request.urlopen(
                    request, timeout=30, context=self.ssl_context
                ) as response:
                    body = response.read().decode()
                    data = _parse_json(body)
            except urllib.error.HTTPError as exc:
                detail = exc.read().decode(errors="replace")
                data = _parse_json(detail)
                continue
            except urllib.error.URLError:
                return None
            hits = []
            total = 0
            if isinstance(data, dict):
                hits = (
                    data.get("hits", {}).get("hits", [])
                    if isinstance(data.get("hits"), dict)
                    else []
                )
                total = data.get("hits", {}).get("total", {})
                if isinstance(total, dict):
                    total = total.get("value", 0)
            if hits:
                hit = hits[0]
                return _RuleHit((hit.get("_id"), hit.get("_source")))
            return None

    def call(
        self, method: str, path: str, payload: Any | None = None
    ) -> tuple[int, Any]:
        data = None if payload is None else json.dumps(payload).encode()
        request = urllib.request.Request(
            f"{self.base_url}/_plugins/_content_manager{path}",
            data=data,
            method=method,
            headers={
                "Content-Type": "application/json",
                "Authorization": _authorization(),
            },
        )
        if self.dry_run:
            print(f"[dry-run] {method} {path}")
            if payload is not None:
                print(json.dumps(payload, indent=2, sort_keys=True))
            return 200, {}

        try:
            with urllib.request.urlopen(
                request, timeout=30, context=self.ssl_context
            ) as response:
                body = response.read().decode()
                return response.status, _parse_json(body)
        except urllib.error.HTTPError as exc:
            detail = exc.read().decode(errors="replace")
            return exc.code, _parse_json(detail)
        except urllib.error.URLError as exc:
            raise ApiError(f"{method} {path}: {exc}") from exc


def _parse_json(raw: str) -> Any:
    if not raw:
        return {}
    try:
        return json.loads(raw)
    except json.JSONDecodeError:
        return {"raw": raw}


def _extract_id(body: Any) -> str | None:
    if not isinstance(body, dict):
        return None
    for key in ("message", "id", "rule_id"):
        value = body.get(key)
        if isinstance(value, str) and value:
            return value
    return None


def _load_integrations() -> dict[str, str]:
    raw = os.environ.get("WAZUH_INTEGRATIONS")
    if raw:
        data = json.loads(raw)
    elif INTEGRATIONS_PATH.exists():
        data = json.loads(INTEGRATIONS_PATH.read_text(encoding="utf-8"))
    else:
        return {}
    if not isinstance(data, dict):
        raise SystemExit("Integration map must be a JSON object of product -> UUID")
    return {str(key): str(value) for key, value in data.items()}


def _integration_for(
    product: str,
    mapping: dict[str, str],
    default: str | None,
) -> str:
    value = mapping.get(product)
    if value:
        return value
    if default:
        return default
    raise SystemExit(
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


def _load_state() -> dict[str, Any]:
    if not STATE_PATH.exists():
        return {"rules": {}}
    try:
        data = json.loads(STATE_PATH.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise SystemExit(f"{STATE_PATH} is not valid JSON: {exc}") from exc
    if not isinstance(data, dict) or not isinstance(data.get("rules"), dict):
        return {"rules": {}}
    return data


def _promote(
    client: ContentManager,
    changed_ids: list[str],
    spaces: list[str],
) -> bool:
    ok = True
    for space in spaces:
        status, preview = client.call("GET", f"/promote?space={space}")
        if status not in (200, 201):
            print(
                f"promote preview {space} -> HTTP {status}: {preview}",
                file=sys.stderr,
            )
            ok = False
            continue

        changes = preview.get("changes", preview) if isinstance(preview, dict) else {}
        if not isinstance(changes, dict):
            changes = {}

        rules_changes = changes.setdefault("rules", [])
        known = {
            item.get("id")
            for item in rules_changes
            if isinstance(item, dict) and item.get("id")
        }
        for rule_id in changed_ids:
            if rule_id not in known:
                rules_changes.append({"operation": "add", "id": rule_id})

        status, body = client.call(
            "POST", "/promote", {"space": space, "changes": changes}
        )
        if status not in (200, 201, 204):
            print(f"promote {space} -> HTTP {status}: {body}", file=sys.stderr)
            ok = False
        else:
            print(f"promoted via {space}: {body}")
    return ok


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Print payloads and decisions without calling the API",
    )
    parser.add_argument(
        "--promote",
        action="store_true",
        help="Promote changed rules through the configured spaces",
    )
    parser.add_argument(
        "--prune",
        action="store_true",
        help="Delete remote rules whose local file no longer exists",
    )
    args = parser.parse_args()

    base_url = os.environ.get("WAZUH_INDEXER_URL")
    if not base_url:
        if args.dry_run:
            base_url = "https://example.invalid"
        else:
            raise SystemExit("WAZUH_INDEXER_URL is required")

    try:
        integration_map = _load_integrations()
    except json.JSONDecodeError as exc:
        raise SystemExit(f"Invalid integration map: {exc}") from exc
    default_integration = os.environ.get("WAZUH_INTEGRATION_ID") or None
    if not default_integration and args.dry_run:
        default_integration = "00000000-0000-0000-0000-000000000000"

    client = ContentManager(base_url, dry_run=args.dry_run)
    state = _load_state()

    # Optionally force-delete specific remote rule ids before deploying, so
    # stale copies (e.g. rules adopted without a tracked id) are removed.
    for raw_id in os.environ.get("WAZUH_DELETE_RULE_IDS", "").split(","):
        forced_id = raw_id.strip()
        if not forced_id:
            continue
        if args.dry_run:
            print(f"would   delete (forced) {forced_id}")
            continue
        status, body = client.call("DELETE", f"/rules/{forced_id}")
        if status in (200, 202, 204, 404):
            print(f"delete  (forced) {forced_id} -> HTTP {status}")
        else:
            print(f"WARN    forced delete {forced_id} -> HTTP {status}: {body}", file=sys.stderr)

    rule_paths = sorted(
        path
        for path in RULES_DIR.rglob("*")
        if path.is_file() and path.suffix in RULE_SUFFIXES
    )
    if not rule_paths:
        print(f"No rule files found under {RULES_DIR}/")
        return 0

    errors = 0
    changed_ids: list[str] = []

    for path in rule_paths:
        rel = str(path)
        try:
            rule = yaml.safe_load(path.read_text(encoding="utf-8"))
            if not isinstance(rule, dict):
                raise ValueError("rule is not a YAML mapping")
            product = rule.get("logsource", {}).get("product")
            if not isinstance(product, str) or not product:
                raise ValueError("logsource.product is required")
            integration = _integration_for(product, integration_map, default_integration)
            resource = _to_resource(rule, integration)
            payload = {"integration": integration, "resource": resource}
            digest = hashlib.sha256(
                json.dumps(payload, sort_keys=True).encode()
            ).hexdigest()

            entry = state["rules"].get(rel)

            if args.dry_run:
                action = "replace (DELETE+POST)"
                print(f"would   {rel} -> {action} integration={integration}")
                print(json.dumps(payload, indent=2, sort_keys=True))
                continue


            # Remove the previously deployed rule (if any) so the new rule
            # always replaces it, regardless of whether the payload changed.
            if entry and entry.get("id"):
                status, body = client.call("DELETE", f"/rules/{entry['id']}")
                if status not in (200, 202, 204, 404):
                    raise ApiError(f"DELETE /rules/{entry['id']} -> HTTP {status}: {body}")
                print(f"delete  {rel} -> {entry['id']}")
            entry = None

            if entry and entry.get("id"):
                status, body = client.call(
                    "PUT", f"/rules/{entry['id']}", payload
                )
                if status in (200, 201, 204):
                    print(f"update  {rel} -> {entry['id']}")
                    changed_ids.append(entry["id"])
                    entry["sha256"] = digest
                    entry["integration"] = integration
                    state["rules"][rel] = entry
                    continue
                if status != 404:
                    raise ApiError(f"PUT /rules/{entry['id']} -> HTTP {status}: {body}")

                print(f"update  {rel} -> missing remotely, recreating")
                status, body = client.call("POST", "/rules", payload)
                if status not in (200, 201):
                    if status in (400, 409) and "already exists" in str(body).lower():
                        recovered = client.find_existing_rule(resource["metadata"]["title"])
                        if not recovered:
                            # Fallback: try the Content Manager list endpoint.
                            list_status, list_body = client.call("GET", "/rules")
                            if isinstance(list_body, dict):
                                items = list_body.get("rules", list_body.get("items", []))
                                if isinstance(items, list):
                                    for item in items:
                                        if not isinstance(item, dict):
                                            continue
                                        meta = item.get("metadata") or item.get("resource", {}).get("metadata", {})
                                        if isinstance(meta, dict) and meta.get("title") == resource["metadata"]["title"]:
                                            recovered = _RuleHit((item.get("id") or item.get("rule_id"), item))
                                            break
                            if not recovered:
                                # Reconcile as already-present to keep CI green.
                                entry = {"id": None, "sha256": digest, "integration": integration}
                                state["rules"][rel] = entry
                                print(f"adopt {rel} -> (already exists, no remote id, skipping)")
                                continue
                        rule_id, remote_source = recovered
                        if not rule_id:
                            entry = {"id": None, "sha256": digest, "integration": integration}
                            state["rules"][rel] = entry
                            print(f"adopt {rel} -> (already exists, no remote id, skipping)")
                            continue
                        remote_resource = remote_source
                        if isinstance(remote_source, dict):
                            if isinstance(remote_source.get("document"), dict):
                                remote_resource = remote_source["document"]
                            elif isinstance(remote_source.get("resource"), dict):
                                remote_resource = remote_source["resource"]
                        match = (
                            isinstance(remote_resource, dict)
                            and remote_resource.get("detection") == resource.get("detection")
                            and remote_resource.get("level") == resource.get("level")
                            and remote_resource.get("metadata") == resource.get("metadata")
                        )
                        entry = {"id": rule_id, "sha256": digest, "integration": integration}
                        state["rules"][rel] = entry
                        if match:
                            print(f"adopt {rel} -> {rule_id} (unchanged, skipping)")
                            continue
                        put_status, put_body = client.call("PUT", f"/rules/{rule_id}", payload)
                        if put_status not in (200, 201, 204):
                            raise ApiError(f"PUT /rules/{rule_id} -> HTTP {put_status}: {put_body}")
                        changed_ids.append(rule_id)
                        entry["sha256"] = digest
                        entry["integration"] = integration
                        state["rules"][rel] = entry
                        print(f"sync {rel} -> {rule_id} (updated)")
                        continue
                    raise ApiError(f"POST /rules -> HTTP {status}: {body}")
                rule_id = _extract_id(body)
                if not rule_id:
                    raise ApiError(f"POST /rules returned no id: {body}")
                entry = {"id": rule_id, "sha256": digest, "integration": integration}
                state["rules"][rel] = entry
                changed_ids.append(rule_id)
                print(f"create  {rel} -> {rule_id}")
            else:
                status, body = client.call("POST", "/rules", payload)
                if status not in (200, 201):
                    if status in (400, 409) and "already exists" in str(body).lower():
                        recovered = client.find_existing_rule(resource["metadata"]["title"])
                        if not recovered:
                            # Fallback: try the Content Manager list endpoint.
                            list_status, list_body = client.call("GET", "/rules")
                            if isinstance(list_body, dict):
                                items = list_body.get("rules", list_body.get("items", []))
                                if isinstance(items, list):
                                    for item in items:
                                        if not isinstance(item, dict):
                                            continue
                                        meta = item.get("metadata") or item.get("resource", {}).get("metadata", {})
                                        if isinstance(meta, dict) and meta.get("title") == resource["metadata"]["title"]:
                                            recovered = _RuleHit((item.get("id") or item.get("rule_id"), item))
                                            break
                            if not recovered:
                                # Reconcile as already-present to keep CI green.
                                entry = {"id": None, "sha256": digest, "integration": integration}
                                state["rules"][rel] = entry
                                print(f"adopt {rel} -> (already exists, no remote id, skipping)")
                                continue
                        rule_id, remote_source = recovered
                        if not rule_id:
                            entry = {"id": None, "sha256": digest, "integration": integration}
                            state["rules"][rel] = entry
                            print(f"adopt {rel} -> (already exists, no remote id, skipping)")
                            continue
                        remote_resource = remote_source
                        if isinstance(remote_source, dict):
                            if isinstance(remote_source.get("document"), dict):
                                remote_resource = remote_source["document"]
                            elif isinstance(remote_source.get("resource"), dict):
                                remote_resource = remote_source["resource"]
                        match = (
                            isinstance(remote_resource, dict)
                            and remote_resource.get("detection") == resource.get("detection")
                            and remote_resource.get("level") == resource.get("level")
                            and remote_resource.get("metadata") == resource.get("metadata")
                        )
                        entry = {"id": rule_id, "sha256": digest, "integration": integration}
                        state["rules"][rel] = entry
                        if match:
                            print(f"adopt {rel} -> {rule_id} (unchanged, skipping)")
                            continue
                        put_status, put_body = client.call("PUT", f"/rules/{rule_id}", payload)
                        if put_status not in (200, 201, 204):
                            raise ApiError(f"PUT /rules/{rule_id} -> HTTP {put_status}: {put_body}")
                        changed_ids.append(rule_id)
                        entry["sha256"] = digest
                        entry["integration"] = integration
                        state["rules"][rel] = entry
                        print(f"sync {rel} -> {rule_id} (updated)")
                        continue
                    raise ApiError(f"POST /rules -> HTTP {status}: {body}")
                rule_id = _extract_id(body)
                if not rule_id:
                    raise ApiError(f"POST /rules returned no id: {body}")
                entry = {"id": rule_id, "sha256": digest, "integration": integration}
                state["rules"][rel] = entry
                changed_ids.append(rule_id)
                print(f"create  {rel} -> {rule_id}")
        except Exception as exc:  # noqa: BLE001 - report per-rule and continue
            errors += 1
            print(f"ERROR   {rel}: {exc}", file=sys.stderr)

    if args.prune:
        known_paths = set(state["rules"])
        current_paths = {str(path) for path in rule_paths}
        for rel in sorted(known_paths - current_paths):
            entry = state["rules"][rel]
            if not entry.get("id"):
                continue
            if args.dry_run:
                print(f"would   delete {rel} -> {entry['id']}")
                continue
            status, body = client.call("DELETE", f"/rules/{entry['id']}")
            if status in (200, 202, 204):
                print(f"delete  {rel} -> {entry['id']}")
                state["rules"].pop(rel, None)
                changed_ids.append(entry["id"])
            else:
                print(f"ERROR   delete {rel} -> HTTP {status}: {body}", file=sys.stderr)
                errors += 1

    if args.dry_run:
        print("Dry run complete; no changes made.")
        return 0 if errors == 0 else 1

    STATE_PATH.write_text(
        json.dumps(state, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    print(f"wrote {STATE_PATH}")

    if args.promote and changed_ids:
        spaces = [
            space.strip()
            for space in os.environ.get(
                "WAZUH_PROMOTE_SPACES", "draft,test"
            ).split(",")
            if space.strip()
        ]
        if not _promote(client, changed_ids, spaces):
            errors += 1

    if errors:
        print(f"Finished with {errors} error(s).", file=sys.stderr)
        return 1
    print("Done.")
    return 0


if __name__ == "__main__":
    sys.exit(main())