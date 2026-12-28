#!/usr/bin/env python3
"""Parse and validate a Crest extension submission payload from a GitHub Issue.

This module is local-only: it performs no network access, no GitHub API calls,
and never executes or evaluates submitted content. It reuses the existing
registry validator (scripts/validate.py) for all schema/semantic rules.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import validate as v  # noqa: E402

MAX_BODY_BYTES = 64 * 1024
OPEN_SENTINEL = "<!-- crest-publish:v1 -->"
CLOSE_SENTINEL = "<!-- /crest-publish:v1 -->"

REPO_ROOT = Path(__file__).resolve().parent.parent


class DuplicateKeyError(ValueError):
    pass


def _raise_on_duplicate(pairs):
    seen = set()
    for key, _ in pairs:
        if key in seen:
            raise DuplicateKeyError(f"duplicate JSON key: {key!r}")
        seen.add(key)
    return dict(pairs)


def extract_payload(body: str) -> Tuple[Optional[str], List[str]]:
    """Extract the raw payload between the two sentinels.

    Returns (payload_or_None, errors). Enforces exactly one open and one close
    sentinel in the correct order.
    """
    errors: List[str] = []
    if not isinstance(body, str):
        return None, ["body: must be a string"]
    if len(body.encode("utf-8")) > MAX_BODY_BYTES:
        return None, [f"body: exceeds {MAX_BODY_BYTES}-byte (64 KiB) limit"]
    open_count = body.count(OPEN_SENTINEL)
    close_count = body.count(CLOSE_SENTINEL)
    if open_count != 1:
        errors.append(f"sentinel: expected exactly one opening sentinel, found {open_count}")
    if close_count != 1:
        errors.append(f"sentinel: expected exactly one closing sentinel, found {close_count}")
    if errors:
        return None, errors
    open_idx = body.index(OPEN_SENTINEL)
    close_idx = body.index(CLOSE_SENTINEL)
    if open_idx > close_idx:
        return None, ["sentinel: opening sentinel must precede closing sentinel"]
    payload = body[open_idx + len(OPEN_SENTINEL):close_idx]
    return payload, []


def _strip_outer_fence(text: str) -> str:
    """Strip a single outer fenced code block (Issue Forms render: json)."""
    stripped = text.strip()
    if not stripped.startswith("```"):
        return text
    lines = stripped.splitlines()
    if len(lines) < 2 or not lines[-1].strip().startswith("```"):
        return text
    # Remove first and last fence lines only.
    return "\n".join(lines[1:-1])


def parse_payload(raw_payload: str) -> Tuple[Optional[Any], List[str], str, Optional[str]]:
    """Parse the extracted payload as strict JSON.

    Returns (parsed_obj_or_None, errors, raw_hash, canonical_hash_or_None).
    raw_hash is SHA-256 of the exact extracted payload bytes.
    """
    raw_hash = hashlib.sha256(raw_payload.encode("utf-8")).hexdigest()
    candidate = _strip_outer_fence(raw_payload)
    # Also try stripping an inner fence if present (one layer).
    candidate2 = _strip_outer_fence(candidate)
    # Use the most-stripped version that parses; but hash stays on raw_payload.
    text = candidate2 if candidate2 != candidate else candidate
    text = text.strip()
    errors: List[str] = []
    parsed = None
    canonical_hash = None
    try:
        parsed = json.loads(text, object_pairs_hook=_raise_on_duplicate)
    except (json.JSONDecodeError, DuplicateKeyError, ValueError) as exc:
        errors.append(f"payload: invalid JSON: {exc}")
        return None, errors, raw_hash, None
    if not isinstance(parsed, dict):
        errors.append("payload: top-level JSON value must be an object")
        return None, errors, raw_hash, None
    try:
        canonical = json.dumps(parsed, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
        canonical_hash = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
    except (TypeError, ValueError) as exc:
        errors.append(f"payload: cannot canonicalize JSON: {exc}")
        return None, errors, raw_hash, canonical_hash
    return parsed, errors, raw_hash, canonical_hash


def validate_submission(title: str, body: str, *, trusted_metadata: Optional[Dict[str, Any]] = None,
                       schema_path=None, registry_dir=None) -> Dict[str, Any]:
    """Parse and validate a submission. Returns a machine-readable result dict."""
    errors: List[str] = []
    warnings: List[str] = []
    extension_id = None
    version = None
    raw_hash = None
    canonical_hash = None
    parsed = None

    raw_payload, extract_errors = extract_payload(body)
    errors.extend(extract_errors)

    if raw_payload is not None:
        raw_hash = hashlib.sha256(raw_payload.encode("utf-8")).hexdigest()
        parsed, parse_errors, raw_hash, canonical_hash = parse_payload(raw_payload)
        errors.extend(parse_errors)

    if parsed is not None and isinstance(parsed, dict):
        extension_id = parsed.get("id")
        if not isinstance(extension_id, str):
            extension_id = None
        versions = parsed.get("versions")
        if isinstance(versions, list) and versions and isinstance(versions[0], dict):
            vval = versions[0].get("version")
            if isinstance(vval, str):
                version = vval

    # Registry schema + semantic validation (reuse validate.py).
    if parsed is not None and isinstance(parsed, dict):
        schema = Path(schema_path) if schema_path else (REPO_ROOT / "schemas" / "extension.schema.json")
        try:
            validator = v.load_schema(schema)
            fname = f"{parsed.get('id', 'submission')}.json"
            errors.extend(v.schema_errors(validator, parsed, fname))
            errors.extend(v.validate_entry_semantics(parsed, fname, is_new=True))
        except Exception as exc:
            errors.append(f"validation: infrastructure error: {exc}")

    valid = len(errors) == 0
    return {
        "valid": valid,
        "errors": errors,
        "warnings": warnings,
        "extension_id": extension_id,
        "version": version,
        "raw_payload_sha256": raw_hash,
        "canonical_json_sha256": canonical_hash,
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--title", default="")
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--body", default=None)
    group.add_argument("--body-file", default=None)
    args = parser.parse_args(argv)

    body = args.body if args.body is not None else Path(args.body_file).read_text(encoding="utf-8")
    result = validate_submission(args.title, body)
    print(json.dumps(result, ensure_ascii=False))
    return 0 if result["valid"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
