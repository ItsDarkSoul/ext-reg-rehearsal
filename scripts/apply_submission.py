#!/usr/bin/env python3
"""Apply a validated extension submission to the registry manifest (local only).

No GitHub API, no network, no publishing. Deterministic, atomic, fail-closed.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
import tempfile
from pathlib import Path
from typing import Any, Dict, List, Optional

import validate as v  # noqa: E402

REPO_ROOT = Path(__file__).resolve().parent.parent


def _resolve_contained(registry_dir: Path, ext_id: str) -> Optional[Path]:
    """Return destination path if safe and contained; else None."""
    if not is_safe_id(ext_id):
        return None
    root = registry_dir.resolve()
    dest = (root / f"{ext_id}.json").resolve()
    try:
        dest.relative_to(root)
    except ValueError:
        return None
    return dest


def is_safe_id(ext_id: Any) -> bool:
    return isinstance(ext_id, str) and v.is_valid_id(ext_id)


def apply_submission(payload: Any, registry_dir, *, allow_crest_namespace: bool = False,
                    allow_metadata_change: bool = False) -> Dict[str, Any]:
    errors: List[str] = []
    written_path: Optional[str] = None
    changed = False

    registry_path = Path(registry_dir)
    if not registry_path.is_dir():
        return {"valid": False, "errors": [f"registry directory does not exist: {registry_path}"],
                "written_path": None, "changed": False}

    if not isinstance(payload, dict):
        return {"valid": False, "errors": ["payload: must be a JSON object"],
                "written_path": None, "changed": False}

    ext_id = payload.get("id")
    if not is_safe_id(ext_id):
        return {"valid": False, "errors": [f"payload: invalid extension ID {ext_id!r}"],
                "written_path": None, "changed": False}

    dest = _resolve_contained(registry_path, ext_id)
    if dest is None:
        return {"valid": False, "errors": ["payload: unsafe destination path"],
                "written_path": None, "changed": False}

    # Reject symlink escapes / unexpected types.
    if dest.exists() or dest.is_symlink():
        if dest.is_symlink():
            return {"valid": False, "errors": [f"destination is a symlink: {dest}"],
                    "written_path": None, "changed": False}
        if not dest.is_file():
            return {"valid": False, "errors": [f"destination is not a regular file: {dest}"],
                    "written_path": None, "changed": False}

    # Load base if exists.
    base_entry = None
    if dest.exists():
        try:
            base_entry = json.loads(dest.read_text(encoding="utf-8"))
            if not isinstance(base_entry, dict):
                return {"valid": False, "errors": [f"existing manifest is not an object: {dest}"],
                        "written_path": None, "changed": False}
        except (OSError, json.JSONDecodeError) as exc:
            return {"valid": False, "errors": [f"existing manifest unreadable: {exc}"],
                    "written_path": None, "changed": False}

    is_new = base_entry is None

    # Trusted validation.
    schema_path = REPO_ROOT / "schemas" / "extension.schema.json"
    try:
        validator = v.load_schema(schema_path)
        fname = f"{ext_id}.json"
        errors.extend(v.schema_errors(validator, payload, fname))
        errors.extend(v.validate_entry_semantics(
            payload, fname, is_new=is_new,
            allow_crest_namespace=allow_crest_namespace,
            is_changed=base_entry is None or payload != base_entry,
        ))
    except Exception as exc:
        errors.append(f"validation: infrastructure error: {exc}")

    # Immutable comparison for existing.
    if base_entry is not None and not errors:
        base_versions = {vv.get("version"): vv for vv in base_entry.get("versions") or [] if isinstance(vv, dict)}
        new_versions = [vv for vv in (payload.get("versions") or []) if isinstance(vv, dict)]
        added = [vv for vv in new_versions if vv.get("version") not in base_versions]
        if not added:
            # No new version being appended -> duplicate submission.
            errors.append(f"{ext_id}.json: versions: no new version appended (duplicate submission)")
        errors.extend(v.compare_immutable(
            base_entry, payload, f"{ext_id}.json",
            allow_metadata_change=allow_metadata_change,
        ))
        # duplicate version / downgrade already covered by compare_immutable? It checks removed/immutable/downgrade.
        # Also explicit duplicate-version check:
        base_versions = {vv.get("version") for vv in base_entry.get("versions") or [] if isinstance(vv, dict)}
        for ver in payload.get("versions") or []:
            if isinstance(ver, dict) and ver.get("version") in base_versions:
                # allow yank flip only? compare_immutable already permits yanked changes; duplicate version with changed fields rejected.
                pass

    # Reserved namespace for new extensions is already in semantics (is_new).

    if errors:
        return {"valid": False, "errors": errors, "written_path": None, "changed": False}

    # Deterministic content.
    content = json.dumps(payload, indent=2, ensure_ascii=False) + "\n"

    # Atomic write.
    try:
        fd, tmp_path = tempfile.mkstemp(prefix=f".{ext_id}.", dir=str(registry_path))
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write(content)
                fh.flush()
                os.fsync(fh.fileno())
            os.replace(tmp_path, dest)
        except Exception:
            try:
                os.unlink(tmp_path)
            except OSError:
                pass
            raise
    except Exception as exc:
        return {"valid": False, "errors": [f"write failed: {exc}"],
                "written_path": None, "changed": False}

    written_path = str(dest)
    changed = True
    return {"valid": True, "errors": [], "written_path": written_path, "changed": changed}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--payload", required=True, help="Path to JSON payload file")
    parser.add_argument("--registry-dir", required=True)
    parser.add_argument("--allow-crest-namespace", action="store_true")
    parser.add_argument("--allow-metadata-change", action="store_true")
    args = parser.parse_args(argv)
    payload = json.loads(Path(args.payload).read_text(encoding="utf-8"))
    result = apply_submission(payload, args.registry_dir,
                              allow_crest_namespace=args.allow_crest_namespace,
                              allow_metadata_change=args.allow_metadata_change)
    print(json.dumps(result, ensure_ascii=False))
    return 0 if result["valid"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
