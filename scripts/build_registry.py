#!/usr/bin/env python3
"""Build dist/ for GitHub Pages from registry/*.json + site/.

Outputs (see task spec):
  dist/index.html, dist/404.html, dist/assets/{app.js,style.css}
  dist/registry.json          -- index: latest non-yanked version per extension
  dist/extensions/<id>.json   -- full version history per extension

Output is deterministic (sorted) aside from `generatedAt`, which can be
pinned with --generated-at for reproducible tests. Nothing in dist/ is
committed; CI builds it fresh on every publish.
"""

from __future__ import annotations

import argparse
import json
import shutil
import sys
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from validate import is_valid_id, load_registry_dir  # noqa: E402

REPO_ROOT = Path(__file__).resolve().parent.parent
SITE_FILES = ["index.html", "404.html"]
SITE_ASSETS = ["app.js", "style.css"]


def latest_version(entry):
    """First (highest, files are descending-sorted) non-yanked version, or None."""
    if entry.get("yanked"):
        return None
    for ver in entry.get("versions") or []:
        if not ver.get("yanked"):
            return ver
    return None


def yanked_refs(entry):
    return [f"{entry['id']}@{v['version']}" for v in entry.get("versions") or [] if v.get("yanked")]


def build_index(entries, generated_at=None):
    """entries: iterable of registry entry dicts -> registry.json payload."""
    if generated_at is None:
        generated_at = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    extensions, yanked = [], []
    for entry in sorted(entries, key=lambda e: str(e.get("id", "")).lower()):
        yanked.extend(yanked_refs(entry))
        if entry.get("yanked"):
            # Whole extension yanked: every version is a yanked ref (add any not yet listed).
            for ver in entry.get("versions") or []:
                ref = f"{entry['id']}@{ver['version']}"
                if ref not in yanked:
                    yanked.append(ref)
            continue
        latest = latest_version(entry)
        if latest is None:
            continue
        flattened = {k: v for k, v in entry.items() if k not in ("versions", "yanked")}
        flattened["latestVersion"] = latest
        extensions.append(flattened)

    extensions.sort(key=lambda e: str(e.get("id", "")).lower())
    return {
        "registrySchemaVersion": 1,
        "generatedAt": generated_at,
        "extensions": extensions,
        "yanked": sorted(set(yanked)),
    }


def write_dist(*, registry_dir, site_dir, out_dir, generated_at=None, entries=None):
    registry_dir, site_dir, out_dir = Path(registry_dir), Path(site_dir), Path(out_dir)

    if entries is None:
        entries_map, errors, _ = load_registry_dir(registry_dir)
        if errors:
            raise ValueError("registry load errors:\n" + "\n".join(errors))
        entries = list(entries_map.values())
    else:
        entries = list(entries)

    # Defense in depth: never trust entry IDs for output paths, even though
    # CI validates before building. Reject anything that is not a plain
    # valid extension ID, and verify resolved containment before writing.
    seen_ids = set()
    for entry in entries:
        ext_id = entry.get("id")
        if not is_valid_id(str(ext_id)):
            raise ValueError(f"refusing to build: invalid extension ID {ext_id!r}")
        if ext_id in seen_ids:
            raise ValueError(f"refusing to build: duplicate extension ID {ext_id!r}")
        seen_ids.add(ext_id)

    out_dir.mkdir(parents=True, exist_ok=True)
    assets_dir = out_dir / "assets"
    extensions_dir = out_dir / "extensions"
    assets_dir.mkdir(parents=True, exist_ok=True)
    extensions_dir.mkdir(parents=True, exist_ok=True)
    extensions_root = extensions_dir.resolve()

    for name in SITE_FILES:
        src = site_dir / name
        if not src.is_file():
            raise FileNotFoundError(f"site file missing: {src}")
        shutil.copyfile(src, out_dir / name)
    for name in SITE_ASSETS:
        src = site_dir / "assets" / name
        if not src.is_file():
            raise FileNotFoundError(f"site asset missing: {src}")
        shutil.copyfile(src, assets_dir / name)

    current_ids = set()
    for entry in entries:
        current_ids.add(entry["id"])
        dest = (extensions_dir / f"{entry['id']}.json").resolve()
        if dest.parent != extensions_root or dest.name != f"{entry['id']}.json":
            raise ValueError(f"refusing to build: output path escapes dist/extensions/: {entry['id']!r}")
        payload = json.dumps(entry, indent=2, sort_keys=False, ensure_ascii=False) + "\n"
        dest.write_text(payload, encoding="utf-8")
    # Prune stale detail files from previous local builds.
    for stale in extensions_dir.glob("*.json"):
        if stale.stem not in current_ids:
            stale.unlink()

    index = build_index(entries, generated_at=generated_at)
    (out_dir / "registry.json").write_text(
        json.dumps(index, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )
    return index


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--registry-dir", default=str(REPO_ROOT / "registry"))
    parser.add_argument("--site-dir", default=str(REPO_ROOT / "site"))
    parser.add_argument("--out-dir", default=str(REPO_ROOT / "dist"))
    parser.add_argument("--generated-at", default=None,
                        help="Pin generatedAt (ISO-8601) for reproducible output in tests")
    args = parser.parse_args(argv)

    try:
        index = write_dist(
            registry_dir=args.registry_dir,
            site_dir=args.site_dir,
            out_dir=args.out_dir,
            generated_at=args.generated_at,
        )
    except (ValueError, FileNotFoundError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1
    print(f"Built {args.out_dir}: {len(index['extensions'])} extension(s) listed, "
          f"{len(index['yanked'])} yanked version(s).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
