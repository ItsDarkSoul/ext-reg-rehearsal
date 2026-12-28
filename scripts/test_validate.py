#!/usr/bin/env python3
"""Unit tests for scripts/validate.py and scripts/build_registry.py.

All fixtures are synthetic and built in memory. Tests never download a
real extension and never execute extension code.

Run:  python3 scripts/test_validate.py
  or: python3 -m unittest discover -s scripts -p 'test_*.py'
"""

from __future__ import annotations

import hashlib
import importlib.util
import io
import json
import os
import re
import struct
import subprocess
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import validate as v  # noqa: E402
import build_registry as b  # noqa: E402

REPO_ROOT = Path(__file__).resolve().parent.parent
SCHEMA = REPO_ROOT / "schemas" / "extension.schema.json"


def make_cpm(manifest_overrides=None, extra_entries=None, layout="flat"):
    manifest = {
        "schemaVersion": 1,
        "id": "acme.hello",
        "name": "Hello",
        "version": "1.0.0",
        "publisher": "acme",
        "description": "Says hello",
        "main": "main.js",
        "activationEvents": ["onCommand:acme.hello"],
        "capabilities": ["commands"],
    }
    if manifest_overrides:
        manifest.update(manifest_overrides)
    entries = {}
    if layout == "nested":
        entries["extension/extension.json"] = json.dumps(manifest)
        entries["extension/main.js"] = "exports.activate = () => {};"
    else:
        entries["extension.json"] = json.dumps(manifest)
        entries["main.js"] = "exports.activate = () => {};"
    if extra_entries:
        entries.update(extra_entries)

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for name, data in entries.items():
            zf.writestr(name, data)
    return buf.getvalue()


def make_entry(cpm_bytes=None, **overrides):
    if cpm_bytes is None:
        cpm_bytes = make_cpm()
    entry = {
        "registrySchemaVersion": 1,
        "id": "acme.hello",
        "name": "Hello",
        "publisher": "acme",
        "description": "Says hello",
        "category": "extension",
        "tags": ["hello"],
        "license": "MIT",
        "repository": "https://github.com/acme/crest-hello",
        "homepage": None,
        "yanked": False,
        "versions": [
            {
                "version": "1.0.0",
                "publishedAt": "2026-01-01T00:00:00Z",
                "downloadUrl": "https://github.com/acme/crest-hello/releases/download/v1.0.0/acme.hello-1.0.0.cpm",
                "sha256": hashlib.sha256(cpm_bytes).hexdigest(),
                "sizeBytes": len(cpm_bytes),
                "manifestSchemaVersion": 1,
                "capabilities": ["commands"],
                "minCrestVersion": "0.2.0",
                "maxCrestVersion": None,
                "changelogUrl": "https://github.com/acme/crest-hello/releases/tag/v1.0.0",
                "yanked": False,
            }
        ],
    }
    entry.update(overrides)
    return entry


class EntryValidationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.validator = v.load_schema(SCHEMA)

    def semantics(self, entry, filename="acme.hello.json", **kwargs):
        return v.validate_entry_semantics(entry, filename, **kwargs)

    def test_valid_entry(self):
        entry = make_entry()
        self.assertEqual(v.schema_errors(self.validator, entry, "acme.hello.json"), [])
        self.assertEqual(self.semantics(entry), [])

    def test_invalid_id(self):
        entry = make_entry(id="bad id!")
        errors = self.semantics(entry, filename="bad id!.json")
        self.assertTrue(any("id" in e for e in errors), errors)
        self.assertFalse(v.is_valid_id("bad id!"))
        self.assertFalse(v.is_valid_id("a..b"))
        self.assertFalse(v.is_valid_id("-leading"))

    def test_duplicate_id_case_insensitive(self):
        with tempfile.TemporaryDirectory() as td:
            a = make_entry()
            Path(td, "acme.hello.json").write_text(json.dumps(a))
            other = make_entry(id="Acme.Hello")
            Path(td, "Acme.Hello.json").write_text(json.dumps(other))
            _, errors, _ = v.load_registry_dir(td)
            self.assertTrue(any("duplicate" in e.lower() for e in errors), errors)

    def test_invalid_semver(self):
        entry = make_entry()
        entry["versions"][0]["version"] = "1.0"
        entry["versions"][0]["downloadUrl"] = (
            "https://github.com/acme/crest-hello/releases/download/v1.0/acme.hello-1.0.cpm"
        )
        errors = self.semantics(entry)
        self.assertTrue(any("SemVer" in e for e in errors), errors)
        self.assertIsNone(v.parse_semver("1.0"))
        self.assertIsNotNone(v.parse_semver("1.0.0-beta.1+build"))

    def test_invalid_sha256(self):
        entry = make_entry()
        entry["versions"][0]["sha256"] = "XYZ-not-hex"
        errors = self.semantics(entry)
        self.assertTrue(any("sha256" in e for e in errors), errors)
        schema_errors = v.schema_errors(self.validator, entry, "acme.hello.json")
        self.assertTrue(any("sha256" in e for e in schema_errors), schema_errors)

    def test_unknown_capability(self):
        entry = make_entry()
        entry["versions"][0]["capabilities"] = ["root:all"]
        errors = self.semantics(entry)
        self.assertTrue(any("unknown capability" in e for e in errors), errors)

    def test_crest_namespace_reserved(self):
        entry = make_entry(id="crest.hello", publisher="crest")
        errors = self.semantics(entry, filename="crest.hello.json", is_new=True)
        self.assertTrue(any("crest.*" in e for e in errors), errors)
        allowed = self.semantics(entry, filename="crest.hello.json", is_new=True,
                                 allow_crest_namespace=True)
        self.assertFalse(any("crest.*" in e for e in allowed), allowed)

    def test_wrong_release_tag_and_repo(self):
        entry = make_entry()
        entry["versions"][0]["downloadUrl"] = (
            "https://github.com/someone-else/other/releases/download/v9.9.9/x.cpm"
        )
        errors = self.semantics(entry)
        joined = " ".join(errors)
        self.assertIn("v1.0.0", joined)
        self.assertIn("does not match declared repository", joined)

    def test_version_ordering(self):
        entry = make_entry()
        v2 = dict(entry["versions"][0], version="2.0.0",
                  downloadUrl="https://github.com/acme/crest-hello/releases/download/v2.0.0/acme.hello-2.0.0.cpm")
        entry["versions"] = [entry["versions"][0], v2]  # ascending: disorder
        errors = self.semantics(entry)
        self.assertTrue(any("descending" in e for e in errors), errors)


class PackageInspectionTests(unittest.TestCase):
    def expected(self, entry=None):
        entry = entry or make_entry()
        ver = entry["versions"][0]
        return {
            "id": entry["id"], "name": entry["name"], "version": ver["version"],
            "manifestSchemaVersion": ver["manifestSchemaVersion"],
            "capabilities": ver["capabilities"],
        }

    def test_valid_flat_and_nested_manifests(self):
        for layout in ("flat", "nested"):
            data = make_cpm(layout=layout)
            manifest, errors = v.inspect_cpm(io.BytesIO(data), expected=self.expected())
            self.assertEqual(errors, [], (layout, errors))
            self.assertEqual(manifest["id"], "acme.hello")

    def test_manifest_mismatch(self):
        entry = make_entry()
        data = make_cpm({"id": "acme.other"})
        _, errors = v.inspect_cpm(io.BytesIO(data), expected=self.expected(entry))
        self.assertTrue(any("does not match registry" in e for e in errors), errors)

    def test_manifest_capability_mismatch(self):
        entry = make_entry()
        data = make_cpm({"capabilities": ["network"]})
        _, errors = v.inspect_cpm(io.BytesIO(data), expected=self.expected(entry))
        self.assertTrue(any("capabilities" in e for e in errors), errors)

    def test_checksum_mismatch(self):
        entry = make_entry()
        data = make_cpm()
        entry["versions"][0]["sha256"] = "0" * 64
        errors = v.verify_package_bytes(data, entry["versions"][0], entry)
        self.assertTrue(any("SHA-256" in e for e in errors), errors)

    def test_zip_path_traversal(self):
        data = make_cpm(extra_entries={"../evil.txt": "pwned"})
        _, errors = v.inspect_cpm(io.BytesIO(data), expected=self.expected())
        self.assertTrue(any("traversal" in e for e in errors), errors)

    def test_zip_absolute_path(self):
        data = make_cpm(extra_entries={"/abs.txt": "x"})
        _, errors = v.inspect_cpm(io.BytesIO(data), expected=self.expected())
        self.assertTrue(any("absolute" in e for e in errors), errors)

    def test_zip_symlink(self):
        buf = io.BytesIO()
        manifest = make_cpm()
        with zipfile.ZipFile(io.BytesIO(manifest)) as src, \
                zipfile.ZipFile(buf, "w") as dst:
            for info in src.infolist():
                dst.writestr(info.filename, src.read(info.filename))
            link = zipfile.ZipInfo("link.txt")
            link.create_system = 3
            link.external_attr = 0o120777 << 16
            dst.writestr(link, "main.js")
        _, errors = v.inspect_cpm(io.BytesIO(buf.getvalue()), expected=self.expected())
        self.assertTrue(any("symlink" in e for e in errors), errors)

    def test_excessive_archive_size_and_entries(self):
        data = make_cpm(extra_entries={"a.txt": "x", "b.txt": "y"})
        _, errors = v.inspect_cpm(io.BytesIO(data), expected=self.expected(), max_entries=2)
        self.assertTrue(any("entries exceeds" in e for e in errors), errors)

        bomb = make_cpm(extra_entries={"zeros.bin": b"\0" * (2 * 1024 * 1024)})
        _, errors = v.inspect_cpm(io.BytesIO(bomb), expected=self.expected())
        self.assertTrue(any("expansion ratio" in e for e in errors), errors)

        entry = make_entry()
        original = v.MAX_DOWNLOAD_BYTES
        try:
            v.MAX_DOWNLOAD_BYTES = 10
            errors = v.verify_package_bytes(make_cpm(), entry["versions"][0], entry)
        finally:
            v.MAX_DOWNLOAD_BYTES = original
        self.assertTrue(any("100 MB" in e or "limit" in e for e in errors), errors)

    def test_missing_manifest_main(self):
        data = make_cpm({"main": "nope.js"})
        _, errors = v.inspect_cpm(io.BytesIO(data), expected=self.expected())
        self.assertTrue(any("does not exist" in e for e in errors), errors)


class ImmutabilityTests(unittest.TestCase):
    def test_version_downgrade_rejected(self):
        base = make_entry()
        base["versions"][0] = dict(base["versions"][0], version="2.0.0",
                                   downloadUrl="https://github.com/acme/crest-hello/releases/download/v2.0.0/acme.hello-2.0.0.cpm")
        new = make_entry()
        new["versions"] = [base["versions"][0], make_entry()["versions"][0]]  # appends older 1.0.0
        errors = v.compare_immutable(base, new, "acme.hello.json")
        self.assertTrue(any("downgrade" in e for e in errors), errors)

    def test_published_version_mutation_rejected(self):
        base = make_entry()
        new = make_entry()
        new["versions"][0]["sha256"] = "f" * 64
        errors = v.compare_immutable(base, new, "acme.hello.json")
        self.assertTrue(any("immutable" in e for e in errors), errors)

    def test_published_version_removal_rejected(self):
        base = make_entry()
        new = make_entry()
        extra = dict(base["versions"][0], version="2.0.0",
                     downloadUrl="https://github.com/acme/crest-hello/releases/download/v2.0.0/acme.hello-2.0.0.cpm")
        base["versions"] = [extra, base["versions"][0]]
        errors = v.compare_immutable(base, new, "acme.hello.json")
        self.assertTrue(any("removed" in e for e in errors), errors)

    def test_yank_operation_allowed(self):
        base = make_entry()
        new = make_entry()
        new["versions"][0]["yanked"] = True
        self.assertEqual(v.compare_immutable(base, new, "acme.hello.json"), [])

    def test_append_new_version_allowed(self):
        base = make_entry()
        new = make_entry()
        v2 = dict(base["versions"][0], version="2.0.0",
                  downloadUrl="https://github.com/acme/crest-hello/releases/download/v2.0.0/acme.hello-2.0.0.cpm")
        new["versions"] = [v2, base["versions"][0]]
        self.assertEqual(v.compare_immutable(base, new, "acme.hello.json"), [])


class BuilderTests(unittest.TestCase):
    def test_registry_index_generation(self):
        entry = make_entry()
        yanked_v2 = dict(entry["versions"][0], version="2.0.0", yanked=True,
                         downloadUrl="https://github.com/acme/crest-hello/releases/download/v2.0.0/acme.hello-2.0.0.cpm")
        entry["versions"] = [yanked_v2, entry["versions"][0]]
        other = make_entry(id="acme.aaa", publisher="acme")
        index = b.build_index([entry, other], generated_at="2026-01-01T00:00:00Z")
        self.assertEqual(index["registrySchemaVersion"], 1)
        self.assertEqual([e["id"] for e in index["extensions"]], ["acme.aaa", "acme.hello"])
        hello = [e for e in index["extensions"] if e["id"] == "acme.hello"][0]
        self.assertEqual(hello["latestVersion"]["version"], "1.0.0")  # 2.0.0 yanked -> skipped
        self.assertEqual(index["yanked"], ["acme.hello@2.0.0"])

    def test_empty_registry_generation(self):
        with tempfile.TemporaryDirectory() as td:
            registry_dir = Path(td) / "registry"
            registry_dir.mkdir()
            out = Path(td) / "dist"
            index = b.write_dist(
                registry_dir=registry_dir,
                site_dir=REPO_ROOT / "site",
                out_dir=out,
                generated_at="2026-01-01T00:00:00Z",
            )
            self.assertEqual(index["extensions"], [])
            self.assertEqual(index["yanked"], [])
            for rel in ("index.html", "404.html", "registry.json",
                        "assets/app.js", "assets/style.css"):
                self.assertTrue((out / rel).is_file(), rel)
            generated = json.loads((out / "registry.json").read_text())
            self.assertEqual(generated["generatedAt"], "2026-01-01T00:00:00Z")
            self.assertEqual(list((out / "extensions").glob("*.json")), [])


def _patch_central(data, entry_name, field_offset, value):
    """Rewrite one u32 field in the central directory header for entry_name.
    Offsets (ZIP central header): CRC=16, compressed size=20, uncompressed=24."""
    data = bytearray(data)
    for m in re.finditer(rb"PK\x01\x02", bytes(data)):
        nlen = struct.unpack_from("<H", data, m.start() + 28)[0]
        name = bytes(data[m.start() + 46:m.start() + 46 + nlen]).decode()
        if name == entry_name:
            struct.pack_into("<I", data, m.start() + field_offset, value)
            return bytes(data)
    raise AssertionError(f"entry {entry_name} not found")


class ForgedHeaderTests(unittest.TestCase):
    """F-2: limits must be enforced on ACTUAL decompressed bytes, with CRC."""

    def expected(self):
        entry = make_entry()
        ver = entry["versions"][0]
        return {"id": entry["id"], "name": entry["name"], "version": ver["version"],
                "manifestSchemaVersion": ver["manifestSchemaVersion"],
                "capabilities": ver["capabilities"]}

    def test_forged_uncompressed_size_header_detected(self):
        # 2 MiB of zeros compresses to ~2 KiB; lie in the header that it is 100 bytes.
        # Streamed decompression now reads the entry, so the forgery is caught
        # (expansion accounting on actual bytes and/or CRC mismatch on the
        # truncated read) instead of passing silently as before F-2.
        data = make_cpm(extra_entries={"zeros.bin": b"\0" * (2 * 1024 * 1024)})
        forged = _patch_central(data, "zeros.bin", 24, 100)
        _, errors = v.inspect_cpm(io.BytesIO(forged), expected=self.expected())
        self.assertTrue(
            any("expansion ratio" in e or "CRC" in e or "integrity" in e for e in errors),
            errors,
        )

    def test_forged_header_per_entry_actual_limit(self):
        # Honest large entry against a tiny per-entry cap must be rejected;
        # the forged-header variant above is rejected via integrity checks.
        data = make_cpm(extra_entries={"zeros.bin": b"\0" * (2 * 1024 * 1024)})
        _, errors = v.inspect_cpm(io.BytesIO(data), expected=self.expected(),
                                  max_entry_bytes=1024)
        self.assertTrue(any("per-entry" in e for e in errors), errors)

    def test_crc_corruption_detected(self):
        data = make_cpm()
        forged = _patch_central(data, "main.js", 16, 0xDEADBEEF)
        _, errors = v.inspect_cpm(io.BytesIO(forged), expected=self.expected())
        self.assertTrue(any("CRC" in e or "integrity" in e for e in errors), errors)

    def test_truncated_archive_rejected_without_crash(self):
        data = make_cpm()
        _, errors = v.inspect_cpm(io.BytesIO(data[:len(data) // 2]), expected=self.expected())
        self.assertTrue(errors)

    def test_oversized_manifest_bounded(self):
        data = make_cpm({"_pad": " " * (2 * 1024 * 1024)})
        _, errors = v.inspect_cpm(io.BytesIO(data), expected=self.expected())
        self.assertTrue(any("manifest limit" in e for e in errors), errors)


class MetadataImmutabilityTests(unittest.TestCase):
    """F-3: identity fields frozen; deliberate maintainer process only."""

    def test_identity_fields_frozen(self):
        base = make_entry()
        for field, value in [
            ("name", "Crest Official!"),
            ("publisher", "evilcorp"),
            ("license", "GPL-3.0-only"),
            ("repository", "https://github.com/evilcorp/r"),
            ("homepage", "https://evil.example/phish"),
        ]:
            new = make_entry()
            new[field] = value
            errors = v.compare_immutable(base, new, "acme.hello.json")
            self.assertTrue(any("immutable" in e and field in e for e in errors), (field, errors))

    def test_allow_metadata_change_permits_change(self):
        base = make_entry()
        new = make_entry()
        new["name"] = "Hello Renamed"
        new["homepage"] = "https://example.com/hello"
        self.assertEqual(
            v.compare_immutable(base, new, "acme.hello.json", allow_metadata_change=True), []
        )


class NamespaceTests(unittest.TestCase):
    """F-4: crest.* / crest-ide.* / bare ids / official publishers reserved."""

    def crest_errors(self, entry, filename, **kwargs):
        return [e for e in v.validate_entry_semantics(entry, filename, **kwargs)
                if "crest" in e.lower() or "publisher" in e]

    def test_crest_ide_prefix_reserved(self):
        entry = make_entry(id="crest-ide.hello", publisher="crest-ide")
        errors = self.crest_errors(entry, "crest-ide.hello.json", is_new=True)
        self.assertTrue(errors)

    def test_bare_crest_reserved(self):
        entry = make_entry(id="crest", publisher="acme")
        errors = self.crest_errors(entry, "crest.json", is_new=True)
        self.assertTrue(errors)

    def test_official_publisher_on_community_id_rejected(self):
        entry = make_entry(id="acme.hello", publisher="Crest-IDE")
        errors = self.crest_errors(entry, "acme.hello.json", is_new=True)
        self.assertTrue(any("publisher" in e for e in errors), errors)

    def test_existing_official_entry_unchanged_allowed_for_fork(self):
        entry = make_entry(id="crest.official", publisher="crest")
        errors = self.crest_errors(entry, "crest.official.json", is_new=False,
                                   is_changed=False, allow_crest_namespace=False)
        self.assertEqual(errors, [])

    def test_existing_official_entry_change_rejected_for_fork(self):
        entry = make_entry(id="crest.official", publisher="crest")
        errors = self.crest_errors(entry, "crest.official.json", is_new=False,
                                   is_changed=True, allow_crest_namespace=False)
        self.assertTrue(errors)

    def test_official_entry_change_allowed_when_permitted(self):
        entry = make_entry(id="crest-ide.official", publisher="crest-ide")
        errors = self.crest_errors(entry, "crest-ide.official.json", is_new=False,
                                   is_changed=True, allow_crest_namespace=True)
        self.assertEqual(errors, [])


class MalformedManifestTests(unittest.TestCase):
    """F-9: malformed structures yield errors, never exceptions."""

    def test_contributes_string(self):
        data = make_cpm({"contributes": "not-a-dict"})
        _, errors = v.inspect_cpm(io.BytesIO(data))
        self.assertTrue(any("contributes must be an object" in e for e in errors), errors)

    def test_capabilities_not_a_list(self):
        data = make_cpm({"capabilities": {"network": True}})
        _, errors = v.inspect_cpm(io.BytesIO(data))
        self.assertTrue(any("capabilities must be an array" in e for e in errors), errors)

    def test_capabilities_nested_list_no_crash(self):
        data = make_cpm({"capabilities": [["network"]]})
        _, errors = v.inspect_cpm(io.BytesIO(data))
        self.assertTrue(any("unknown capability" in e for e in errors), errors)

    def test_main_non_string(self):
        data = make_cpm({"main": 42})
        _, errors = v.inspect_cpm(io.BytesIO(data))
        self.assertTrue(any("main must be a string" in e for e in errors), errors)


class BuilderContainmentTests(unittest.TestCase):
    """F-8: builder refuses invalid/escaping IDs even without prior validation."""

    def test_builder_rejects_traversal_id(self):
        with tempfile.TemporaryDirectory() as td:
            out = Path(td) / "dist"
            with self.assertRaises(ValueError):
                b.write_dist(registry_dir=Path(td), site_dir=REPO_ROOT / "site",
                             out_dir=out, entries=[make_entry(id="../pwned")])

    def test_builder_rejects_duplicate_ids(self):
        with tempfile.TemporaryDirectory() as td:
            out = Path(td) / "dist"
            with self.assertRaises(ValueError):
                b.write_dist(registry_dir=Path(td), site_dir=REPO_ROOT / "site",
                             out_dir=out, entries=[make_entry(), make_entry()])


@unittest.skipUnless(importlib.util.find_spec("rfc3339_validator"),
                     "rfc3339-validator not installed (CI installs it pinned)")
class SchemaAlignmentTests(unittest.TestCase):
    """F-10: schema and Python layers must agree."""

    @classmethod
    def setUpClass(cls):
        cls.validator = v.load_schema(SCHEMA)

    def test_datetime_format_enforced_by_schema(self):
        entry = make_entry()
        entry["versions"][0]["publishedAt"] = "not-a-date"
        errors = v.schema_errors(self.validator, entry, "acme.hello.json")
        self.assertTrue(any("publishedAt" in e for e in errors), errors)

    def test_week_date_rejected_by_semantics(self):
        entry = make_entry()
        entry["versions"][0]["publishedAt"] = "2026-W01-1T00:00:00Z"
        errors = v.validate_entry_semantics(entry, "acme.hello.json")
        self.assertTrue(any("publishedAt" in e for e in errors), errors)

    def test_spdx_expressions(self):
        self.assertTrue(v.validate_spdx("(MIT OR Apache-2.0)"))
        self.assertTrue(v.validate_spdx("Apache-2.0 WITH LLVM-exception"))
        self.assertTrue(v.validate_spdx("GPL-2.0+"))
        self.assertTrue(v.validate_spdx("MIT AND (Apache-2.0 OR GPL-3.0-only)"))
        self.assertFalse(v.validate_spdx("(MIT"))
        self.assertFalse(v.validate_spdx("MIT/Apache-2.0"))
        self.assertFalse(v.validate_spdx("MIT AND"))
        self.assertFalse(v.validate_spdx("MIT ORSON"))
        self.assertFalse(v.validate_spdx("Apache-2.0 WITH NoSuch-exception"))

    def test_repository_canonical_form(self):
        for bad in ("https://github.com/acme/crest-hello/",
                    "https://github.com/acme/crest-hello?x=1",
                    "https://github.com/acme/crest-hello.git",
                    "https://github.com/acme/.."):
            entry = make_entry(repository=bad)
            errors = v.validate_entry_semantics(entry, "acme.hello.json")
            self.assertTrue(any("repository:" in e for e in errors), (bad, errors))

    def test_single_char_owner_accepted_by_both_layers(self):
        entry = make_entry(repository="https://github.com/a/b")
        entry["versions"][0]["downloadUrl"] = (
            "https://github.com/a/b/releases/download/v1.0.0/a.cpm"
        )
        self.assertEqual(v.schema_errors(self.validator, entry, "acme.hello.json"), [])
        self.assertEqual(v.validate_entry_semantics(entry, "acme.hello.json"), [])


class ResolveBaseRegistryTests(unittest.TestCase):
    """Regression tests for the initial-push Actions failures.

    scripts/resolve-base-registry.sh decides whether the previous commit
    genuinely has no registry/ (placeholder initial commit) vs. has one.
    """

    SCRIPT = REPO_ROOT / "scripts" / "resolve-base-registry.sh"

    def _make_repo(self, dirpath, files):
        dirpath.mkdir(parents=True)
        def git(*args):
            subprocess.run(["git", "-C", str(dirpath), *args], check=True,
                           capture_output=True, text=True)
        git("init", "-q", "-b", "main")
        for name, content in files.items():
            target = dirpath / name
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(content)
        git("add", "-A")
        subprocess.run(
            ["git", "-C", str(dirpath), "-c", "user.name=t", "-c", "user.email=t@t",
             "commit", "-qm", "fixture"],
            check=True, capture_output=True, text=True,
        )
        return subprocess.run(
            ["git", "-C", str(dirpath), "rev-parse", "HEAD"],
            check=True, capture_output=True, text=True,
        ).stdout.strip()

    def _run_script(self, checkout_dir, sha):
        env = {k: val for k, val in os.environ.items() if k != "GITHUB_OUTPUT"}
        return subprocess.run(
            ["bash", str(self.SCRIPT), str(checkout_dir), sha],
            capture_output=True, text=True, env=env,
        )

    def test_placeholder_commit_has_no_registry(self):
        # Simulates the initial push: previous commit is placeholder-only.
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td) / "base"
            sha = self._make_repo(repo, {"README.md": "# placeholder\n"})
            result = self._run_script(repo, sha)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn("has_base_registry=false", result.stdout)
            self.assertIn("base_registry_dir=\n", result.stdout + "\n")

    def test_existing_registry_is_detected(self):
        # Simulates a subsequent push: previous commit has registry/.
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td) / "base"
            sha = self._make_repo(repo, {"registry/.gitkeep": "", "README.md": "x\n"})
            result = self._run_script(repo, sha)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn("has_base_registry=true", result.stdout)
            line = [l for l in result.stdout.splitlines()
                    if l.startswith("base_registry_dir=")][0]
            self.assertTrue((Path(line.split("=", 1)[1]) / ".gitkeep").is_file())

    def test_head_mismatch_is_a_hard_error(self):
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td) / "base"
            sha = self._make_repo(repo, {"registry/.gitkeep": ""})
            result = self._run_script(repo, "0" * 40)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("HEAD mismatch", result.stderr)

    def test_registry_as_file_is_a_hard_error(self):
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td) / "base"
            sha = self._make_repo(repo, {"registry": "not a directory\n"})
            result = self._run_script(repo, sha)
            self.assertNotEqual(result.returncode, 0)


class WorkflowRegressionTests(unittest.TestCase):
    """Pin the checkout/trusted-code wiring of both workflows (text-level,
    dependency-free: these run inside the workflows themselves)."""

    @classmethod
    def setUpClass(cls):
        cls.validate = (REPO_ROOT / ".github/workflows/validate.yml").read_text()
        cls.pages = (REPO_ROOT / ".github/workflows/pages.yml").read_text()

    def test_validate_trusted_sha_selection(self):
        # PRs execute base-branch code; push/dispatch execute head code.
        self.assertIn('trusted_sha="$PR_BASE_SHA"', self.validate)
        self.assertIn('trusted_sha="$COMMIT_SHA"', self.validate)
        # Previous commit on push is data only (separate checkout).
        self.assertIn("path: base", self.validate)
        # PR-head code is never executed by validate.yml.
        self.assertNotIn("work/scripts", self.validate)
        self.assertIn("trusted/scripts/test_validate.py", self.validate)
        self.assertIn("resolve-base-registry.sh", self.validate)

    def test_pages_push_only_and_main_only(self):
        self.assertIsNone(re.search(r"^\s+workflow_dispatch\s*:", self.pages, re.M))
        self.assertIn("github.event_name == 'push' && github.ref == 'refs/heads/main'",
                      self.pages)
        self.assertIn("resolve-base-registry.sh", self.pages)

    def test_all_checkouts_disable_persisted_credentials(self):
        for text in (self.validate, self.pages):
            self.assertEqual(text.count("actions/checkout@"),
                             text.count("persist-credentials: false"))

    def test_base_registry_gated_by_resolved_presence(self):
        for text in (self.validate, self.pages):
            self.assertIn('if [ "$HAS_BASE_REGISTRY" = "true" ]', text)
            self.assertIn('--base-registry-dir "$BASE_REGISTRY_DIR"', text)


class LocalCentralConsistencyTests(unittest.TestCase):
    """R-1: sequential (local-header) and central-directory interpretations
    must agree exactly; any divergence means two correct parsers extract
    different archives from the same bytes."""

    @staticmethod
    def _manifest(caps=()):
        return json.dumps({
            "schemaVersion": 1, "id": "acme.hello", "name": "Hello",
            "version": "1.0.0", "main": "main.js", "capabilities": list(caps),
        }).encode()

    @staticmethod
    def _raw_local(name, data):
        import binascii as _binascii
        import zlib as _zlib
        nb = name.encode()
        crc = _binascii.crc32(data) & 0xFFFFFFFF
        co = _zlib.compressobj(6, _zlib.DEFLATED, -15)
        comp = co.compress(data) + co.flush()
        raw = struct.pack("<IHHHHHIIIHH", 0x04034B50, 20, 0, 8, 0, 0,
                          crc, len(comp), len(data), len(nb), 0) + nb + comp
        return raw, crc, len(comp), len(data)

    @classmethod
    def _assemble(cls, locals_, centrals):
        """locals_: [(name, data)]; centrals: [(central_name, local_idx, overrides)]"""
        blob = bytearray()
        offsets, metas = [], []
        for name, data in locals_:
            raw, crc, cs, us = cls._raw_local(name, data)
            offsets.append(len(blob))
            metas.append((crc, cs, us))
            blob += raw
        cd_start = len(blob)
        cd = bytearray()
        for cname, idx, overrides in centrals:
            crc, cs, us = metas[idx]
            crc = overrides.get("crc", crc)
            cs = overrides.get("comp_size", cs)
            us = overrides.get("file_size", us)
            offset = overrides.get("offset", offsets[idx])
            cd += struct.pack(
                "<IHHHHHHIIIHHHHHII", 0x02014B50, 20, 20, 0, 8, 0, 0,
                crc, cs, us, len(cname.encode()), 0, 0, 0, 0, 0, offset,
            ) + cname.encode()
        blob += cd
        blob += struct.pack("<IHHHHIIH", 0x06054B50, 0, 0, len(centrals),
                            len(centrals), len(cd), cd_start, 0)
        return bytes(blob)

    def expected(self, caps=()):
        return {"id": "acme.hello", "name": "Hello", "version": "1.0.0",
                "manifestSchemaVersion": 1, "capabilities": list(caps)}

    def test_hidden_sequential_entry_rejected(self):
        # The R-1 exploit: central directory hides a second extension.json
        # that sequential extractors (Crest installer) would land on disk.
        data = self._assemble(
            [("extension.json", self._manifest([])),
             ("main.js", b"x"),
             ("extension.json", self._manifest(["terminal:exec"]))],
            [("extension.json", 0, {}), ("main.js", 1, {})],
        )
        _, errors = v.inspect_cpm(io.BytesIO(data), expected=self.expected([]))
        self.assertTrue(any("sequential" in e and "central" in e for e in errors), errors)

    def test_filename_mismatch_rejected(self):
        data = self._assemble(
            [("extension.json", self._manifest([])), ("main.js", b"x")],
            [("extension.json", 0, {}), ("evil.js", 1, {})],
        )
        _, errors = v.inspect_cpm(io.BytesIO(data), expected=self.expected([]))
        self.assertTrue(any("mismatch" in e and "name" in e for e in errors), errors)

    def test_metadata_mismatch_rejected(self):
        for overrides, label in [({"crc": 0xDEADBEEF}, "crc"),
                                 ({"comp_size": 9999}, "compressed size"),
                                 ({"file_size": 9999}, "uncompressed size")]:
            data = self._assemble(
                [("extension.json", self._manifest([])), ("main.js", b"x")],
                [("extension.json", 0, {}), ("main.js", 1, overrides)],
            )
            _, errors = v.inspect_cpm(io.BytesIO(data), expected=self.expected([]))
            self.assertTrue(any("mismatch" in e and label in e for e in errors),
                            (label, errors))

    def test_path_normalization_ambiguity_rejected(self):
        # Local "./extension.json" vs central "extension.json": normalizers
        # would collapse these, sequential writers would not agree.
        data = self._assemble(
            [("./extension.json", self._manifest([])), ("main.js", b"x")],
            [("extension.json", 0, {}), ("main.js", 1, {})],
        )
        _, errors = v.inspect_cpm(io.BytesIO(data), expected=self.expected([]))
        self.assertTrue(any("mismatch" in e for e in errors), errors)

    def test_overlapping_offset_rejected(self):
        data = self._assemble(
            [("extension.json", self._manifest([])), ("main.js", b"x")],
            [("extension.json", 0, {}), ("main.js", 0, {})],  # same offset twice
        )
        _, errors = v.inspect_cpm(io.BytesIO(data), expected=self.expected([]))
        self.assertTrue(any("mismatch" in e for e in errors), errors)

    def test_trailing_data_after_eocd_rejected(self):
        data = make_cpm() + b"junk"
        _, errors = v.inspect_cpm(io.BytesIO(data), expected=self.expected([]))
        self.assertTrue(any("trailing data" in e for e in errors), errors)

    def test_prepended_stub_rejected(self):
        data = b"STUB" + make_cpm()
        _, errors = v.inspect_cpm(io.BytesIO(data), expected=self.expected([]))
        self.assertTrue(errors)

    def test_truncated_archive_rejected(self):
        data = make_cpm()
        _, errors = v.inspect_cpm(io.BytesIO(data[:len(data) - 10]),
                                  expected=self.expected([]))
        self.assertTrue(errors)

    def test_data_descriptor_package_accepted(self):
        class NonSeekable(io.BytesIO):
            def seekable(self):
                return False

            def seek(self, *args, **kwargs):
                raise io.UnsupportedOperation("seek")

        stream = NonSeekable()
        with zipfile.ZipFile(stream, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            zf.writestr("extension.json", self._manifest([]).decode())
            zf.writestr("main.js", "exports.activate = () => {};")
        _, errors = v.inspect_cpm(io.BytesIO(stream.getvalue()),
                                  expected=self.expected([]))
        self.assertEqual(errors, [])

    def test_valid_stored_and_directory_entries_accepted(self):
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_STORED) as zf:
            zf.writestr("extension.json", self._manifest([]).decode())
            zf.writestr("main.js", "x")
            zf.writestr("assets/", "")
            zf.writestr("assets/data.txt", "hello")
        _, errors = v.inspect_cpm(io.BytesIO(buf.getvalue()),
                                  expected=self.expected([]))
        self.assertEqual(errors, [])


if __name__ == "__main__":
    unittest.main(verbosity=2)
