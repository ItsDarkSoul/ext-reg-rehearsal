#!/usr/bin/env python3
"""Validate Crest extension registry entries and .cpm packages.

The validator NEVER executes extension code and NEVER extracts untrusted
archives to disk. Packages are inspected in memory (zipfile) or via a
temporary unlinked file for streamed downloads.

Registry packages are downloaded only for versions that are new/changed
(--check-packages changed, the default) or all versions (--check-packages
all). Use --check-packages none for offline schema/semantic validation.

Exit status is non-zero when any error is found. Every error names the
offending file and field.
"""

from __future__ import annotations

import argparse
import binascii
import hashlib
import io
import json
import os
import posixpath
import re
import stat
import struct
import sys
import tempfile
import urllib.error
import urllib.parse
import urllib.request
import zipfile
import zlib
from datetime import datetime, timezone
from pathlib import Path

# --------------------------------------------------------------------------
# Constants
# --------------------------------------------------------------------------

CAPABILITIES = {
    "workspace:read",
    "workspace:write",
    "commands",
    "editor:read",
    "editor:edit",
    "editor:decorations",
    "terminal:exec",
    "network",
}

CATEGORIES = {"extension", "theme", "language", "lsp"}

MAX_DOWNLOAD_BYTES = 100 * 1024 * 1024  # 100 MB hard cap
MAX_ZIP_ENTRIES = 10_000
MAX_UNCOMPRESSED_BYTES = 500 * 1024 * 1024
MAX_ENTRY_UNCOMPRESSED_BYTES = 100 * 1024 * 1024
MAX_MANIFEST_BYTES = 1024 * 1024
MAX_EXPANSION_RATIO = 100
_STREAM_CHUNK_BYTES = 64 * 1024
DEFAULT_TIMEOUT_SECONDS = 30
REPO_ROOT = Path(__file__).resolve().parent.parent

_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*$")
_PUBLISHER_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]*$")
_TAG_RE = re.compile(r"^[a-z0-9][a-z0-9-]*$")
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_WINDOWS_DRIVE_RE = re.compile(r"^[A-Za-z]:")
_SEMVER_RE = re.compile(
    r"^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)"
    r"(?:-((?:0|[1-9]\d*|\d*[a-zA-Z-][0-9a-zA-Z-]*)(?:\.(?:0|[1-9]\d*|\d*[a-zA-Z-][0-9a-zA-Z-]*))*))?"
    r"(?:\+([0-9a-zA-Z-]+(?:\.[0-9a-zA-Z-]+)*))?$"
)
_DOWNLOAD_RE = re.compile(
    r"^https://github\.com/([^/\s]+)/([^/\s]+)/releases/download/([^/\s]+)/([^/\s]+\.cpm)$"
)
_GITHUB_OWNER_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?$")

# SPDX identifiers accepted in v1 (single IDs or AND/OR/WITH expressions of them).
SPDX_LICENSES = {
    "0BSD", "AFL-3.0", "AGPL-1.0-only", "AGPL-1.0-or-later", "AGPL-3.0-only",
    "AGPL-3.0-or-later", "Apache-1.1", "Apache-2.0", "Artistic-2.0", "BSD-1-Clause",
    "BSD-2-Clause", "BSD-2-Clause-Patent", "BSD-3-Clause", "BSD-3-Clause-Clear",
    "BSL-1.0", "CC-BY-1.0", "CC-BY-2.0", "CC-BY-2.5", "CC-BY-3.0", "CC-BY-4.0",
    "CC-BY-NC-4.0", "CC-BY-NC-SA-4.0", "CC-BY-ND-4.0", "CC-BY-SA-1.0", "CC-BY-SA-2.0",
    "CC-BY-SA-3.0", "CC-BY-SA-4.0", "CC0-1.0", "CDDL-1.0", "CDDL-1.1", "CECILL-2.1",
    "CPL-1.0", "ECL-2.0", "EFL-2.0", "EPL-1.0", "EPL-2.0", "EUPL-1.2", "GFDL-1.3-only",
    "GFDL-1.3-or-later", "GPL-1.0-only", "GPL-1.0-or-later", "GPL-2.0-only",
    "GPL-2.0-or-later", "GPL-3.0-only", "GPL-3.0-or-later", "ISC", "LGPL-2.0-only",
    "LGPL-2.0-or-later", "LGPL-2.1-only", "LGPL-2.1-or-later", "LGPL-3.0-only",
    "LGPL-3.0-or-later", "LiLiQ-R-1.1", "MIT", "MIT-0", "MPL-1.1", "MPL-2.0",
    "MPL-2.0-no-copyleft-exception", "MS-PL", "MS-RL", "NCSA", "OFL-1.1", "OSL-3.0",
    "PHP-3.01", "PostgreSQL", "Python-2.0", "Ruby", "Unicode-DFS-2016", "Unlicense",
    "UPL-1.0", "Vim", "W3C", "WTFPL", "Zlib", "ZPL-2.1",
}
_SPDX_OPERATORS = {"AND", "OR", "WITH"}

# SPDX exceptions accepted after WITH (subset covering common ecosystems).
SPDX_EXCEPTIONS = {
    "Autoconf-exception-2.0", "Autoconf-exception-3.0", "Bison-exception-1.24",
    "Bison-exception-2.2", "Bootloader-exception", "Classpath-exception-2.0",
    "CLISP-exception-2.0", "DigiRule-FOSS-exception", "FLTK-exception",
    "Font-exception-2.0", "GCC-exception-2.0", "GCC-exception-2.0-note",
    "GCC-exception-3.1", "GNAT-exception", "GNU-compiler-exception",
    "Libpri-OpenH323-exception", "Libtool-exception", "Linux-syscall-note",
    "LLVM-exception", "LZMA-exception", "OCaml-LGPL-linking-exception",
    "OpenJDK-assembly-exception-1.0", "openvpn-openssl-exception",
    "QPL-GPL-INRIA-exception", "SHL-2.0", "SHL-2.1", "Swift-exception",
    "Universal-FOSS-exception-1.0", "u-boot-exception-2.0", "wxWindows-exception-3.1",
}
# Deprecated SPDX ids allowed only in their "+" (or-later) form, e.g. GPL-2.0+.
_SPDX_DEPRECATED_PLUS_BASES = {
    "GPL-1.0", "GPL-2.0", "GPL-3.0", "LGPL-2.0", "LGPL-2.1", "LGPL-3.0", "AGPL-1.0",
    "AGPL-3.0", "GFDL-1.1", "GFDL-1.2", "GFDL-1.3",
}

# Reserved official namespace: bare identifiers and publisher prefixes.
RESERVED_BARE_IDS = {"crest", "crest-ide"}
RESERVED_ID_PREFIXES = ("crest.", "crest-ide.")
RESERVED_PUBLISHERS = {"crest", "crest-ide"}


def is_reserved_id(extension_id):
    lowered = str(extension_id).lower()
    return lowered in RESERVED_BARE_IDS or lowered.startswith(RESERVED_ID_PREFIXES)


# Entry identity fields frozen once published (see CONTRIBUTING.md for the
# deliberate maintainer process that may change them).
IMMUTABLE_ENTRY_FIELDS = ["name", "publisher", "license", "repository", "homepage"]

# Version fields that must never change once published (yanked may flip).
IMMUTABLE_VERSION_FIELDS = [
    "version",
    "publishedAt",
    "downloadUrl",
    "sha256",
    "sizeBytes",
    "manifestSchemaVersion",
    "capabilities",
    "minCrestVersion",
    "maxCrestVersion",
    "changelogUrl",
]

# Hosts a release-asset download may legitimately touch, initial URL or redirect.
ALLOWED_DOWNLOAD_HOSTS = {
    "github.com",
    "objects.githubusercontent.com",
    "release-assets.githubusercontent.com",
}


# --------------------------------------------------------------------------
# SemVer
# --------------------------------------------------------------------------

def parse_semver(text):
    """Return a precedence key tuple, or None if not valid SemVer."""
    if not isinstance(text, str):
        return None
    match = _SEMVER_RE.match(text)
    if not match:
        return None
    major, minor, patch = (int(match.group(1)), int(match.group(2)), int(match.group(3)))
    prerelease = match.group(4)
    if prerelease is None:
        pre_key = (1,)  # a release outranks any prerelease of the same core version
    else:
        parts = []
        for ident in prerelease.split("."):
            if ident.isdigit():
                parts.append((0, int(ident), ""))
            else:
                parts.append((1, 0, ident))
        pre_key = (0, tuple(parts))
    return (major, minor, patch, pre_key)


def semver_compare(a, b):
    """-1/0/1 by SemVer precedence (build metadata ignored). None-safe: invalid sorts last."""
    ka, kb = parse_semver(a), parse_semver(b)
    if ka is None or kb is None:
        return 0 if ka == kb else (-1 if ka is None else 1)
    return (ka > kb) - (ka < kb)


# --------------------------------------------------------------------------
# Small semantic helpers
# --------------------------------------------------------------------------

_SPDX_TOKEN_RE = re.compile(r"[A-Za-z0-9.+-]+|\(|\)")


def _spdx_license_ok(token):
    if token.endswith("+") and not token.endswith("++"):
        base = token[:-1]
        return base in SPDX_LICENSES or base in _SPDX_DEPRECATED_PLUS_BASES
    return token in SPDX_LICENSES


def validate_spdx(expr):
    """Parse an SPDX expression: or := and (OR and)*; and := primary (AND primary)*;
    primary := '(' expr ')' | license [WITH exception]. Balanced parens required,
    no stray characters (e.g. '/') allowed."""
    if not isinstance(expr, str) or not expr.strip():
        return False
    tokens = _SPDX_TOKEN_RE.findall(expr)
    # Reject characters the tokenizer skipped (/, comma, quotes, ...).
    if "".join(tokens) != re.sub(r"\s+", "", expr):
        return False
    pos = 0

    def peek():
        return tokens[pos] if pos < len(tokens) else None

    def parse_primary():
        nonlocal pos
        tok = peek()
        if tok is None:
            return False
        if tok == "(":
            pos += 1
            if not parse_or():
                return False
            if peek() != ")":
                return False
            pos += 1
            return True
        if tok in _SPDX_OPERATORS or tok == ")":
            return False
        if not _spdx_license_ok(tok):
            return False
        pos += 1
        if peek() == "WITH":
            pos += 1
            exc = peek()
            if exc is None or exc in _SPDX_OPERATORS or exc in ("(", ")"):
                return False
            if exc not in SPDX_EXCEPTIONS:
                return False
            pos += 1
        return True

    def parse_and():
        nonlocal pos
        if not parse_primary():
            return False
        while peek() == "AND":
            pos += 1
            if not parse_primary():
                return False
        return True

    def parse_or():
        nonlocal pos
        if not parse_and():
            return False
        while peek() == "OR":
            pos += 1
            if not parse_and():
                return False
        return True

    return parse_or() and pos == len(tokens)


_ISO8601_RE = re.compile(
    r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}(?::\d{2})?(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})$"
)


def parse_iso8601(text):
    if not isinstance(text, str) or not _ISO8601_RE.match(text):
        return None
    try:
        dt = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        return None
    return dt


def normalize_repository(url):
    """Return (owner, repo) lowercased for a GitHub repo URL, or None."""
    if not isinstance(url, str):
        return None
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme != "https" or parsed.hostname != "github.com":
        return None
    if parsed.username or parsed.password or parsed.port:
        return None
    # Canonical form only: https://github.com/<owner>/<repo>
    # (no trailing slash, no .git suffix, no query/fragment/escapes).
    if parsed.query or parsed.fragment:
        return None
    parts = parsed.path.split("/")
    if len(parts) != 3 or parts[0] != "" or not parts[1] or not parts[2]:
        return None
    owner, repo = parts[1], parts[2]
    if repo.endswith(".git") or repo in (".", "..") or "%" in repo or "%" in owner:
        return None
    if not _GITHUB_OWNER_RE.match(owner):
        return None
    return (owner.lower(), repo.lower())


def parse_download_url(url):
    """Return dict(owner, repo, tag, filename) lowercased owner/repo, or None."""
    if not isinstance(url, str):
        return None
    match = _DOWNLOAD_RE.match(url)
    if not match:
        return None
    owner, repo, tag, filename = match.groups()
    if "%2f" in filename.lower() or "%5c" in filename.lower():
        return None
    decoded = urllib.parse.unquote(filename)
    if "/" in decoded or "\\" in decoded or ".." in decoded.split("."):
        return None
    return {"owner": owner.lower(), "repo": repo.lower(), "tag": tag, "filename": filename}


def is_safe_relative_path(path):
    if not isinstance(path, str) or not path.strip():
        return False
    if "\\" in path or _WINDOWS_DRIVE_RE.match(path) or path.startswith("/"):
        return False
    return ".." not in path.split("/")


def is_valid_id(extension_id):
    if not isinstance(extension_id, str) or not _ID_RE.match(extension_id):
        return False
    if ".." in extension_id or extension_id.endswith((".", "-", "_")):
        return False
    return all(segment for segment in extension_id.split("."))


# --------------------------------------------------------------------------
# Registry entry validation
# --------------------------------------------------------------------------

def load_schema(schema_path):
    from jsonschema import Draft202012Validator, FormatChecker

    schema = json.loads(Path(schema_path).read_text(encoding="utf-8"))
    Draft202012Validator.check_schema(schema)
    # format keywords (date-time) are assertions only with a FormatChecker;
    # falls back gracefully if the format extras are not installed.
    return Draft202012Validator(schema, format_checker=FormatChecker())


def schema_errors(validator, entry, filename):
    errors = []
    for err in sorted(validator.iter_errors(entry), key=lambda e: list(e.absolute_path)):
        loc = ".".join(str(p) for p in err.absolute_path) or "<root>"
        errors.append(f"{filename}: {loc}: {err.message}")
    return errors


def validate_entry_semantics(entry, filename, *, is_new=True, allow_crest_namespace=False, is_changed=None):
    """Semantic checks beyond the JSON schema. Returns a list of error strings.

    is_changed defaults to is_new (standalone use); run_validation passes
    whether the entry differs from the base branch, so unauthorized edits to
    existing official-namespace entries are rejected too.
    """
    errors = []
    stem = Path(filename).stem
    ext_id = entry.get("id", "")
    restricted = is_new if is_changed is None else is_changed

    if not is_valid_id(ext_id):
        errors.append(f"{filename}: id: invalid extension ID {ext_id!r} (expected [A-Za-z0-9._-]+, no empty dot segments)")
    if stem != ext_id:
        errors.append(f"{filename}: id: filename stem {stem!r} does not match extension ID {ext_id!r}")

    publisher = entry.get("publisher", "")
    publisher_lower = publisher.lower() if isinstance(publisher, str) else ""
    reserved_id = is_reserved_id(ext_id)
    if publisher_lower in RESERVED_PUBLISHERS and not reserved_id:
        errors.append(
            f"{filename}: publisher: {publisher!r} is reserved for official Crest extensions "
            "(reserved publishers may only publish under crest.* / crest-ide.* IDs)"
        )
    if restricted and reserved_id and not allow_crest_namespace:
        errors.append(
            f"{filename}: id: the 'crest.*' / 'crest-ide.*' namespace (including bare 'crest' / 'crest-ide') "
            "is reserved for official Crest extensions; community submissions must use their own publisher prefix, "
            "and fork PRs may not modify existing official entries"
        )

    if not validate_spdx(entry.get("license", "")):
        errors.append(f"{filename}: license: {entry.get('license')!r} is not a recognized SPDX identifier or expression")

    repo = normalize_repository(entry.get("repository", ""))
    if repo is None:
        errors.append(f"{filename}: repository: must be https://github.com/<owner>/<repo>")

    homepage = entry.get("homepage")
    if homepage is not None:
        parsed = urllib.parse.urlparse(homepage)
        if parsed.scheme != "https" or not parsed.hostname or parsed.username:
            errors.append(f"{filename}: homepage: must be an https URL without credentials")

    versions = entry.get("versions") or []
    seen_precedence = {}
    prev_key = None
    for i, ver in enumerate(versions):
        if not isinstance(ver, dict):
            continue
        loc = f"{filename}: versions[{i}]"
        version = ver.get("version")
        key = parse_semver(version)
        if key is None:
            errors.append(f"{loc}.version: invalid SemVer {version!r}")
            continue
        if key in seen_precedence:
            errors.append(f"{loc}.version: duplicate version {version!r} (precedence-equal to versions[{seen_precedence[key]}])")
        seen_precedence[key] = i
        if prev_key is not None and not (prev_key > key):
            errors.append(f"{loc}.version: versions must be in strictly descending SemVer order (downgrade or disorder detected)")
        prev_key = key

        published = parse_iso8601(ver.get("publishedAt"))
        if published is None or published.tzinfo is None:
            errors.append(f"{loc}.publishedAt: must be an ISO-8601 date-time with timezone, got {ver.get('publishedAt')!r}")

        parsed_url = parse_download_url(ver.get("downloadUrl", ""))
        if parsed_url is None:
            errors.append(
                f"{loc}.downloadUrl: must be https://github.com/<owner>/<repo>/releases/download/v<version>/<file>.cpm, got {ver.get('downloadUrl')!r}"
            )
        else:
            if parsed_url["tag"] != f"v{version}":
                errors.append(f"{loc}.downloadUrl: release tag {parsed_url['tag']!r} must be strictly 'v{version}'")
            if repo is not None and (parsed_url["owner"], parsed_url["repo"]) != repo:
                errors.append(
                    f"{loc}.downloadUrl: release repository {parsed_url['owner']}/{parsed_url['repo']} "
                    f"does not match declared repository {repo[0]}/{repo[1]}"
                )

        if not _SHA256_RE.match(str(ver.get("sha256", ""))):
            errors.append(f"{loc}.sha256: must be 64 lowercase hex characters")

        size = ver.get("sizeBytes")
        if isinstance(size, int) and size > MAX_DOWNLOAD_BYTES:
            errors.append(f"{loc}.sizeBytes: {size} exceeds the {MAX_DOWNLOAD_BYTES}-byte (100 MB) package limit")

        for cap in ver.get("capabilities") or []:
            if cap not in CAPABILITIES:
                errors.append(f"{loc}.capabilities: unknown capability {cap!r} (supported: {sorted(CAPABILITIES)})")

        min_key = parse_semver(ver.get("minCrestVersion"))
        if min_key is None:
            errors.append(f"{loc}.minCrestVersion: invalid SemVer {ver.get('minCrestVersion')!r}")
        max_version = ver.get("maxCrestVersion")
        if max_version is not None:
            max_key = parse_semver(max_version)
            if max_key is None:
                errors.append(f"{loc}.maxCrestVersion: invalid SemVer {max_version!r}")
            elif min_key is not None and max_key < min_key:
                errors.append(f"{loc}.maxCrestVersion: must be >= minCrestVersion")

        changelog = urllib.parse.urlparse(str(ver.get("changelogUrl", "")))
        if changelog.scheme != "https" or not changelog.hostname or changelog.username:
            errors.append(f"{loc}.changelogUrl: must be an https URL without credentials")

    return errors


def load_registry_dir(registry_dir):
    """Load registry/*.json. Returns ({id: entry}, [errors], {id: filename})."""
    registry_dir = Path(registry_dir)
    entries, errors, filenames = {}, [], {}
    seen_lower = {}
    if not registry_dir.is_dir():
        return entries, [f"{registry_dir}: registry directory does not exist"], filenames
    for path in sorted(registry_dir.glob("*.json")):
        try:
            entry = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            errors.append(f"{path.name}: invalid JSON: {exc}")
            continue
        if not isinstance(entry, dict):
            errors.append(f"{path.name}: <root>: registry entry must be a JSON object")
            continue
        ext_id = entry.get("id", "")
        lower = str(ext_id).lower()
        if lower in seen_lower:
            errors.append(f"{path.name}: id: duplicate extension ID {ext_id!r} (case-insensitive match with {seen_lower[lower]})")
            continue
        seen_lower[lower] = path.name
        entries[ext_id] = entry
        filenames[ext_id] = path.name
    return entries, errors, filenames


def compare_immutable(base_entry, new_entry, filename, *, allow_metadata_change=False):
    """Published versions may be yanked or appended to, never edited/removed.

    Entry identity fields (IMMUTABLE_ENTRY_FIELDS) are likewise frozen unless
    allow_metadata_change is set by the deliberate maintainer process
    (trusted-infra label / dispatch input — see CONTRIBUTING.md).
    """
    errors = []
    if not allow_metadata_change:
        for field in IMMUTABLE_ENTRY_FIELDS:
            if base_entry.get(field) != new_entry.get(field):
                errors.append(
                    f"{filename}: {field}: published extension identity is immutable "
                    f"(was {base_entry.get(field)!r}, now {new_entry.get(field)!r}); "
                    "metadata changes require the maintainer process in CONTRIBUTING.md"
                )
    base_versions = {v.get("version"): v for v in base_entry.get("versions") or [] if isinstance(v, dict)}
    new_versions = {v.get("version"): v for v in new_entry.get("versions") or [] if isinstance(v, dict)}

    for version, base_ver in base_versions.items():
        new_ver = new_versions.get(version)
        if new_ver is None:
            errors.append(f"{filename}: versions: published version {version} was removed; yank it instead of deleting")
            continue
        for field in IMMUTABLE_VERSION_FIELDS:
            if base_ver.get(field) != new_ver.get(field):
                errors.append(
                    f"{filename}: versions[{version}].{field}: published version data is immutable "
                    f"(was {base_ver.get(field)!r}, now {new_ver.get(field)!r}); yank and append a new version instead"
                )

    if base_versions:
        max_base = max(base_versions.keys(), key=lambda v: parse_semver(v) or ())
        for version in new_versions:
            if version not in base_versions and semver_compare(version, max_base) <= 0:
                errors.append(
                    f"{filename}: versions: new version {version} is not greater than the "
                    f"already-published {max_base} (version downgrade/regression rejected)"
                )
    return errors


def compare_registries(base_entries, new_entries, new_filenames, *, allow_extension_removal=False,
                       allow_metadata_change=False):
    errors = []
    new_ids_lower = {i.lower(): i for i in new_entries}
    for base_id in base_entries:
        if base_id.lower() not in new_ids_lower and not allow_extension_removal:
            errors.append(
                f"{base_id}.json: extension was removed; published extensions must be yanked, not deleted "
                "(maintainer takedown: re-run with --allow-extension-removal)"
            )
    for ext_id, entry in new_entries.items():
        fname = new_filenames.get(ext_id, f"{ext_id}.json")
        base_entry = base_entries.get(ext_id)
        if base_entry is not None:
            errors.extend(compare_immutable(base_entry, entry, fname,
                                            allow_metadata_change=allow_metadata_change))
    return errors


# --------------------------------------------------------------------------
# .cpm package inspection (never extracts, never executes)
# --------------------------------------------------------------------------

def _stream_entry_actual_size(zf, info, *, max_entry_bytes, max_total_bytes, running_total):
    """Stream-decompress one entry, counting ACTUAL bytes (never trusting the
    central-directory file_size) and forcing CRC verification at EOF.
    Returns (actual_size, error_or_None). Never buffers the entry in memory.
    """
    actual = 0
    try:
        with zf.open(info, "r") as fh:
            while True:
                chunk = fh.read(_STREAM_CHUNK_BYTES)
                if not chunk:
                    break
                actual += len(chunk)
                if actual > max_entry_bytes:
                    return actual, f"entry {info.filename!r} decompresses beyond the {max_entry_bytes}-byte per-entry limit"
                if running_total + actual > max_total_bytes:
                    return actual, f"package decompresses beyond the {max_total_bytes}-byte aggregate limit"
    except (RuntimeError, zipfile.BadZipFile, OSError, EOFError, ValueError, zlib.error, Exception) as exc:  # noqa: BLE001
        # zipfile surfaces malformed archives as BadZipFile/RuntimeError and
        # codec failures as zlib/lzma/bz2 errors; all mean "reject this entry".
        # (Exception is caught deliberately: an untrusted archive must never
        # crash the validator with a traceback instead of a clean rejection.)
        return actual, f"entry {info.filename!r} failed integrity/decompression check: {exc}"
    return actual, None


def inspect_zip(zf, *, max_entries=MAX_ZIP_ENTRIES, max_uncompressed=MAX_UNCOMPRESSED_BYTES,
                max_ratio=MAX_EXPANSION_RATIO, max_entry_bytes=MAX_ENTRY_UNCOMPRESSED_BYTES):
    """Return (entry_names_normalized_set, errors).

    Every non-directory entry is stream-decompressed and CRC-verified.
    Size limits are enforced on ACTUAL decompressed bytes, so forged
    central-directory sizes cannot hide expansion.
    """
    errors = []
    infos = zf.infolist()
    if len(infos) > max_entries:
        errors.append(f"package: {len(infos)} entries exceeds the limit of {max_entries}")

    names = set()
    seen_exact, seen_lower = {}, {}
    total_compressed = 0
    total_actual = 0
    aggregate_reported = False
    for info in infos:
        raw = info.filename
        total_compressed += info.compress_size

        if info.flag_bits & 0x1:
            errors.append(f"package: entry {raw!r} is encrypted")
        mode = info.external_attr >> 16
        ftype = stat.S_IFMT(mode) if mode else 0
        if ftype == stat.S_IFLNK:
            errors.append(f"package: entry {raw!r} is a symlink")
        elif ftype not in (0, stat.S_IFREG, stat.S_IFDIR):
            errors.append(f"package: entry {raw!r} has unsupported file type {oct(ftype)}")

        unsafe_path = False
        if "\\" in raw or raw.startswith("/") or _WINDOWS_DRIVE_RE.match(raw):
            errors.append(f"package: entry path {raw!r} is absolute or uses backslashes")
            unsafe_path = True
        parts = [p for p in raw.split("/") if p not in ("", ".")]
        if ".." in parts:
            errors.append(f"package: entry path {raw!r} contains path traversal ('..')")
            unsafe_path = True
        normalized = "/".join(parts) if not unsafe_path else ""
        if normalized:
            if normalized in seen_exact:
                errors.append(f"package: duplicate entry path {raw!r}")
            if normalized.lower() in seen_lower and normalized not in seen_exact:
                errors.append(f"package: entry path {raw!r} duplicates {seen_lower[normalized.lower()]!r} (case-insensitive)")
            seen_exact[normalized] = raw
            seen_lower[normalized.lower()] = raw
            names.add(normalized)

        if info.is_dir():
            continue
        if info.file_size > max_entry_bytes:
            errors.append(
                f"package: entry {raw!r} declared size {info.file_size} exceeds the {max_entry_bytes}-byte per-entry limit"
            )
            continue
        actual, stream_error = _stream_entry_actual_size(
            zf, info,
            max_entry_bytes=max_entry_bytes,
            max_total_bytes=max_uncompressed,
            running_total=total_actual,
        )
        total_actual += actual
        if stream_error:
            if "aggregate limit" in stream_error:
                if not aggregate_reported:
                    errors.append(f"package: {stream_error}")
                    aggregate_reported = True
            else:
                errors.append(f"package: {stream_error}")

    if total_compressed > 0 and total_actual >= 1_000_000:
        ratio = total_actual / total_compressed
        if ratio > max_ratio:
            errors.append(f"package: suspicious expansion ratio {ratio:.1f}x (>{max_ratio}x); possible zip bomb")
    return names, errors


def _zip64_extra_sizes(extra, file_size, comp_size):
    """Resolve ZIP64 placeholder sizes from a local-header extra field."""
    pos = 0
    while pos + 4 <= len(extra):
        field_id, field_size = struct.unpack_from("<HH", extra, pos)
        pos += 4
        body = extra[pos:pos + field_size]
        if field_id == 0x0001:
            offset = 0
            needed = (8 if file_size == 0xFFFFFFFF else 0) + (8 if comp_size == 0xFFFFFFFF else 0)
            if len(body) < needed:
                raise ValueError("truncated ZIP64 extra field")
            if file_size == 0xFFFFFFFF:
                file_size = struct.unpack_from("<Q", body, offset)[0]
                offset += 8
            if comp_size == 0xFFFFFFFF:
                comp_size = struct.unpack_from("<Q", body, offset)[0]
            break
        pos += field_size
    return file_size, comp_size


def _scan_local_entries(fh, max_decompressed=MAX_UNCOMPRESSED_BYTES):
    """Sequential local-file-header scan (the interpretation a streaming
    extractor such as Java ZipInputStream/Crest's installer uses), kept
    independent of the central directory. Returns (entries, errors, end_pos,
    total_size) where end_pos is the offset just past the last local entry
    (or past the offending structure on error). Data-descriptor entries
    (flag bit 3) are supported for DEFLATE by decompressing to find the
    stream end (output is counted/discarded, capped); stored+descriptor
    entries are rejected as ambiguous.
    """
    entries, errors = [], []
    try:
        fh.seek(0, 2)
        total = fh.tell()
    except Exception as exc:
        return entries, [f"package: cannot scan archive structure: {exc}"], 0, 0

    pos = 0
    scanned_decompressed = 0
    stop = False
    while not stop:
        fh.seek(pos)
        sig = fh.read(4)
        if sig == b"PK\x01\x02":
            break
        if sig == b"PK\x05\x06":
            if pos != 0:
                errors.append(f"package: sequential scan found end-of-central-directory at offset {pos} before any central directory")
            break
        if sig != b"PK\x03\x04":
            errors.append(f"package: sequential scan expected a local file header at offset {pos}, found {sig!r}")
            break
        fh.seek(pos)
        hdr = fh.read(30)
        if len(hdr) < 30:
            errors.append(f"package: truncated local file header at offset {pos}")
            break
        (_sig, _ver, flag, method, _mt, _md, crc, comp_size, file_size,
         name_len, extra_len) = struct.unpack("<IHHHHHIIIHH", hdr)
        name_bytes = fh.read(name_len)
        extra = fh.read(extra_len)
        if len(name_bytes) < name_len or len(extra) < extra_len:
            errors.append(f"package: truncated local file header fields at offset {pos}")
            break
        try:
            name = name_bytes.decode("utf-8") if flag & 0x800 else name_bytes.decode("cp437")
        except UnicodeDecodeError as exc:
            errors.append(f"package: undecodable entry name at offset {pos}: {exc}")
            break
        is_zip64 = file_size == 0xFFFFFFFF or comp_size == 0xFFFFFFFF
        try:
            file_size, comp_size = _zip64_extra_sizes(extra, file_size, comp_size)
        except (ValueError, struct.error) as exc:
            errors.append(f"package: malformed ZIP64 extra field for entry {name!r} at offset {pos}: {exc}")
            break
        data_start = pos + 30 + name_len + extra_len
        if flag & 0x08:
            # Data descriptor: sizes/CRC in the local header are unreliable
            # (often zero); locate the stream end by decompressing.
            if method != 8:
                errors.append(
                    f"package: entry {name!r} uses a data descriptor with compression method {method}; "
                    "only DEFLATE data descriptors are supported"
                )
                break
            decompressor = zlib.decompressobj(-15)
            fed = produced = 0
            actual_crc = 0
            fh.seek(data_start)
            try:
                while not decompressor.eof:
                    chunk = fh.read(_STREAM_CHUNK_BYTES)
                    if not chunk:
                        raise EOFError("truncated DEFLATE stream")
                    fed += len(chunk)
                    out = decompressor.decompress(chunk)
                    produced += len(out)
                    actual_crc = binascii.crc32(out, actual_crc)
                    if scanned_decompressed + produced > max_decompressed:
                        errors.append(f"package: decompression during sequential scan exceeds the {max_decompressed}-byte limit at entry {name!r}")
                        stop = True
                        break
            except Exception as exc:
                errors.append(f"package: cannot scan data-descriptor entry {name!r}: {exc}")
                stop = True
                break
            if stop:
                break
            consumed = fed - len(decompressor.unused_data)
            data_end = data_start + consumed
            # Parse the trailing descriptor (signature optional).
            width = 8 if is_zip64 else 4
            fh.seek(data_end)
            peek = fh.read(4)
            desc_start = data_end + (4 if peek == b"PK\x07\x08" else 0)
            fh.seek(desc_start)
            desc = fh.read(3 * width)
            if len(desc) < 3 * width:
                errors.append(f"package: truncated data descriptor for entry {name!r}")
                break
            if width == 8:
                desc_crc, desc_comp, desc_file = struct.unpack("<QQQ", desc)
            else:
                desc_crc, desc_comp, desc_file = struct.unpack("<III", desc)
            if desc_crc != actual_crc or desc_comp != consumed or desc_file != produced:
                errors.append(
                    f"package: data descriptor for entry {name!r} disagrees with its DEFLATE stream "
                    f"(descriptor crc={desc_crc:#x} comp={desc_comp} uncomp={desc_file}; "
                    f"actual crc={actual_crc & 0xFFFFFFFF:#x} comp={consumed} uncomp={produced})"
                )
            scanned_decompressed += produced
            entries.append({
                "offset": pos, "name": name, "flag": flag, "method": method,
                "crc": desc_crc, "comp_size": consumed, "file_size": produced,
            })
            pos = data_end + (4 if peek == b"PK\x07\x08" else 0) + 3 * width
        else:
            data_end = data_start + comp_size
            if data_end > total:
                errors.append(
                    f"package: entry {name!r} at offset {pos} extends past end of archive "
                    f"(data ends {data_end}, archive size {total})"
                )
                break
            entries.append({
                "offset": pos, "name": name, "flag": flag, "method": method,
                "crc": crc, "comp_size": comp_size, "file_size": file_size,
            })
            pos = data_end
        if len(entries) > MAX_ZIP_ENTRIES + 1:
            errors.append(f"package: sequential scan found more than {MAX_ZIP_ENTRIES} local entries")
            break

    # The end-of-central-directory record must terminate exactly at EOF
    # (trailing junk is invisible to sequential parsers but not to
    # central-directory parsers searching backwards).
    if total >= 22:
        tail_len = min(total, 22 + 65535)
        fh.seek(total - tail_len)
        tail = fh.read(tail_len)
        idx = tail.rfind(b"PK\x05\x06")
        if idx < 0:
            errors.append("package: no end-of-central-directory record found")
        elif idx + 22 > len(tail):
            errors.append("package: truncated end-of-central-directory record")
        else:
            comment_len = struct.unpack_from("<H", tail, idx + 20)[0]
            eocd_end = (total - tail_len) + idx + 22 + comment_len
            if eocd_end != total:
                errors.append(
                    f"package: trailing data after end-of-central-directory record ({total - eocd_end} bytes ignored by central-directory parsers)"
                )
    return entries, errors, pos, total


def _compare_local_central(scan_entries, infos, central_start, scan_end):
    """Single-consistent-interpretation policy: the sequential local view and
    the central-directory view must agree exactly, entry by entry, in order.
    Any disagreement means two correct parsers can extract different
    archives from the same bytes, so the package is rejected."""
    errors = []
    if len(scan_entries) != len(infos):
        local_names = [e["name"] for e in scan_entries]
        central_names = [i.filename for i in infos]
        errors.append(
            f"package: central directory lists {len(infos)} entries {central_names!r} but sequential "
            f"local scan found {len(scan_entries)} entries {local_names!r}; sequential and "
            "central-directory parsers would extract different archives"
        )
    for i, (lent, cent) in enumerate(zip(scan_entries, infos)):
        checks = [
            ("name", lent["name"], cent.filename),
            ("method", lent["method"], cent.compress_type),
            ("flags", lent["flag"], cent.flag_bits),
            ("crc", lent["crc"], cent.CRC),
            ("compressed size", lent["comp_size"], cent.compress_size),
            ("uncompressed size", lent["file_size"], cent.file_size),
            ("local header offset", lent["offset"], cent.header_offset),
        ]
        for label, local_val, central_val in checks:
            if local_val != central_val:
                errors.append(
                    f"package: local/central mismatch at entry {i} ({cent.filename!r}): "
                    f"{label} local={local_val!r} central={central_val!r}"
                )
    if scan_end != central_start:
        errors.append(
            f"package: sequential entries end at offset {scan_end} but the central directory "
            f"starts at {central_start} (gap, overlap, or hidden entries)"
        )
    return errors


def _open_scan_handle(source):
    """Return (seekable_binary_handle, close_when_done) for the raw scan."""
    if isinstance(source, (bytes, bytearray, memoryview)):
        return io.BytesIO(bytes(source)), True
    if isinstance(source, (str, os.PathLike)):
        return open(source, "rb"), True
    return source, False


def _manifest_paths(manifest):
    """Yield (field_name, path) for paths referenced by the manifest.
    Defensive against malformed types: non-dict/non-list structures are
    skipped here and reported as errors by inspect_cpm's structure checks."""
    if not isinstance(manifest, dict):
        return
    for field in ("main", "icon"):
        value = manifest.get(field)
        if isinstance(value, str) and value:
            yield field, value
    contributes = manifest.get("contributes")
    if not isinstance(contributes, dict):
        return
    languages = contributes.get("languages")
    if isinstance(languages, list):
        for i, lang in enumerate(languages):
            if isinstance(lang, dict):
                for key in ("grammar", "highlights", "configuration"):
                    value = lang.get(key)
                    if isinstance(value, str) and value:
                        yield f"contributes.languages[{i}].{key}", value
    themes = contributes.get("themes")
    if isinstance(themes, list):
        for i, theme in enumerate(themes):
            if isinstance(theme, dict):
                value = theme.get("path")
                if isinstance(value, str) and value:
                    yield f"contributes.themes[{i}].path", value


class _ManifestTooLarge(Exception):
    pass


def _read_bounded(zf, name, limit):
    """Read an archive entry counting ACTUAL decompressed bytes; raise
    _ManifestTooLarge past `limit` instead of buffering unbounded output.
    CRC is verified by zipfile when the stream reaches EOF."""
    parts, total = [], 0
    with zf.open(name, "r") as fh:
        while True:
            chunk = fh.read(_STREAM_CHUNK_BYTES)
            if not chunk:
                break
            total += len(chunk)
            if total > limit:
                raise _ManifestTooLarge(name)
            parts.append(chunk)
    return b"".join(parts)


def inspect_cpm(source, *, expected=None, **zip_limits):
    """Inspect a .cpm (bytes, BytesIO, or path). Returns (manifest_dict_or_None, errors).

    `expected` may contain id, name, version, manifestSchemaVersion, capabilities
    to compare against the registry entry.
    """
    errors = []
    try:
        zf = zipfile.ZipFile(source)
    except Exception as exc:  # malformed archives raise BadZipFile/struct/EOF flavors
        return None, [f"package: not a readable .cpm/ZIP archive: {exc}"]

    # Sequential local-header scan (independent of the central directory),
    # reconciled entry-by-entry below: the archive is only acceptable if
    # both parser views describe exactly the same entries at the same
    # offsets with the same metadata.
    scan_errors = []
    try:
        scan_fh, scan_own = _open_scan_handle(source)
        try:
            scan_entries, scan_errs, scan_end, _total = _scan_local_entries(
                scan_fh, max_decompressed=zip_limits.get("max_uncompressed", MAX_UNCOMPRESSED_BYTES)
            )
            scan_errors = scan_errs + _compare_local_central(
                scan_entries, zf.infolist(), zf.start_dir, scan_end
            )
        finally:
            if scan_own:
                scan_fh.close()
    except Exception as exc:
        scan_errors = [f"package: sequential local-header scan failed: {exc}"]

    with zf:
        names, errors = inspect_zip(zf, **zip_limits)
        errors = scan_errors + errors

        flat, nested = "extension.json", "extension/extension.json"
        if flat in names and nested in names:
            errors.append("package: both flat and extension/extension.json manifests present (ambiguous layout)")
            return None, errors
        if nested in names:
            manifest_name, root = nested, "extension/"
        elif flat in names:
            manifest_name, root = flat, ""
        else:
            errors.append("package: missing extension.json manifest (flat or extension/extension.json)")
            return None, errors

        # Read the manifest through a bounded stream (actual bytes counted,
        # not the forgeable header size); CRC is verified at EOF.
        try:
            raw = _read_bounded(zf, manifest_name, MAX_MANIFEST_BYTES)
        except _ManifestTooLarge:
            return None, errors + [f"package: extension.json exceeds the {MAX_MANIFEST_BYTES}-byte manifest limit"]
        except Exception as exc:
            return None, errors + [f"package: extension.json could not be read ({exc})"]
        try:
            manifest = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            return None, errors + [f"package: extension.json is not valid UTF-8 JSON: {exc}"]
        if not isinstance(manifest, dict):
            return None, errors + ["package: extension.json must be a JSON object"]

        schema_version = manifest.get("schemaVersion", 1)
        if schema_version != 1:
            errors.append(f"package: manifest schemaVersion {schema_version!r} is unsupported (expected 1)")
        if not is_valid_id(manifest.get("id", "")):
            errors.append(f"package: manifest id {manifest.get('id')!r} is invalid")
        if not str(manifest.get("name", "")).strip():
            errors.append("package: manifest name is required")
        if parse_semver(str(manifest.get("version", ""))) is None:
            errors.append(f"package: manifest version {manifest.get('version')!r} is not valid SemVer")

        # Structural type checks (malformed manifests must yield actionable
        # errors, never an unhandled exception).
        caps_raw = manifest.get("capabilities")
        caps_list = caps_raw if isinstance(caps_raw, list) else None
        if caps_raw is not None and caps_list is None:
            errors.append("package: manifest capabilities must be an array of strings")
        for cap in caps_list or []:
            if not isinstance(cap, str) or cap not in CAPABILITIES:
                errors.append(f"package: manifest declares unknown capability {cap!r}")
        for field in ("main", "icon"):
            if field in manifest and manifest[field] is not None and not isinstance(manifest[field], str):
                errors.append(f"package: manifest {field} must be a string path")
        contributes = manifest.get("contributes")
        if contributes is not None:
            if not isinstance(contributes, dict):
                errors.append("package: manifest contributes must be an object")
            else:
                for key in ("commands", "languages", "themes"):
                    value = contributes.get(key)
                    if value is not None and not isinstance(value, list):
                        errors.append(f"package: manifest contributes.{key} must be an array")
                    elif isinstance(value, list):
                        for i, item in enumerate(value):
                            if not isinstance(item, dict):
                                errors.append(f"package: manifest contributes.{key}[{i}] must be an object")
        for field, path in _manifest_paths(manifest):
            if not is_safe_relative_path(path):
                errors.append(f"package: manifest {field} path {path!r} is unsafe (must be a relative path without '..')")
            elif posixpath.normpath(root + path) not in names:
                errors.append(f"package: manifest {field} path {path!r} does not exist in the package")

        if expected:
            checks = [
                ("id", manifest.get("id"), expected.get("id")),
                ("name", manifest.get("name"), expected.get("name")),
                ("version", manifest.get("version"), expected.get("version")),
                ("schemaVersion", schema_version, expected.get("manifestSchemaVersion")),
            ]
            for field, got, want in checks:
                if want is not None and got != want:
                    errors.append(f"package: manifest {field} {got!r} does not match registry value {want!r}")
            if expected.get("capabilities") is not None:
                manifest_caps = manifest.get("capabilities")
                valid_caps = (
                    isinstance(manifest_caps, list)
                    and all(isinstance(c, str) for c in manifest_caps)
                )
                if not valid_caps or set(manifest_caps) != set(expected["capabilities"]):
                    shown = sorted(manifest_caps) if valid_caps else manifest_caps
                    errors.append(
                        f"package: manifest capabilities {shown!r} "
                        f"do not match registry capabilities {sorted(expected['capabilities'])}"
                    )
        return manifest, errors


def verify_package_bytes(data, version_entry, entry, **inspect_kwargs):
    """Offline helper (used by tests): check size, SHA-256, and manifest."""
    errors = []
    if len(data) > MAX_DOWNLOAD_BYTES:
        errors.append(f"package: size {len(data)} bytes exceeds the {MAX_DOWNLOAD_BYTES}-byte (100 MB) limit")
    if len(data) != version_entry.get("sizeBytes"):
        errors.append(f"package: size {len(data)} does not match registry sizeBytes {version_entry.get('sizeBytes')}")
    digest = hashlib.sha256(data).hexdigest()
    if digest != version_entry.get("sha256"):
        errors.append(f"package: SHA-256 {digest} does not match registry sha256 {version_entry.get('sha256')}")
    _, zip_errors = inspect_cpm(
        io.BytesIO(data),
        expected={
            "id": entry.get("id"),
            "name": entry.get("name"),
            "version": version_entry.get("version"),
            "manifestSchemaVersion": version_entry.get("manifestSchemaVersion"),
            "capabilities": version_entry.get("capabilities"),
        },
        **inspect_kwargs,
    )
    return errors + zip_errors


# --------------------------------------------------------------------------
# Safe streaming download
# --------------------------------------------------------------------------

def _validate_download_url(url):
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme != "https":
        raise ValueError(f"download URL {url!r}: scheme must be https")
    if parsed.username or parsed.password:
        raise ValueError(f"download URL {url!r}: credentials in URL are not allowed")
    if parsed.port not in (None, 443):
        raise ValueError(f"download URL {url!r}: non-standard port {parsed.port} is not allowed")
    if (parsed.hostname or "") not in ALLOWED_DOWNLOAD_HOSTS:
        raise ValueError(f"download URL {url!r}: host {parsed.hostname!r} is not allowed (GitHub release hosts only)")


class _SafeRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Validate every redirect hop; never forwards credentials (none are set)."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        _validate_download_url(newurl)
        new_req = super().redirect_request(req, fp, code, msg, headers, newurl)
        if new_req is not None:
            # Strip any credential-bearing headers defensively.
            for header in ("Authorization", "Cookie", "Proxy-Authorization"):
                try:
                    new_req.remove_header(header)
                except Exception:
                    pass
        return new_req


def download_package(url, *, max_bytes=MAX_DOWNLOAD_BYTES, timeout=DEFAULT_TIMEOUT_SECONDS):
    """Stream a release asset to an unlinked temp file.

    Returns (tempfile, sha256_hex, size). Caller closes/removes tempfile.
    Raises ValueError/URLError/OSError on any policy or network failure.
    """
    _validate_download_url(url)
    opener = urllib.request.build_opener(_SafeRedirectHandler())
    request = urllib.request.Request(
        url,
        headers={"User-Agent": "crest-extensions-registry-validator/1.0", "Accept": "application/octet-stream"},
    )
    digest = hashlib.sha256()
    size = 0
    tmp = tempfile.TemporaryFile(prefix="crest-cpm-")
    try:
        with opener.open(request, timeout=timeout) as response:
            _validate_download_url(response.geturl())
            length = response.headers.get("Content-Length")
            if length and int(length) > max_bytes:
                raise ValueError(f"download exceeds the {max_bytes}-byte (100 MB) limit (Content-Length: {length})")
            while True:
                chunk = response.read(1024 * 1024)
                if not chunk:
                    break
                size += len(chunk)
                if size > max_bytes:
                    raise ValueError(f"download exceeds the {max_bytes}-byte (100 MB) limit")
                digest.update(chunk)
                tmp.write(chunk)
    except BaseException:
        tmp.close()
        raise
    tmp.seek(0)
    return tmp, digest.hexdigest(), size


def check_downloaded_package(url, version_entry, entry, *, timeout=DEFAULT_TIMEOUT_SECONDS,
                             max_bytes=MAX_DOWNLOAD_BYTES):
    errors = []
    try:
        tmp, digest, size = download_package(url, max_bytes=max_bytes, timeout=timeout)
    except (ValueError, urllib.error.URLError, OSError) as exc:
        return [f"{entry.get('id')}.json: versions[{version_entry.get('version')}].downloadUrl: download failed: {exc}"]
    with tmp:
        if size != version_entry.get("sizeBytes"):
            errors.append(f"package ({url}): size {size} does not match registry sizeBytes {version_entry.get('sizeBytes')}")
        if digest != version_entry.get("sha256"):
            errors.append(f"package ({url}): SHA-256 {digest} does not match registry sha256 {version_entry.get('sha256')}")
        _, zip_errors = inspect_cpm(
            tmp,
            expected={
                "id": entry.get("id"),
                "name": entry.get("name"),
                "version": version_entry.get("version"),
                "manifestSchemaVersion": version_entry.get("manifestSchemaVersion"),
                "capabilities": version_entry.get("capabilities"),
            },
        )
        errors.extend(zip_errors)
    return errors


# --------------------------------------------------------------------------
# Main
# --------------------------------------------------------------------------

def versions_to_check(entry, base_entry, mode):
    if mode == "none":
        return []
    versions = entry.get("versions") or []
    if mode == "all" or base_entry is None:
        return list(versions)
    base_versions = {v.get("version") for v in base_entry.get("versions") or [] if isinstance(v, dict)}
    return [v for v in versions if v.get("version") not in base_versions]


def run_validation(*, registry_dir, base_registry_dir=None, schema_path,
                   check_packages="changed", allow_crest_namespace=False,
                   allow_extension_removal=False, allow_metadata_change=False,
                   timeout=DEFAULT_TIMEOUT_SECONDS):
    errors = []
    validator = load_schema(schema_path)
    entries, load_errors, filenames = load_registry_dir(registry_dir)
    errors.extend(load_errors)

    base_entries = {}
    if base_registry_dir:
        base_entries, base_errors, _ = load_registry_dir(base_registry_dir)
        errors.extend(f"[base] {e}" for e in base_errors)
        if base_errors:
            return errors

    base_ids_lower = {i.lower() for i in base_entries}
    for ext_id, entry in entries.items():
        fname = filenames[ext_id]
        errors.extend(schema_errors(validator, entry, fname))
        base_entry = base_entries.get(ext_id)
        errors.extend(validate_entry_semantics(
            entry, fname,
            is_new=ext_id.lower() not in base_ids_lower,
            allow_crest_namespace=allow_crest_namespace,
            is_changed=base_entry is None or entry != base_entry,
        ))

    if base_registry_dir:
        errors.extend(compare_registries(
            base_entries, entries, filenames,
            allow_extension_removal=allow_extension_removal,
            allow_metadata_change=allow_metadata_change,
        ))

    for ext_id, entry in entries.items():
        base_entry = base_entries.get(ext_id)
        for ver in versions_to_check(entry, base_entry, check_packages):
            if isinstance(ver, dict):
                errors.extend(check_downloaded_package(
                    ver.get("downloadUrl", ""), ver, entry, timeout=timeout,
                ))
    return errors


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--registry-dir", default=str(REPO_ROOT / "registry"))
    parser.add_argument("--base-registry-dir", default=None,
                        help="Directory holding the base branch's registry/ (enables immutability checks)")
    parser.add_argument("--schema", default=str(REPO_ROOT / "schemas" / "extension.schema.json"))
    parser.add_argument("--check-packages", choices=["none", "changed", "all"], default="changed")
    parser.add_argument("--allow-crest-namespace", action="store_true",
                        help="Permit new crest.* IDs (official extensions only; set by CI for same-repo branches)")
    parser.add_argument("--allow-extension-removal", action="store_true",
                        help="Permit deleting a published extension file (maintainer takedown only)")
    parser.add_argument("--allow-metadata-change", action="store_true",
                        help="Permit changing frozen identity fields (name/publisher/license/repository/homepage); "
                             "maintainer process only (trusted-infra label / dispatch, see CONTRIBUTING.md)")
    parser.add_argument("--timeout", type=int, default=DEFAULT_TIMEOUT_SECONDS,
                        help="Per-read network timeout in seconds (default 30)")
    parser.add_argument("--format", choices=("text", "json"), default="text",
                        help="Output format: 'text' (default, human-readable) or 'json' (machine-readable, stdout only)")
    args = parser.parse_args(argv)

    json_mode = args.format == "json"

    if json_mode:
        try:
            errors = run_validation(
                registry_dir=args.registry_dir,
                base_registry_dir=args.base_registry_dir,
                schema_path=args.schema,
                check_packages=args.check_packages,
                allow_crest_namespace=args.allow_crest_namespace,
                allow_extension_removal=args.allow_extension_removal,
                allow_metadata_change=args.allow_metadata_change,
                timeout=args.timeout,
            )
        except Exception as exc:  # infra failure: never emit invalid JSON / traceback
            payload = {
                "schema_version": 1,
                "valid": False,
                "extension_id": None,
                "version": None,
                "errors": [f"infrastructure error: {exc}"],
                "warnings": [],
            }
            print(json.dumps(payload, ensure_ascii=False))
            return 1

        # Best-effort metadata extraction (never raises; metadata is optional).
        extension_id = None
        version = None
        try:
            entries, _, _ = load_registry_dir(Path(args.registry_dir))
            if entries:
                first_id = sorted(entries)[0]
                extension_id = first_id
                versions = entries[first_id].get("versions") or []
                if versions and isinstance(versions[0], dict):
                    version = versions[0].get("version")
        except Exception:
            pass

        payload = {
            "schema_version": 1,
            "valid": len(errors) == 0,
            "extension_id": extension_id,
            "version": version,
            "errors": list(errors),
            "warnings": [],
        }
        print(json.dumps(payload, ensure_ascii=False))
        return 1 if errors else 0

    errors = run_validation(
        registry_dir=args.registry_dir,
        base_registry_dir=args.base_registry_dir,
        schema_path=args.schema,
        check_packages=args.check_packages,
        allow_crest_namespace=args.allow_crest_namespace,
        allow_extension_removal=args.allow_extension_removal,
        allow_metadata_change=args.allow_metadata_change,
        timeout=args.timeout,
    )
    for error in errors:
        print(f"ERROR: {error}", file=sys.stderr)
    if errors:
        print(f"Validation FAILED with {len(errors)} error(s).", file=sys.stderr)
        return 1
    print("Validation passed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
