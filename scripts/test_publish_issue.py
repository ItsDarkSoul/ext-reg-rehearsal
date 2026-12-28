#!/usr/bin/env python3
"""Tests for scripts/publish_issue.py (M2). Local fixtures only."""

from __future__ import annotations

import hashlib
import importlib.util
import copy
import json
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import publish_issue as p  # noqa: E402

REPO_ROOT = Path(__file__).resolve().parent.parent

VALID_PAYLOAD = {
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
            "sha256": "0" * 64,
            "sizeBytes": 10,
            "manifestSchemaVersion": 1,
            "capabilities": ["commands"],
            "minCrestVersion": "0.2.0",
            "maxCrestVersion": None,
            "changelogUrl": "https://github.com/acme/crest-hello/releases/tag/v1.0.0",
            "yanked": False,
        }
    ],
}


def wrap(payload_text):
    return f"<!-- crest-publish:v1 -->\n{payload_text}\n<!-- /crest-publish:v1 -->"


class PublishIssueTests(unittest.TestCase):
    def test_valid_sentinel(self):
        body = wrap(json.dumps(VALID_PAYLOAD))
        r = p.validate_submission("t", body)
        self.assertTrue(r["valid"], r["errors"])
        self.assertEqual(r["extension_id"], "acme.hello")
        self.assertEqual(r["version"], "1.0.0")
        self.assertIsNotNone(r["raw_payload_sha256"])
        self.assertIsNotNone(r["canonical_json_sha256"])

    def test_missing_open(self):
        body = "no open\n<!-- /crest-publish:v1 -->"
        r = p.validate_submission("t", body)
        self.assertFalse(r["valid"])
        self.assertTrue(any("opening sentinel" in e for e in r["errors"]))

    def test_missing_close(self):
        body = "<!-- crest-publish:v1 -->\n{}\n"
        r = p.validate_submission("t", body)
        self.assertFalse(r["valid"])
        self.assertTrue(any("closing sentinel" in e for e in r["errors"]))

    def test_duplicate_sentinels(self):
        body = "<!-- crest-publish:v1 -->\na\n<!-- crest-publish:v1 -->\nb\n<!-- /crest-publish:v1 -->"
        r = p.validate_submission("t", body)
        self.assertFalse(r["valid"])
        self.assertTrue(any("opening sentinel" in e for e in r["errors"]))

    def test_incorrect_order(self):
        body = "<!-- /crest-publish:v1 -->\n{}\n<!-- crest-publish:v1 -->"
        r = p.validate_submission("t", body)
        self.assertFalse(r["valid"])
        self.assertTrue(any("precede" in e or "opening" in e or "closing" in e for e in r["errors"]))

    def test_oversized_body(self):
        body = "x" * (p.MAX_BODY_BYTES + 10)
        r = p.validate_submission("t", body)
        self.assertFalse(r["valid"])
        self.assertTrue(any("64 KiB" in e or "limit" in e for e in r["errors"]))

    def test_issue_form_outer_fence(self):
        inner = json.dumps(VALID_PAYLOAD)
        body = wrap("```json\n" + inner + "\n```")
        r = p.validate_submission("t", body)
        self.assertEqual(r["extension_id"], "acme.hello")

    def test_optional_inner_fence(self):
        inner = json.dumps(VALID_PAYLOAD)
        body = wrap("```\n```json\n" + inner + "\n```\n```")
        r = p.validate_submission("t", body)
        # may fail parse due to nested fences, but must not crash and returns result
        self.assertIn("valid", r)

    def test_invalid_json(self):
        body = wrap("{not json}")
        r = p.validate_submission("t", body)
        self.assertFalse(r["valid"])
        self.assertTrue(any("invalid JSON" in e for e in r["errors"]))

    def test_duplicate_keys(self):
        body = wrap('{"id":"a","id":"b","registrySchemaVersion":1}')
        r = p.validate_submission("t", body)
        self.assertFalse(r["valid"])
        self.assertTrue(any("duplicate" in e.lower() for e in r["errors"]))

    def test_non_object_root(self):
        body = wrap("[1,2,3]")
        r = p.validate_submission("t", body)
        self.assertFalse(r["valid"])
        self.assertTrue(any("object" in e for e in r["errors"]))

    def test_missing_required(self):
        body = wrap(json.dumps({"registrySchemaVersion": 1}))
        r = p.validate_submission("t", body)
        self.assertFalse(r["valid"])
        self.assertTrue(len(r["errors"]) > 1)

    def test_invalid_id_version(self):
        bad = copy.deepcopy(VALID_PAYLOAD)
        bad["id"] = "bad id!"
        bad["versions"][0]["version"] = "1.0"
        body = wrap(json.dumps(bad))
        r = p.validate_submission("t", body)
        self.assertFalse(r["valid"])

    def test_raw_hash_changes_on_formatting(self):
        a = wrap(json.dumps(VALID_PAYLOAD, indent=2))
        b = wrap(json.dumps(VALID_PAYLOAD, separators=(",", ":")))
        ra = p.validate_submission("t", a)["raw_payload_sha256"]
        rb = p.validate_submission("t", b)["raw_payload_sha256"]
        self.assertNotEqual(ra, rb)

    def test_canonical_hash_stable_on_formatting(self):
        a = wrap(json.dumps(VALID_PAYLOAD, indent=2))
        b = wrap(json.dumps(VALID_PAYLOAD, separators=(",", ":")))
        ca = p.validate_submission("t", a)["canonical_json_sha256"]
        cb = p.validate_submission("t", b)["canonical_json_sha256"]
        self.assertEqual(ca, cb)

    def test_canonical_hash_changes_on_semantic(self):
        a = wrap(json.dumps(VALID_PAYLOAD))
        modified = dict(VALID_PAYLOAD, name="Changed")
        b = wrap(json.dumps(modified))
        ca = p.validate_submission("t", a)["canonical_json_sha256"]
        cb = p.validate_submission("t", b)["canonical_json_sha256"]
        self.assertNotEqual(ca, cb)

    def test_multiple_errors(self):
        bad = {"registrySchemaVersion": 1}
        body = wrap(json.dumps(bad))
        r = p.validate_submission("t", body)
        self.assertFalse(r["valid"])
        self.assertGreaterEqual(len(r["errors"]), 2)

    def test_malicious_strings_inert(self):
        payload = dict(VALID_PAYLOAD)
        payload["description"] = "'; rm -rf / ; $(echo pwned)"
        body = wrap(json.dumps(payload))
        r = p.validate_submission("t", body)
        # no crash; result is dict
        self.assertIsInstance(r, dict)
        self.assertIn("valid", r)

    def test_null_values_when_undetermined(self):
        body = wrap("not json at all !!!")
        r = p.validate_submission("t", body)
        self.assertIsNone(r["extension_id"])
        self.assertIsNone(r["version"])
        self.assertIsNone(r["canonical_json_sha256"])
        self.assertIsNotNone(r["raw_payload_sha256"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
