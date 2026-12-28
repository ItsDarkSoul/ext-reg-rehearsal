#!/usr/bin/env python3
"""Static tests for publish-pr workflow (M4.2)."""

from __future__ import annotations

import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
WF = REPO_ROOT / ".github" / "workflows" / "publish-pr.yml"


class PublishPrWorkflowTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.wf = WF.read_text()
        import yaml
        cls.data = yaml.safe_load(cls.wf)

    def test_parses(self):
        self.assertIsInstance(self.data, dict)

    def test_trigger_dispatch_only(self):
        self.assertIn("workflow_dispatch", self.data[True])
        self.assertNotIn("issues", self.data.get(True, {}))

    def test_top_permissions_read(self):
        self.assertEqual(self.data["permissions"], {"contents": "read"})

    def test_publish_job_permissions(self):
        job = self.data["jobs"]["publish"]
        self.assertEqual(job["permissions"], {"contents": "write", "pull-requests": "write", "issues": "read"})

    def test_no_pull_request_target(self):
        self.assertNotIn("pull_request_target", self.wf)

    def test_pinned_actions(self):
        import re
        for line in self.wf.splitlines():
            if "uses:" in line:
                self.assertRegex(line, r"@[0-9a-f]{40}")

    def test_validator_dependencies_installed(self):
        self.assertIn('"jsonschema==4.26.0"', self.wf)
        self.assertIn('"rfc3339-validator==0.1.4"', self.wf)

    def test_git_push_auth_setup(self):
        self.assertIn("gh auth setup-git", self.wf)

    def test_existing_branch_guard(self):
        self.assertIn("git ls-remote --heads origin", self.wf)

    def test_no_direct_main_push(self):
        self.assertNotIn("git push origin main", self.wf)
        self.assertNotIn("git push origin HEAD:main", self.wf)


if __name__ == "__main__":
    unittest.main(verbosity=2)
