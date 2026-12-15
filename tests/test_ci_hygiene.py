#!/usr/bin/env python3
"""CI hygiene guards for the GitLab full-scan template.

These tests are intentionally static: they catch production-safety drift in
text files before it can be silently shipped through a template/docs edit.

Run: python3 -m unittest discover -s tests -v
"""
from __future__ import annotations

import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
TEMPLATE = REPO / "examples" / "gitlab-ci" / "glog-full-scan.gitlab-ci.yml"
README = REPO / "examples" / "gitlab-ci" / "README.md"
WORKFLOW = REPO / ".github" / "workflows" / "tests.yml"


class UnitTestWorkflowTests(unittest.TestCase):
    def test_workflow_exists_and_runs_unittests(self):
        self.assertTrue(WORKFLOW.is_file(), "glog-action needs CI for its unit tests")
        text = WORKFLOW.read_text(encoding="utf-8")
        self.assertIn("python -m unittest discover -s tests", text)
        self.assertIn("pull_request", text)
        self.assertIn("pip install --upgrade pip PyYAML", text)


class TemplatePinGuidanceTests(unittest.TestCase):
    def test_template_comments_warn_about_production_sha_pinning(self):
        text = TEMPLATE.read_text(encoding="utf-8")
        self.assertIn("Trial default only", text)
        self.assertIn("commit SHA", text)


class ReadmePinPolicyTests(unittest.TestCase):
    def test_readme_documents_same_sha_pinning_policy(self):
        text = README.read_text(encoding="utf-8")
        self.assertIn("Production pinning", text)
        self.assertIn("same 40-character commit SHA", text)
        self.assertIn("Do not use `main`, `v1`, or feature branches", text)


if __name__ == "__main__":
    unittest.main()
