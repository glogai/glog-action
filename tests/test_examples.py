#!/usr/bin/env python3
"""CI examples are the client contract: valid YAML, glog.sh-only entry.

glog-tools is a PRIVATE repo, so an example that clones it is not just
stale documentation - it is a broken client. Every platform example must
enter through this repo's glog.sh/glog.ps1 (or the action inputs), and the
docker-free platforms must use --sca-lite, the channel that delivers the
glog-sca CLI from ghcr without a daemon.

Run: python3 -m unittest discover -s tests -v
"""
from __future__ import annotations

import unittest
from pathlib import Path

import yaml

REPO = Path(__file__).resolve().parent.parent
EXAMPLES = {
    "gitlab-ci/scan-and-vex.yml": "--sca-lite",
    "gitlab-ci/glog-full-scan.gitlab-ci.yml": "glog.sh",
    "azure-pipelines/scan-and-vex.yml": "--sca-lite",
    "azure-pipelines/full-scan.yml": "glog.sh",
    "bitbucket-pipelines/scan-and-vex.yml": "--sca-lite",
    "bitbucket-pipelines/full-scan.yml": "glog.sh clean scan",
    "github-actions/scan-and-vex.yml": "sca-lite: 'true'",
    "github-actions/full-scan.yml": "uses: glogai/glog-action@v1",
}


class ExampleTests(unittest.TestCase):
    def test_examples_are_valid_yaml_and_enter_through_glog_sh(self):
        for name, entry_marker in EXAMPLES.items():
            with self.subTest(name=name):
                path = REPO / "examples" / name
                self.assertTrue(path.exists(), f"{name} is missing")
                doc = yaml.safe_load(path.read_text())
                self.assertTrue(doc)
                text = path.read_text()
                self.assertTrue(
                    "glog.sh" in text or "glogai/glog-action" in text,
                    f"{name} must enter through glog.sh or the action")
                self.assertIn(entry_marker, text)
                self.assertNotIn(
                    "github.com/glogai/glog-tools", text,
                    "clients must never clone the private glog-tools repo")

    def test_action_exposes_the_sca_lite_inputs(self):
        action = yaml.safe_load((REPO / "action.yml").read_text())
        self.assertIn("sca-lite", action["inputs"])
        self.assertIn("sca-quality", action["inputs"])
        run = (REPO / "glog.sh").read_text()
        self.assertIn("--sca-lite", run)
        self.assertIn("--sca-quality", run)
        ps1 = (REPO / "glog.ps1").read_text()
        self.assertIn("'--sca-lite'", ps1)
        self.assertIn("'--sca-quality'", ps1)

    def test_action_exposes_commit_report_input(self):
        action = yaml.safe_load((REPO / "action.yml").read_text())
        self.assertIn("commit-report", action["inputs"])
        self.assertEqual(action["inputs"]["commit-report"]["default"], "true")
        text = (REPO / "examples/github-actions/full-scan.yml").read_text()
        self.assertIn("commit-report: 'false'", text)


if __name__ == "__main__":
    unittest.main()
