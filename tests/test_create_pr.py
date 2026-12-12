#!/usr/bin/env python3
"""The create-pr step of action.yml: gate-verified commits + issue linking.

The remediation PR is the one place where the action talks back to the
repository with code, so what is checked here is what keeps it trustworthy:
it runs only when asked, one commit per verified edit group, scan artifacts
never ride along (.glog is unstaged before every commit), and the PR is tied
to the SARIF issues it fixes through the shared fingerprint (Closes lines +
per-run idempotent issue comments).

Run: python3 -m unittest discover -s tests -v
"""
from __future__ import annotations

import unittest
from pathlib import Path

import yaml

ACTION = Path(__file__).resolve().parent.parent / "action.yml"


def _doc():
    return yaml.safe_load(ACTION.read_text())


def _step():
    for step in _doc()["runs"]["steps"]:
        if step.get("name") == "Open remediation pull request":
            return step
    raise AssertionError("create-pr step missing from action.yml")


class CreatePrInputs(unittest.TestCase):
    def test_inputs_exist_and_are_off_by_default(self):
        inputs = _doc()["inputs"]
        self.assertIn("create-pr", inputs)
        self.assertIn("pr-base", inputs)
        self.assertEqual(str(inputs["create-pr"]["default"]), "False")
        self.assertEqual(inputs["pr-base"]["default"], "")

    def test_step_gated_on_input(self):
        step = _step()
        self.assertIn("inputs.create-pr == 'true'", step["if"])


class CreatePrScript(unittest.TestCase):
    def setUp(self):
        self.run = _step()["run"]

    def test_per_finding_commits_and_sanitize(self):
        self.assertIn("sanitize()", self.run)
        self.assertIn('git restore --staged -- .glog', self.run)
        self.assertIn('fix(security): $ms', self.run)
        self.assertIn('chore(deps): upgrade vulnerable libraries', self.run)

    def test_progress_log_drives_commits(self):
        self.assertIn("glog-ai-remediation-progress.jsonl", self.run)
        self.assertIn("glog-pfp-ruleFileCode/v1", self.run)

    def test_issue_linking(self):
        self.assertIn("/tmp/glog-fixed-fps.txt", self.run)
        self.assertIn("/tmp/glog-reverted-fps.txt", self.run)
        self.assertIn("glog-fingerprint:\\s*(", self.run)
        self.assertIn("Closes #", self.run)
        self.assertIn("glog-run:", self.run)
        self.assertIn("verification gate and was reverted", self.run)

    def test_fix_lifecycle_labels(self):
        # The filterable issue<->PR lifecycle: pending -> ready on a
        # gate-verified fix, gate-reverted on a failed attempt.
        self.assertIn("glog-fix-ready", self.run)
        self.assertIn("glog-fix-pending", self.run)
        self.assertIn("glog-gate-reverted", self.run)
        self.assertIn("relabel(", self.run)
        whole = ACTION.read_text()
        self.assertIn('labels: ["sarif", "security", "glog", "copilot", "glog-fix-pending"]', whole)  # set at creation
        self.assertIn('labels: ["glog-fix-pending"]', whole)  # reset on regression reopen
        self.assertIn('name: "glog-fix-ready"', whole)  # cleared on reopen

    def test_pr_number_without_unsupported_flags(self):
        # gh pr create has no --json: the number must come from gh pr view.
        self.assertIn("gh pr view --json number --jq .number", self.run)
        self.assertNotIn("pr create --base \"$BASE\" --head \"$BR\" --title \"Glog.AI security remediation ($BASE)\" --body-file /tmp/glog-pr-body.md --json", self.run)


if __name__ == "__main__":
    unittest.main()
