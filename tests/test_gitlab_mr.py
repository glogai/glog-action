#!/usr/bin/env python3
"""gitlab_mr.py: the GitLab port of the GitHub issue + remediation-PR steps.

Only the pure half is exercised here (fingerprint selection, issue rendering,
progress folding, commit-message selection) - the GitLab/git IO is a thin
subprocess/urllib layer around these decisions. The join key that links a
gate-verified fix to the issue a scan created must survive: the same
glog-pfp-ruleFileCode/v1 fingerprint the GitHub step uses.

Run: python3 -m unittest discover -s tests -v
"""
from __future__ import annotations

import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import gitlab_mr  # noqa: E402


class FingerprintTests(unittest.TestCase):
    def test_full_fingerprint_wins(self):
        r = {"fingerprints": {gitlab_mr.FULL_FP_KEY: "FULL"},
             "partialFingerprints": {gitlab_mr.PFP_CODE_KEY: "PARTIAL"}}
        self.assertEqual(gitlab_mr.pick_fingerprint(r), "FULL")

    def test_partial_line_before_code(self):
        r = {"partialFingerprints": {
            gitlab_mr.PFP_LINE_KEY: "LINE", gitlab_mr.PFP_CODE_KEY: "CODE"}}
        self.assertEqual(gitlab_mr.pick_fingerprint(r), "LINE")

    def test_code_partial_fallback(self):
        r = {"partialFingerprints": {gitlab_mr.PFP_CODE_KEY: "CODE"}}
        self.assertEqual(gitlab_mr.pick_fingerprint(r), "CODE")

    def test_missing_returns_none(self):
        self.assertIsNone(gitlab_mr.pick_fingerprint({}))

    def test_all_candidate_fingerprints(self):
        r = {"fingerprints": {gitlab_mr.FULL_FP_KEY: "FULL"},
             "partialFingerprints": {gitlab_mr.PFP_CODE_KEY: "CODE"}}
        self.assertEqual(gitlab_mr._first_result_fingerprints(r), {"FULL", "CODE"})


class BuildIssueTests(unittest.TestCase):
    def _result(self, **over):
        base = {
            "message": {"text": "SQL injection"},
            "level": "error",
            "ruleId": "r1",
            "partialFingerprints": {gitlab_mr.PFP_CODE_KEY: "fpA"},
            "locations": [{"physicalLocation": {
                "artifactLocation": {"uri": "bad/db.py"},
                "region": {"startLine": 12, "startColumn": 3,
                           "snippet": {"text": "execute(q)"},
                           "sourceLanguage": "python"}}}],
        }
        base.update(over)
        return base

    def test_marker_and_title_present(self):
        title, body = gitlab_mr.build_issue(self._result(), {"id": "r1"})
        self.assertIn("glog-fingerprint: fpA", body)
        self.assertIn("SQL injection", title)
        self.assertIn("bad/db.py:12", title)

    def test_severity_word_and_score(self):
        _, body = gitlab_mr.build_issue(
            self._result(), {"id": "r1", "properties": {"security-severity": "9.8"}})
        self.assertIn("error (9.8)", body)

    def test_severity_word_only(self):
        _, body = gitlab_mr.build_issue(self._result(level="warning"), {"id": "r1"})
        self.assertIn("**Severity:** warning", body)

    def test_cwe_array_and_string_both_work(self):
        _, b1 = gitlab_mr.build_issue(self._result(),
                                      {"id": "r1", "properties": {"cwe": [{"id": "CWE-89"}]}})
        self.assertIn("CWE-89", b1)
        _, b2 = gitlab_mr.build_issue(self._result(),
                                      {"id": "r1", "properties": {"cwe": "CWE-89"}})
        self.assertIn("CWE-89", b2)

    def test_snippet_rendered(self):
        _, body = gitlab_mr.build_issue(self._result(), {"id": "r1"})
        self.assertIn("```python", body)
        self.assertIn("execute(q)", body)


class ParseProgressTests(unittest.TestCase):
    TRIAGED = {"runs": [{"results": [
        {"message": {"text": "Hardcoded password"},
         "partialFingerprints": {gitlab_mr.PFP_CODE_KEY: "fpA"}},
        {"message": {"text": "Path traversal"},
         "partialFingerprints": {gitlab_mr.PFP_CODE_KEY: "fpB"}},
    ]}]}

    def test_applied_groups_and_fingerprints(self):
        lines = [
            '{"file": "bad/db_init.py", "status": "applied", "identities": ["fpA"],'
            ' "finding_outcomes": {"fpA": "applied"}}',
            '{"file": "bad/db.py", "status": "reverted", "identities": ["fpB"],'
            ' "finding_outcomes": {"fpB": "reverted"}}',
        ]
        groups, fixed, reverted = gitlab_mr.parse_progress(lines, self.TRIAGED)
        self.assertEqual(groups, [("bad/db_init.py", "Hardcoded password")])
        self.assertEqual(fixed, {"fpA"})
        self.assertEqual(reverted, {"fpB"})

    def test_fallback_to_identities_when_outcomes_missing(self):
        lines = ['{"file": "a.py", "status": "applied", "identities": ["fpX"]}']
        groups, fixed, _ = gitlab_mr.parse_progress(lines, None)
        self.assertEqual(fixed, {"fpX"})
        self.assertEqual(groups[0][0], "a.py")
        self.assertTrue(groups[0][1].startswith("security fixes in a.py"))

    def test_multiple_fps_get_more_suffix(self):
        triaged = {"runs": [{"results": [
            {"message": {"text": "A"}, "partialFingerprints": {gitlab_mr.PFP_CODE_KEY: "p1"}},
            {"message": {"text": "B"}, "partialFingerprints": {gitlab_mr.PFP_CODE_KEY: "p2"}},
        ]}]}
        lines = ['{"file": "a.py", "status": "applied", "identities": ["p1", "p2"],'
                 ' "finding_outcomes": {"p1": "applied", "p2": "applied"}}']
        groups, fixed, _ = gitlab_mr.parse_progress(lines, triaged)
        self.assertEqual(fixed, {"p1", "p2"})
        self.assertIn("(+1 more)", groups[0][1])

    def test_blank_and_broken_lines_skipped(self):
        groups, fixed, reverted = gitlab_mr.parse_progress(
            ["", "not json", '{"file": "a.py", "status": "reverted", "identities": ["r"]}'], None)
        self.assertEqual(groups, [])
        self.assertEqual(reverted, {"r"})


class SweepCommitTests(unittest.TestCase):
    def test_manifest_only_is_deps(self):
        self.assertIn("chore(deps)", gitlab_mr.sweep_commit_message(
            ["package.json", "package-lock.json"]))

    def test_source_present_is_security(self):
        self.assertIn("fix(security)", gitlab_mr.sweep_commit_message(
            ["package.json", "app/server.js"]))

    def test_maven_manifest(self):
        self.assertIn("chore(deps)", gitlab_mr.sweep_commit_message(
            ["webgoat-server/pom.xml"]))

    def test_empty_is_security(self):
        self.assertIn("fix(security)", gitlab_mr.sweep_commit_message([]))


class DepBuildExclusionTests(unittest.TestCase):
    def test_venv_and_node_modules_are_excluded(self):
        self.assertTrue(gitlab_mr._is_dep_build(".venv/bin/activate"))
        self.assertTrue(gitlab_mr._is_dep_build("app/node_modules/react/index.js"))
        self.assertTrue(gitlab_mr._is_dep_build("webgoat/target/classes/X.class"))
        self.assertTrue(gitlab_mr._is_dep_build(".glog/glog-scan.sarif"))

    def test_source_and_manifest_are_kept(self):
        self.assertFalse(gitlab_mr._is_dep_build("bad/db.py"))
        self.assertFalse(gitlab_mr._is_dep_build("package.json"))
        self.assertFalse(gitlab_mr._is_dep_build("src/main/java/A.java"))

    def test_add_pathspecs_carry_exclusions(self):
        specs = gitlab_mr.build_add_pathspecs()
        self.assertEqual(specs[:4], ["-A", "--ignore-errors", "--", "."])
        self.assertIn(":(exclude).glog", specs)
        self.assertIn(":(exclude,glob).venv/**", specs)
        self.assertIn(":(exclude,glob)target/**", specs)
        self.assertIn(":(exclude,glob)**/node_modules/**", specs)
        # a manifest is never excluded
        self.assertTrue(all("package.json" not in s for s in specs))

    def test_fetched_driver_dir_is_never_committed(self):
        # the template fetches glog.sh + siblings into .glog-bin/ inside the
        # checkout; an observed sweep commit shipped them into the MR.
        self.assertTrue(gitlab_mr._is_dep_build(".glog-bin/glog.sh"))
        self.assertTrue(gitlab_mr._is_dep_build(".glog-bin/pr_body.py"))
        self.assertTrue(gitlab_mr._is_dep_build(".glog-deps.sh"))
        self.assertFalse(gitlab_mr._is_dep_build("src/glog_helper.py"))
        # a real source file that shares a name with a build dir still lands
        self.assertFalse(gitlab_mr._is_dep_build("scripts/env"))
        self.assertFalse(gitlab_mr._is_dep_build("packaging/build"))


class StaleBranchRetryTests(unittest.TestCase):
    """Gitaly's branch cache can 400 a just-pushed ref with 'source_branch ...
    does not exist'; only that answer is retryable."""

    def test_stale_branch_400_is_retryable(self):
        self.assertTrue(gitlab_mr._is_stale_branch_400(
            400, {"message": {"source_branch": ["does not exist"]}}))

    def test_other_400_is_not_retryable(self):
        self.assertFalse(gitlab_mr._is_stale_branch_400(
            400, {"message": {"target_branch": ["does not exist"]}}))
        self.assertFalse(gitlab_mr._is_stale_branch_400(
            400, {"message": "title already taken"}))

    def test_non_400_is_not_retryable(self):
        self.assertFalse(gitlab_mr._is_stale_branch_400(
            401, {"message": {"source_branch": ["does not exist"]}}))
        self.assertFalse(gitlab_mr._is_stale_branch_400(409, {}))


class MergeRequestPipelineGuardTests(unittest.TestCase):
    def test_refuses_merge_request_pipeline(self):
        msg = gitlab_mr.ensure_not_merge_request_pipeline(
            {"CI_PIPELINE_SOURCE": "merge_request_event"})
        self.assertIsNotNone(msg)
        self.assertIn("merge-request pipelines", msg)

    def test_allows_branch_pipelines(self):
        for source in ("push", "schedule", "api", "web"):
            self.assertIsNone(gitlab_mr.ensure_not_merge_request_pipeline(
                {"CI_PIPELINE_SOURCE": source}))

    def test_allows_unconfigured_environment(self):
        self.assertIsNone(gitlab_mr.ensure_not_merge_request_pipeline({}))

    def test_run_refuses_before_gitlab_client(self):
        with mock.patch.dict(os.environ, {"CI_PIPELINE_SOURCE": "merge_request_event"},
                             clear=False):
            result = gitlab_mr.run(".", "http://gitlab.invalid", "token", "1", "1", "main",
                                   dry_run=True)
        self.assertIn("error", result)
        self.assertIsNone(result["mr"])
        self.assertEqual(result["issues_created"], [])

    def test_main_refuses_dry_run_on_merge_request_pipeline(self):
        with tempfile.TemporaryDirectory() as tmp:
            with mock.patch.dict(os.environ, {"CI_PIPELINE_SOURCE": "merge_request_event"},
                                 clear=False):
                rc = gitlab_mr.main([
                    "--dir", tmp,
                    "--base-url", "http://gitlab.invalid",
                    "--token", "token",
                    "--project", "1",
                    "--run-id", "1",
                    "--target", "main",
                    "--dry-run",
                ])
            self.assertEqual(rc, 3)


class CountReconciliationTests(unittest.TestCase):
    def test_linked_issues_count_note_when_counts_mismatch(self):
        body = "## Summary\n\n| code findings fixed in this PR | 2 |\n"
        out = gitlab_mr._append_linked_issues(
            body, [1, 2, 3], gitlab_mr._rendered_fixed_count(body))
        self.assertIn("- Closes #1", out)
        self.assertIn("Count note", out)
        self.assertIn("unique rendered fix(es)", out)
        self.assertIn("closes 3 gate-verified finding fingerprint(s)", out)

    def test_linked_issues_no_note_when_counts_match(self):
        body = "## Summary\n\n| code findings fixed in this PR | 3 |\n"
        out = gitlab_mr._append_linked_issues(
            body, [1, 2, 3], gitlab_mr._rendered_fixed_count(body))
        self.assertIn("- Closes #1", out)
        self.assertNotIn("Count note", out)


class StaleReadyLabelTests(unittest.TestCase):
    def test_cleanup_stale_ready_relabels_old_fingerprints(self):
        class Client:
            def __init__(self):
                self.ensured = []

            def list_issues(self, labels=None, state="opened"):
                self.labels = labels
                self.state = state
                return [
                    {"iid": 1, "description": "glog-fingerprint: fp1", "labels": ["glog-fix-ready"]},
                    {"iid": 2, "description": "glog-fingerprint: fp2", "labels": ["glog-fix-ready"]},
                ]

            def ensure_label(self, name, color):
                self.ensured.append(name)

        client = Client()
        with mock.patch.object(gitlab_mr, "_relabel") as relabel:
            cleaned = gitlab_mr._cleanup_stale_fix_ready(client, {"fp1"})
        self.assertEqual(client.labels, "glog-fix-ready")
        self.assertEqual(client.state, "opened")
        self.assertEqual(cleaned, 1)
        self.assertEqual(client.ensured, ["glog-fix-pending"])
        relabel.assert_called_once_with(
            client, 2, add=["glog-fix-pending"], remove=["glog-fix-ready"])


if __name__ == "__main__":
    unittest.main()
