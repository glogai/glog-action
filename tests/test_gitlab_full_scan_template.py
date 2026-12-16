#!/usr/bin/env python3
"""examples/gitlab-ci/glog-full-scan.gitlab-ci.yml: the reusable full pipeline.

Guards the invariants that the live end-to-end runs (GitLab CE 19.6 over
vulpy / WebGoat / DVNA) proved out, so a future template edit cannot
silently regress them:

  * the fetched driver list matches files that actually exist at the repo
    root (a vendored-copy drift was one of the bugs this template removes);
  * the scan stage never runs remediation and the remediate stage never
    re-scans (stage split = retry the cheap half after a relay blip);
  * the porter runs after remediation and gets the instance URL fallback;
  * serialisation is per project, never a global resource_group.

Run: python3 -m unittest discover -s tests -v
"""
from __future__ import annotations

import unittest
from pathlib import Path

import yaml

REPO = Path(__file__).resolve().parent.parent
TEMPLATE = REPO / "examples" / "gitlab-ci" / "glog-full-scan.gitlab-ci.yml"


def _load():
    return yaml.safe_load(TEMPLATE.read_text(encoding="utf-8"))


class TemplateStructureTests(unittest.TestCase):
    def setUp(self):
        self.doc = _load()

    def test_stages_are_scan_then_remediate_then_merge_gate(self):
        self.assertEqual(self.doc["stages"],
                         ["glog-scan", "glog-remediate", "glog-merge-gate"])
        self.assertEqual(self.doc["glog-scan"]["stage"], "glog-scan")
        self.assertEqual(self.doc["glog-remediate"]["stage"], "glog-remediate")
        self.assertEqual(self.doc["glog-merge-gate"]["stage"], "glog-merge-gate")

    def test_merge_gate_enforces_security_approval_label(self):
        gate = self.doc["glog-merge-gate"]
        self.assertEqual(gate["needs"], [])
        self.assertFalse(gate["allow_failure"])
        rules = gate["rules"]
        self.assertTrue(any(r.get("if") == '$CI_PIPELINE_SOURCE == "merge_request_event"'
                            and r.get("when") == "always" for r in rules))
        self.assertTrue(any(r.get("when") == "never" for r in rules))
        script = "\n".join(gate["script"])
        self.assertIn("security-review-approved", script)
        self.assertIn("missing required label", script)
        self.assertIn("host.docker.internal", script)
        self.assertIn("172.17.0.1", script)
        self.assertIn("GLOG_REQUIRE_SECURITY_APPROVAL", self.doc["variables"])
        self.assertEqual(self.doc["variables"]["GLOG_SECURITY_APPROVAL_LABEL"],
                         "security-review-approved")

    def test_remediate_waits_on_scan_and_carries_artifacts(self):
        self.assertEqual(self.doc["glog-remediate"]["needs"], ["glog-scan"])
        self.assertIn(".glog/", self.doc["glog-scan"]["artifacts"]["paths"])
        self.assertIn(".glog/", self.doc["glog-remediate"]["artifacts"]["paths"])

    def test_serialisation_is_per_project(self):
        self.assertEqual(self.doc[".glog-driver"]["resource_group"],
                         "glog-$CI_PROJECT_ID")

    def test_remediate_stage_can_be_disabled(self):
        rules = self.doc["glog-remediate"]["rules"]
        self.assertTrue(any(r.get("if") == '$GLOG_REMEDIATE == "false"'
                            and r.get("when") == "never" for r in rules))

    def test_remediate_stage_never_runs_on_merge_request_pipelines(self):
        # The porter pushing from an MR pipeline opens a new MR, whose
        # pipeline remediates again: an MR-spawning feedback loop.
        rules = self.doc["glog-remediate"]["rules"]
        self.assertTrue(any(r.get("if") == '$CI_PIPELINE_SOURCE == "merge_request_event"'
                            and r.get("when") == "never" for r in rules))

    def test_scan_stage_still_gates_merge_requests(self):
        # scan must keep running on MR pipelines (that is the security gate);
        # only remediation is loop-prone.
        self.assertNotIn("rules", self.doc["glog-scan"])

    def test_scan_default_includes_oss_for_dependency_remediation(self):
        # --remediate-deps consumes .glog/sca-findings.json from the oss stage;
        # making it part of the default scan avoids paying for depscan again
        # inside glog-remediate.
        self.assertIn("oss", self.doc["variables"]["GLOG_LANG"].split(","))


class DriverFetchTests(unittest.TestCase):
    """The project never vendors the driver; the fetched list must exist."""

    def setUp(self):
        self.doc = _load()
        text = TEMPLATE.read_text(encoding="utf-8")
        self.text = text

    def _fetched_files(self):
        for line in self.text.splitlines():
            s = line.strip()
            if s.startswith("for f in ") and "do" in s:
                body = s[len("for f in "):].rsplit(" do", 1)[0]
                return [tok.rstrip(";") for tok in body.split()]
        self.fail("driver fetch loop missing")

    def test_fetched_files_exist_at_repo_root(self):
        fetched = self._fetched_files()
        for required in ("glog.sh", "images.env", "pr_body.py",
                         "gitlab_mr.py"):
            self.assertIn(required, fetched)
        for f in fetched:
            self.assertTrue((REPO / f).is_file(), f"{f} fetched but not in repo")

    def test_raw_base_and_ref_are_overridable(self):
        self.assertIn("GLOG_RAW_BASE", self.doc["variables"])
        self.assertEqual(self.doc["variables"]["GLOG_REF"], "v1")
        self.assertIn("$GLOG_RAW_BASE/$GLOG_REF/$f", self.text)

    def test_remediation_throughput_defaults_are_bounded(self):
        v = self.doc["variables"]
        self.assertEqual(v["GLOG_REMEDIATION_CONCURRENCY"], "8")
        self.assertEqual(v["GLOG_REMEDIATION_FIX_CONCURRENCY"], "2")
        self.assertEqual(v["GLOG_REMEDIATION_AGENT_TIMEOUT"], "900")
        self.assertEqual(v["GLOG_REMEDIATION_STALL_SECONDS"], "300")


class StageScriptTests(unittest.TestCase):
    def setUp(self):
        self.doc = _load()
        self.scan = "\n".join(self.doc["glog-scan"]["script"])
        self.fix = "\n".join(self.doc["glog-remediate"]["script"])

    def test_scan_stage_does_not_remediate(self):
        self.assertIn("glog.sh scan", self.scan)
        self.assertNotIn("remediat", self.scan)
        # clean belongs to the scan stage only - wiping .glog/ in the
        # remediate job would destroy the artifacts it needs.
        self.assertIn("glog.sh clean", self.scan)
        self.assertNotIn("clean", self.fix)

    def test_remediate_stage_remediates_and_porters(self):
        self.assertIn("glog.sh remediate", self.fix)
        self.assertIn("--remediate-deps", self.fix)
        self.assertIn("--remediation-mode local", self.fix)
        self.assertIn("gitlab_mr.py --dir", self.fix)
        self.assertIn("GITLAB_BASE_URL", self.fix)
        self.assertIn("CI_SERVER_HOST", self.fix)

    def test_deps_hook_executes_through_a_file_in_the_shared_job(self):
        # $$VAR raw expansion is unreliable (bash rewrites $$ as the PID),
        # so the hook is written to .glog-deps.sh and executed.
        before = "\n".join(self.doc[".glog-driver"]["before_script"])
        self.assertIn("printf '%s\\n' \"$GLOG_DEPS_BEFORE\" > .glog-deps.sh", before)
        self.assertIn("bash .glog-deps.sh", before)
        self.assertNotIn("$$GLOG_DEPS_BEFORE", before)

    def test_optional_max_findings_flag_uses_shell_expansion(self):
        self.assertIn("${GLOG_REMEDIATE_MAX_FINDINGS:+--remediate-max-findings",
                      self.fix)

    def test_scan_ignores_the_fetched_driver_dir(self):
        # the driver lands in .glog-bin/ inside the checkout; scanning it
        # produces findings about glog's own scripts (observed: two issues
        # opened against gitlab_mr.py itself).
        self.assertIn('--ignore "${GLOG_IGNORE:+$GLOG_IGNORE,}.glog-bin"', self.scan)

    def test_cache_dirs_flow_from_one_variable(self):
        v = self.doc["variables"]
        for key in ("PIP_CACHE_DIR", "npm_config_cache", "MAVEN_OPTS"):
            self.assertIn("$GLOG_CACHE_DIR", v[key])


if __name__ == "__main__":
    unittest.main()
