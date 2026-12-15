#!/usr/bin/env python3
"""glog.sh standalone `remediate` must honour --remediate-deps.

The help text promises that --remediate-deps "runs the dependency scan (oss)
stage when needed"; the queue that adds oss lived only in the scan branch, so
the staged-CI pattern (scan job, then a separate `glog.sh remediate` job)
skipped dependency fixes outright: run_deps_remediation aborts without
.glog/sca-findings.json. The remediate branch now produces the sidecar.
"""
from __future__ import annotations

import re
import unittest
from pathlib import Path

GLOG_SH = Path(__file__).resolve().parent.parent / "glog.sh"

CASE_RE = re.compile(r"(^    remediate\)" + "\n.*?^      ;;)", re.M | re.S)


class StandaloneRemediateDepsTests(unittest.TestCase):
    def setUp(self):
        text = GLOG_SH.read_text(encoding="utf-8")
        m = CASE_RE.search(text)
        self.assertIsNotNone(m, "remediate case missing")
        self.case = m.group(1)

    def test_deps_branch_regenerates_the_sidecar(self):
        self.assertIn(".glog/sca-findings.json", self.case)
        self.assertIn('scan_lang "oss"', self.case)
        self.assertIn('verify_images "$REGISTRY" oss', self.case)

    def test_sidecar_only_when_missing_and_requested(self):
        self.assertIn('[[ ! -s "$_rem_proj/.glog/sca-findings.json" ]]', self.case)
        self.assertIn('"$REMEDIATE_DEPS" == "true"', self.case)

    def test_remediation_still_runs_first(self):
        self.assertLess(self.case.index("run_remediation"),
                        self.case.index('scan_lang "oss"'))

    def test_rem_proj_bound_before_the_deps_branch(self):
        # set -u: render_pr_body uses $_rem_proj even without --remediate-deps
        self.assertLess(self.case.index('_rem_proj="$('),
                        self.case.index('"$REMEDIATE_DEPS"'))


if __name__ == "__main__":
    unittest.main()
