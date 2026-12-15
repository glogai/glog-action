#!/usr/bin/env python3
"""glog.sh ships a curated .glog/ contract; diagnostics are pruned by default.

The contract (what other steps read back):
  glog-scan.sarif                  - remediation / re-scan input
  glog-ai-triaged.sarif            - issue fingerprints + PR "fixed findings"
  glog-ai-remediation.json/.jsonl  - porter commit groups, Closes lines
  glog-ai-remediation-report.md    - the human summary
  glog-deps-remediation.json/.jsonl, deps-plan.json - dependency outcomes
  glog-pr-body.md                  - the curated MR/PR body
  sbom/cbom/vex/sca-findings/supply-chain.(json|cdx.json|sarif) - SCA outputs

Pruned by default: *.log, the false-positive SARIF dumps, rejected/accepted
patches (the remediation branch already carries the changes), resolver and
dependency intermediates, per-stage raw SARIF, stage working dirs.
GLOG_KEEP_OPTIONAL=true keeps everything.
"""
from __future__ import annotations

import os
import subprocess
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
GLOG_SH = REPO / "glog.sh"

REQUIRED = [
    "glog-scan.sarif",
    "glog-ai-triaged.sarif",
    "glog-ai-remediation.json",
    "glog-ai-remediation-progress.jsonl",
    "glog-ai-remediation-report.md",
    "glog-deps-remediation.json",
    "glog-deps-remediation-progress.jsonl",
    "deps-plan.json",
    "glog-pr-body.md",
    "sbom.cdx.json",
    "cbom.cdx.json",
    "vex.cdx.json",
    "sca-findings.json",
    "supply-chain.json",
    "supply-chain.sarif",
]
PRUNED = [
    "glog-scan.log",
    "glog-opencode-server.log",
    "glog-ai-false-positive.sarif",
    "glog-false-positive.sarif",
    "glog-ai-rejected.patch",
    "glog-deps-rejected.patch",
    "glog-ai-remediation.patch",
    "glog-deps-remediation.patch",
    "glog-scan.json",
    "sbom.gaps.json",
    "supply-chain-cache.json",
    "disk-usage.txt",
    "java-app.atom",
    "java-reachables.slices.json",
    "java-usages.slices.json",
    "glog-scan-python-2026-12-14_22_42_56_473877.sarif",
    "glog-scan-secrets-2026-12-14_22_44_11_201954.sarif",
    "glog-scan-oss-2026-12-14_23_23_43_473374.sarif",
]


def _run_prune(project_dir: str, keep: bool = False) -> str:
    script = (
        'set -u; '
        'eval "$(awk \'/^glog_prune_optional\\(\\)/,/^}/\' ' + str(GLOG_SH) + ')"; '
        + ('GLOG_KEEP_OPTIONAL=true ' if keep else '')
        + 'glog_prune_optional ' + project_dir
    )
    r = subprocess.run(["bash", "-c", script], capture_output=True, text=True)
    assert r.returncode == 0, r.stderr
    return r.stdout


class PruneFunctionTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="glog-prune-")
        glog = os.path.join(self.tmp, ".glog")
        os.makedirs(glog)
        for name in REQUIRED + PRUNED:
            with open(os.path.join(glog, name), "w") as fh:
                fh.write("x")
        for sub in ("oss", "vex-reports"):
            os.makedirs(os.path.join(glog, sub))
            with open(os.path.join(glog, sub, "f"), "w") as fh:
                fh.write("x")

    def tearDown(self):
        subprocess.run(["rm", "-rf", self.tmp], check=False)

    def test_prune_keeps_the_contract_and_drops_diagnostics(self):
        _run_prune(self.tmp)
        left = set(os.listdir(os.path.join(self.tmp, ".glog")))
        for name in REQUIRED:
            self.assertIn(name, left, f"required artifact pruned: {name}")
        for name in PRUNED:
            self.assertNotIn(name, left, f"diagnostic survived prune: {name}")
        self.assertNotIn("oss", left)
        self.assertNotIn("vex-reports", left)

    def test_keep_optional_preserves_everything(self):
        _run_prune(self.tmp, keep=True)
        left = set(os.listdir(os.path.join(self.tmp, ".glog")))
        for name in REQUIRED + PRUNED:
            self.assertIn(name, left)

    def test_merged_scan_sarif_never_matches_the_raw_pattern(self):
        # glog-scan.sarif must not match glog-scan-*.sarif
        self.assertTrue("glog-scan.sarif" in REQUIRED)
        self.assertNotIn("glog-scan.sarif", PRUNED)
        import fnmatch
        self.assertFalse(fnmatch.fnmatch("glog-scan.sarif", "glog-scan-*.sarif"))

    def test_missing_glog_dir_is_not_an_error(self):
        _run_prune("/nonexistent/path")  # must not raise

    def test_called_from_both_terminal_paths(self):
        text = GLOG_SH.read_text(encoding="utf-8")
        # scan branch: after remediation + pr-body render, before exit gates
        self.assertIn('glog_prune_optional "$PROJECT_PATH"', text)
        # standalone remediate branch: after render_pr_body
        self.assertIn('glog_prune_optional "$_rem_proj"', text)
        self.assertIn('GLOG_KEEP_OPTIONAL', text)


if __name__ == "__main__":
    unittest.main()
