#!/usr/bin/env python3
"""The disk budget guard of glog.sh against a stub docker.

A scan that fills the disk mid-run is the failure mode the driver had no
answer for: images are pulled per stage, the first deps scan seeds a multi-GB
VDB, and gscan.sh only warns. What is checked here is the preflight added to
glog.sh, its cleanup sweep, and the end-of-run report:

  * stages whose images are not on disk are estimated, and a run whose
    estimate exceeds the free space aborts (exit 3) BEFORE any container -
    a pre-baked image or a local GLOG_IMAGE_<LANG> override costs nothing;
  * GLOG_MIN_FREE_GB raises the floor over the estimate, 0 disables the
    check, GLOG_SKIP_SPACE_CHECK=true is the escape hatch;
  * a scan sweeps glog temp files older than a day out of TMPDIR and never
    touches a fresh one; 'glog.sh clean' takes everything;
  * every run writes .glog/disk-usage.txt.

Run: python3 -m unittest discover -s tests -v
"""
from __future__ import annotations

import os
import subprocess
import tempfile
import unittest
from pathlib import Path

ACTION_DIR = Path(__file__).resolve().parent.parent

DOCKER_STUB = r"""#!/bin/bash
# Record the invocation, then answer the few queries the space guards make.
{
  echo '##CALL'
  for a in "$@"; do printf '%s\n' "$a"; done
} >> "$STUB_LOG"
case "$1" in
  info) echo '/var/lib/docker'; exit 0 ;;
  manifest|pull|ps|rm) exit 0 ;;
  image)
    # `docker image inspect` is the presence probe (and the size read in the
    # report); absence is the only interesting negative.
    if [[ "${STUB_IMAGE_ABSENT:-}" == "1" ]]; then exit 1; fi
    printf '536870912\n'
    exit 0
    ;;
esac
mount=''
for a in "$@"; do
  case "$a" in
    *:/app) mount="${a%:/app}" ;;
  esac
done
if [[ -n "$mount" ]]; then
  mkdir -p "$mount/.glog"
  printf '{"runs":[{"results":[]}]}\n' > "$mount/.glog/glog-scan.sarif"
  printf '{"bomFormat":"CycloneDX"}\n' > "$mount/.glog/sbom.cdx.json"
fi
exit 0
"""


class SpaceGuardTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory(prefix="glog-space-")
        self.root = Path(self.tmp.name)
        self.bin = self.root / "bin"
        self.bin.mkdir()
        self.scratch = self.root / "tmp"
        self.scratch.mkdir()
        self.log = self.root / "calls.log"
        self.log.write_text("")
        docker = self.bin / "docker"
        docker.write_text(DOCKER_STUB)
        docker.chmod(0o755)
        self.project = self.root / "project"
        self.project.mkdir()
        (self.project / "Main.kt").write_text("fun main() {}\n")

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def run_glog(self, *args: str, env: dict[str, str] | None = None) -> subprocess.CompletedProcess:
        full_env = dict(os.environ)
        for name in ("GLOG_TOKEN", "GLOGSERVICE", "GLOG_IMAGE_KOTLIN", "GLOG_IMAGE_SBOM",
                     "GLOG_IMAGE_OSS", "GLOG_MIN_FREE_GB", "GLOG_ASSUMED_IMAGE_GB",
                     "GLOG_SKIP_SPACE_CHECK", "GLOG_VDB_CACHE_DIR", "STUB_IMAGE_ABSENT"):
            full_env.pop(name, None)
        full_env["PATH"] = f"{self.bin}{os.pathsep}{full_env['PATH']}"
        full_env["STUB_LOG"] = str(self.log)
        # Scope the sweep so the test only ever sees its own temp files.
        full_env["TMPDIR"] = str(self.scratch)
        full_env["GLOG_SKIP_IMAGE_VERIFY"] = "true"
        if env:
            full_env.update(env)
        return subprocess.run(
            ["bash", str(ACTION_DIR / "glog.sh"), *args],
            cwd=str(self.root), env=full_env, capture_output=True, text=True, timeout=300)

    def scan(self, env: dict[str, str] | None = None) -> subprocess.CompletedProcess:
        return self.run_glog("scan", "--path", str(self.project), "--lang", "kotlin", env=env)

    def touch_stale(self, name: str, spec: str) -> Path:
        path = self.scratch / name
        if name.endswith("/"):
            path.mkdir(parents=True, exist_ok=True)
            (path / "file").write_text("scratch\n")
        else:
            path.write_text("scratch\n")
        subprocess.run(["touch", "-a", "-t", spec, str(path)], check=True)
        subprocess.run(["touch", "-t", spec, str(path)], check=True)
        return path

    # --- preflight ---------------------------------------------------------

    def test_missing_images_over_budget_abort_before_the_first_container(self) -> None:
        result = self.scan(env={"GLOG_ASSUMED_IMAGE_GB": "100000", "STUB_IMAGE_ABSENT": "1"})
        self.assertEqual(result.returncode, 3)
        self.assertIn("needs ~100002G free", result.stderr)
        self.assertIn("glog.sh clean", result.stderr)
        self.assertNotIn("Analyzing language", result.stdout)

    def test_images_already_on_disk_pass_the_check(self) -> None:
        result = self.scan()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("Space check: ~2G needed", result.stdout)
        self.assertIn("Analyzing language: kotlin", result.stdout)

    def test_local_override_stage_is_not_estimated(self) -> None:
        # Absent registry images do not matter when every selected stage has
        # a local override: nothing is going to be pulled.
        result = self.scan(env={"GLOG_ASSUMED_IMAGE_GB": "100000",
                                "STUB_IMAGE_ABSENT": "1",
                                "GLOG_IMAGE_KOTLIN": "local/kotlinscan:test"})
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("Space check: ~2G needed", result.stdout)

    def test_min_free_floor_wins_over_the_estimate(self) -> None:
        result = self.scan(env={"GLOG_MIN_FREE_GB": "99999"})
        self.assertEqual(result.returncode, 3)
        self.assertIn("needs ~99999G free", result.stderr)

    def test_min_free_zero_disables_the_check(self) -> None:
        result = self.scan(env={"GLOG_ASSUMED_IMAGE_GB": "100000",
                                "STUB_IMAGE_ABSENT": "1", "GLOG_MIN_FREE_GB": "0"})
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertNotIn("Space check:", result.stdout)

    def test_skip_env_bypasses_the_check(self) -> None:
        result = self.scan(env={"GLOG_ASSUMED_IMAGE_GB": "100000",
                                "STUB_IMAGE_ABSENT": "1",
                                "GLOG_SKIP_SPACE_CHECK": "true"})
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("Space check skipped (GLOG_SKIP_SPACE_CHECK=true)", result.stdout)

    # --- sweep ---------------------------------------------------------------

    def test_scan_sweeps_stale_glog_tmp_but_not_a_live_run(self) -> None:
        old = self.touch_stale("glog-src-crashed/", "202001010000")
        old_file = self.touch_stale("glog-cbom-upload.json", "202001010000")
        fresh = self.touch_stale("glog-src-live/", "202001010000")
        # age again: -t above makes both ancient; the fresh one must be now.
        os.utime(fresh, None)
        os.utime(fresh / "file", None)
        result = self.scan()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertFalse(old.exists(), "a crashed run's scratch must go")
        self.assertFalse(old_file.exists())
        self.assertTrue(fresh.exists(), "a concurrent run's scratch must stay")

    def test_clean_sweeps_without_the_age_filter(self) -> None:
        old = self.touch_stale("glog-src-old/", "202001010000")
        fresh = self.scratch / "glog-src-new"
        fresh.mkdir()
        (self.project / ".glog").mkdir()
        (self.project / ".glog" / "glog-scan.sarif").write_text('{"runs":[]}\n')
        result = self.run_glog("clean", "--path", str(self.project))
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("Sweeping glog temp files", result.stdout)
        self.assertFalse(old.exists())
        self.assertFalse(fresh.exists(), "clean is explicit: age filter off")
        self.assertFalse((self.project / ".glog" / "glog-scan.sarif").exists())

    # --- report --------------------------------------------------------------

    def test_every_run_writes_a_disk_report(self) -> None:
        result = self.scan()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        # The report is always emitted on stdout; the .glog/disk-usage.txt
        # copy is a diagnostic and is pruned from the curated .glog/ contract
        # (GLOG_KEEP_OPTIONAL=true keeps it).
        self.assertIn("Disk report:", result.stdout)
        self.assertFalse((self.project / ".glog" / "disk-usage.txt").exists())
        kept = self.scan(env={"GLOG_KEEP_OPTIONAL": "true"})
        self.assertEqual(kept.returncode, 0, kept.stdout + kept.stderr)
        report = self.project / ".glog" / "disk-usage.txt"
        self.assertTrue(report.exists())
        body = report.read_text()
        self.assertIn("stages:", body)
        self.assertIn("free at start:", body)
        self.assertIn("glog images on disk:", body)


if __name__ == "__main__":
    unittest.main()
