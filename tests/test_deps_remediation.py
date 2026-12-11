#!/usr/bin/env python3
"""The --remediate-deps path of glog.sh against a stub docker.

Dependency (SCA) remediation is a stage pair, not a single call: the oss
stage has to run (it writes the .glog/sca-findings.json sidecar) and the
deps-remediation image then runs last, only when the sidecar exists, and
glog.sh renders the client-facing pull-request body afterwards.

Run: python3 -m unittest discover -s tests -v
"""
from __future__ import annotations

import os
import subprocess
import tempfile
import unittest
from pathlib import Path

from test_scan_flow import DOCKER_STUB

ACTION_DIR = Path(__file__).resolve().parent.parent
DEPS_IMAGE = "glog-scan-deps-remediation-9ebd"
OSS_IMAGE = "glog-scan-oss-cc90"

LEAKED = ("GLOG_TOKEN", "GLOGSERVICE", "GLOG_API_URL", "GLOG_REMEDIATION_MODE",
          "REMEDIATE", "REMEDIATE_DEPS", "GLOG_IMAGE_DEPS_REMEDIATION",
          "GLOG_DEPSCAN_VDB_VOLUME", "GLOG_DEPS_RECHECK_PHASE")


class DepsRemediationFlowTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory(prefix="glog-deps-flow-")
        self.root = Path(self.tmp.name)
        self.bin = self.root / "bin"
        self.bin.mkdir()
        self.log = self.root / "calls.log"
        self.log.write_text("")
        docker = self.bin / "docker"
        docker.write_text(DOCKER_STUB)
        docker.chmod(0o755)
        self.project = self.root / "project"
        self.project.mkdir()
        (self.project / "app.py").write_text("print(1)\n")

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def run_scan(self, *args: str, env: dict[str, str] | None = None) -> subprocess.CompletedProcess:
        full_env = dict(os.environ)
        for name in LEAKED:
            full_env.pop(name, None)
        full_env["PATH"] = f"{self.bin}{os.pathsep}{full_env['PATH']}"
        full_env["STUB_LOG"] = str(self.log)
        full_env["GLOG_SKIP_IMAGE_VERIFY"] = "true"
        full_env.setdefault("GLOG_TOKEN", "stub-token")
        if env:
            full_env.update(env)
        return subprocess.run(
            ["bash", str(ACTION_DIR / "glog.sh"), "scan", "--path", str(self.project),
             "--lang", "python", *args],
            cwd=str(self.root), env=full_env, capture_output=True, text=True, timeout=300)

    def images(self) -> list[str]:
        out: list[str] = []
        current: list[str] | None = None
        for line in self.log.read_text().splitlines():
            if line == "##CALL":
                current = []
                out.append(current)  # type: ignore[arg-type]
            elif current is not None:
                current.append(line)
        images = []
        for args in out:
            if args and args[0] in ("run", "pull", "manifest"):
                images.append((args[-1] if args else "").removeprefix("ghcr.io/glogai/"))
        return images

    def test_remediate_deps_queues_oss_and_runs_the_deps_image_last(self) -> None:
        result = self.run_scan("--remediate-deps", "--client", "test", "--env", "dev",
                               env={"STUB_OSS_SIDECAR": "1"})
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        images = self.images()
        self.assertIn(OSS_IMAGE, images)
        self.assertIn(DEPS_IMAGE, images)
        self.assertEqual(images[-1], DEPS_IMAGE)
        self.assertTrue(any("resolver" in i for i in images), images)
        # Without the flag the image logs "skipping the dependency pass" and
        # upgrades nothing; the host has to turn the pass on.
        deps_call = self.log.read_text()
        self.assertIn("GLOG_REMEDIATION_DEPS_ENABLED", deps_call)
        self.assertIn("GLOG_REMEDIATION_DEPS_APPLY", deps_call)

    def test_remediate_deps_needs_no_explicit_remediate(self) -> None:
        result = self.run_scan("--remediate-deps", env={"STUB_OSS_SIDECAR": "1"})
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("glog-scan-remediation", " ".join(self.images()))

    def test_deps_stage_skips_without_the_sidecar(self) -> None:
        result = self.run_scan("--remediate-deps")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("dependency remediation skipped", result.stderr + result.stdout)
        self.assertNotIn(DEPS_IMAGE, self.images())

    def test_plain_scan_gets_neither_stage(self) -> None:
        result = self.run_scan()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        images = self.images()
        self.assertNotIn(OSS_IMAGE, images)
        self.assertNotIn(DEPS_IMAGE, images)
        self.assertFalse((self.project / ".glog" / "glog-pr-body.md").exists())

    def test_pr_body_is_rendered_after_remediation(self) -> None:
        result = self.run_scan("--remediate-deps", env={"STUB_OSS_SIDECAR": "1"})
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        body = self.project / ".glog" / "glog-pr-body.md"
        self.assertTrue(body.is_file(), "glog-pr-body.md was not rendered")
        text = body.read_text()
        self.assertIn("Glog.AI security scan", text)
        self.assertIn("lodash", text)
        self.assertIn("4.17.21", text)
        self.assertIn("express", text)
        # curated rendering: service internals can never reach the PR body
        for forbidden in ("stub-token", "GLOG_TOKEN", "qwen", "relay", "/app/"):
            self.assertNotIn(forbidden, text)


if __name__ == "__main__":
    unittest.main()
