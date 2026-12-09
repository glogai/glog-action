#!/usr/bin/env python3
"""The CBOM stage of glog.sh against a stub docker, with no containers.

run_cbom used to hardcode the pinned cdxgen image, so the one-image SCA
stack (GLOG_IMAGE_SBOM=glog-scan-oss-cc90, which skips the 8.6 GB
glog-scan-sbom-9828 pull entirely) still dragged that image in for the
crypto pass. What is checked here is the image selection:

  * no override  -> registry + pinned cdxgen image, --pull always;
  * an override  -> the named image verbatim (no registry prefix) and no
    pull (a local image is local; gscan.sh's image_override contract);
  * the override covers the sbom stage too, and the stage identity handed
    to the container (GLOG_IMAGE) stays the pinned stage name either way,
    because entrypoint.py dispatches the pass on the exact tag.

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
CDXGEN_IMAGE = "glog-scan-sbom-9828"
OSS_OVERRIDE = "glog-scan-oss-cc90:cbomtest"


class GlogShCbomFlowTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory(prefix="glog-cbom-flow-")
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
        (self.project / "package.json").write_text('{"name":"app","dependencies":{}}\n')
        # --lang sbom implies WITH_SBOM, and the stub only writes the SBOM for
        # a container whose image name carries "sbom". Under the override the
        # name is glog-scan-oss-cc90:cbomtest, so seed one: this test is
        # about which image runs, not about what cdxgen puts in it.
        (self.project / ".glog").mkdir()
        (self.project / ".glog" / "sbom.cdx.json").write_text(
            '{"bomFormat":"CycloneDX","components":[{"type":"library","name":"x","version":"1.0","purl":"pkg:npm/x@1.0"}]}\n')

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def run_scan(self, env: dict[str, str] | None = None) -> subprocess.CompletedProcess:
        full_env = dict(os.environ)
        for name in ("GLOG_TOKEN", "GLOGSERVICE", "GLOG_IMAGE_SBOM", "GLOG_IMAGE_OSS"):
            full_env.pop(name, None)
        full_env["PATH"] = f"{self.bin}{os.pathsep}{full_env['PATH']}"
        full_env["STUB_LOG"] = str(self.log)
        full_env["GLOG_SKIP_IMAGE_VERIFY"] = "true"
        if env:
            full_env.update(env)
        return subprocess.run(
            ["bash", str(ACTION_DIR / "glog.sh"), "scan",
             "--path", str(self.project), "--lang", "kotlin,sbom", "--cbom"],
            cwd=str(self.root), env=full_env, capture_output=True, text=True, timeout=300)

    def calls(self) -> list[dict]:
        out: list[dict] = []
        for line in self.log.read_text().splitlines():
            if line == "##CALL":
                out.append({"args": []})
            elif out:
                out[-1]["args"].append(line)
        # The disk guard queries docker (info, image inspect, ps) without
        # starting anything; housekeeping is not a stage invocation.
        out[:] = [c for c in out if c["args"] and c["args"][0] in ("run", "pull", "manifest")]
        for call in out:
            args = call["args"]
            # run_cbom ends `... IMAGE -c SCRIPT`, so the image is the token
            # before -c; every other stage ends with the image itself.
            if "-c" in args:
                call["image"] = args[args.index("-c") - 1]
            else:
                call["image"] = (args[-1] if args else "")
            call["env"] = {}
            for i, arg in enumerate(args[:-1]):
                if arg == "-e" and i + 1 < len(args):
                    name, sep, value = args[i + 1].partition("=")
                    call["env"][name] = value if sep else None
        return out

    def cbom_call(self) -> dict:
        hits = [c for c in self.calls() if any("cbom_detector.py" in a for a in c["args"])]
        self.assertEqual(len(hits), 1, "exactly one CBOM container is expected")
        return hits[0]

    def stage_call(self, suffix: str) -> dict:
        # The CBOM pass runs the same image with --entrypoint sh; it is not
        # the stage container this looks for.
        hits = [c for c in self.calls()
                if not any("cbom_detector.py" in a for a in c["args"])
                and (c["image"].removeprefix("ghcr.io/glogai/").removesuffix(":cbomtest") == suffix
                     or c["env"].get("GLOG_IMAGE") == suffix)]
        self.assertEqual(len(hits), 1, f"exactly one {suffix} container is expected")
        return hits[0]

    def test_without_override_the_pinned_cdxgen_image_is_pulled(self) -> None:
        result = self.run_scan()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        call = self.cbom_call()
        self.assertEqual(call["image"], f"ghcr.io/glogai/{CDXGEN_IMAGE}")
        self.assertIn("--pull", call["args"])
        self.assertIn("always", call["args"])
        self.assertIn("--entrypoint", call["args"])
        self.assertIn(f"{self.project}:/app", call["args"])
        # The sbom stage keeps the registry reference and the pull too.
        stage = self.stage_call(CDXGEN_IMAGE)
        self.assertEqual(stage["image"], f"ghcr.io/glogai/{CDXGEN_IMAGE}")
        self.assertIn("always", stage["args"])

    def test_override_is_used_verbatim_and_never_pulled(self) -> None:
        result = self.run_scan(env={"GLOG_IMAGE_SBOM": OSS_OVERRIDE})
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        call = self.cbom_call()
        self.assertEqual(call["image"], OSS_OVERRIDE)
        self.assertNotIn("--pull", call["args"],
                         "a registry pull of a local-only name is a failed stage")
        self.assertNotIn(CDXGEN_IMAGE, "\n".join(call["args"]),
                         "the cdxgen image must not be referenced under the override")
        # Same override covers the sbom stage (gscan.sh's image_override),
        # while the container still learns the pinned stage identity: the
        # oss image runs the cdxgen branch, not the depscan one.
        stage = self.stage_call(CDXGEN_IMAGE)
        self.assertEqual(stage["image"], OSS_OVERRIDE)
        self.assertNotIn("--pull", stage["args"])
        self.assertEqual(stage["env"].get("GLOG_IMAGE"), CDXGEN_IMAGE)

    def test_other_stages_are_not_touched_by_the_sbom_override(self) -> None:
        result = self.run_scan(env={"GLOG_IMAGE_SBOM": OSS_OVERRIDE})
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        stage = self.stage_call("glog-scan-kotlin-d734")
        self.assertEqual(stage["image"], "ghcr.io/glogai/glog-scan-kotlin-d734")
        self.assertIn("always", stage["args"])

    def test_a_failed_cbom_does_not_fail_the_scan(self) -> None:
        result = self.run_scan(env={"GLOG_IMAGE_SBOM": OSS_OVERRIDE,
                                    "STUB_DOCKER_FAIL": "cbom_detector.py"})
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("CBOM generation failed", result.stdout + result.stderr)


if __name__ == "__main__":
    unittest.main()
