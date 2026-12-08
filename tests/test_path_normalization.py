#!/usr/bin/env python3
"""Two bugs the end-to-end matrix caught in glog.sh.

  * a relative --path reached the containers as -v proj:/app, which docker
    silently turned into a NAMED VOLUME: the stage scanned an empty /app and
    "succeeded" with an empty SBOM/SARIF;
  * GLOG_DEPSCAN_VDB_VOLUME is documented (CI examples) as accepting a
    cached host directory, but the code piped it through docker-volume
    bookkeeping, so any path aborted with the daemon's volume-name error.

Run: python3 -m unittest discover -s tests -v
"""
from __future__ import annotations

import os
import subprocess
import tempfile
import unittest
from pathlib import Path

ACTION_DIR = Path(__file__).resolve().parent.parent


class PathNormalizationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory(prefix="glog-path-")
        self.root = Path(self.tmp.name)
        self.bin = self.root / "bin"
        self.bin.mkdir()
        self.shim_log = self.root / "docker.log"
        (self.bin / "docker").write_text(
            "#!/bin/sh\n"
            f"echo \"$*\" >> '{self.shim_log}'\n"
            "case \"$1\" in\n"
            "  ps) exit 0 ;;\n"
            "  rm) exit 0 ;;\n"
            "  image) exit 1 ;;\n"          # not present locally
            "  manifest) exit 1 ;;\n"       # not present in registry
            "  pull) exit 0 ;;\n"
            "  *) exit 127 ;;\n"
            "esac\n")
        (self.bin / "docker").chmod(0o755)

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def _env(self, **extra):
        full = dict(os.environ)
        for name in ("GLOG_TOKEN", "GLOG_API_URL", "GLOG_IMAGE_SBOM",
                     "GLOG_IMAGE_OSS", "GLOG_DEPSCAN_VDB_VOLUME",
                     "GLOG_SKIP_IMAGE_VERIFY", "GLOG_SKIP_SPACE_CHECK",
                     "GLOG_OFFLINE", "GLOG_SCA_CLI_DIR", "GLOG_MIN_FREE_GB"):
            full.pop(name, None)
        full["PATH"] = f"{self.bin}{os.pathsep}{os.environ['PATH']}"
        full["TMPDIR"] = str(self.root / "tmp")
        os.makedirs(full["TMPDIR"], exist_ok=True)
        full.update(extra)
        return full

    def _scan(self, path, env=None, *extra):
        return subprocess.run(
            ["bash", str(ACTION_DIR / "glog.sh"), "scan", "--path", path, *extra],
            cwd=str(self.root), env=env or self._env(),
            capture_output=True, text=True, timeout=300)

    def test_a_missing_path_is_a_clear_error_not_a_silent_empty_scan(self):
        result = self._scan(str(self.root / "nope"))
        self.assertEqual(result.returncode, 1)
        self.assertIn("--path does not exist", result.stderr)

    def test_relative_paths_are_normalized_to_absolute(self):
        # What the CLI receives as --src is exactly what the container
        # stages would have mounted: it must be absolute or docker turns a
        # relative path into an empty named volume.
        proj = self.root / "proj"
        proj.mkdir()
        (proj / "requirements.txt").write_text("six==1.16.0\n")
        cli = self.root / "cli"
        cli.mkdir()
        received = self.root / "stub-args"
        (cli / "glog_sca.py").write_text(
            "import os, sys\n"
            "open(os.environ['STUB_OUT'], 'w').write('\\0'.join(sys.argv[1:]))\n"
            "import json, pathlib\n"
            "out = sys.argv[sys.argv.index('--out') + 1]\n"
            "pathlib.Path(out).write_text(json.dumps({'components': []}))\n"
            "gaps = sys.argv[sys.argv.index('--gaps-out') + 1]\n"
            "pathlib.Path(gaps).write_text(json.dumps({'gaps': []}))\n")
        env = self._env(GLOG_OFFLINE="1", GLOG_SCA_CLI_DIR=str(cli),
                        STUB_OUT=str(received))
        result = self._scan("proj", env, "--sca-lite")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        argv = received.read_text().split("\0")
        self.assertEqual(argv[argv.index("--src") + 1], str(proj))

    def test_vdb_volume_variable_accepts_a_host_directory(self):
        proj = self.root / "proj"
        proj.mkdir()
        (proj / "requirements.txt").write_text("six==1.16.0\n")
        vdb = self.root / "vdb-cache"
        env = self._env(GLOG_DEPSCAN_VDB_VOLUME=str(vdb))
        result = self._scan(str(proj), env, "--lang", "oss")
        out = result.stdout + result.stderr
        self.assertTrue(vdb.is_dir(),
                        f"bind-path VDB was not prepared: {out[-500:]}")
        # The old failure mode: the daemon rejecting the path as a name.
        self.assertNotIn("invalid characters for a local volume name", out)
        # A path must never be handed to docker volume create.
        if self.shim_log.exists():
            self.assertNotIn("volume create", self.shim_log.read_text())


if __name__ == "__main__":
    unittest.main()
