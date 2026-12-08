#!/usr/bin/env python3
"""The --sca-lite path: glog-sca delivered from ghcr without a docker daemon.

glog.sh is the only client entry point and ghcr.io is how it delivers
everything - including to runners with no daemon. Two halves are checked:

  * sca_cli_fetch.py against a fake OCI registry (token, index -> image
    manifest, blobs): it unpacks /glog-sca-cli, refuses digest mismatches,
    and cannot be walked out of the destination by a hostile tar member;
  * glog.sh scan --sca-lite runs the fetched CLI with the runner's python3
    on a PATH that contains no docker at all, writes .glog/sbom.cdx.json
    (+ gaps), and only offers the server round-trip when a token exists.

Run: python3 -m unittest discover -s tests -v
"""
from __future__ import annotations

import gzip
import hashlib
import http.server
import io
import json
import os
import subprocess
import tarfile
import tempfile
import threading
import unittest
from pathlib import Path

ACTION_DIR = Path(__file__).resolve().parent.parent
FETCHER = ACTION_DIR / "sca_cli_fetch.py"

REPO = "glogai/glog-scan-scacli-test"


def _layer(members: dict[str, str]) -> bytes:
    """A gzipped tar layer carrying /glog-sca-cli/<path> files."""
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        for name, text in members.items():
            data = text.encode()
            info = tarfile.TarInfo(name=f"glog-sca-cli/{name}")
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
    return buf.getvalue()


CLI_MEMBERS = {
    "glog_sca.py": "print('stub sca cli')\n",
    "supply_chain/__init__.py": "",
}


class _RegistryHandler(http.server.BaseHTTPRequestHandler):
    """A minimal OCI pull endpoint built from the class-level documents."""

    def log_message(self, *args):  # silence
        pass

    def _send(self, code, body: bytes, ctype="application/octet-stream"):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):  # noqa: N802 - http.server API
        doc = type(self)
        if self.path.startswith("/token"):
            auth = self.headers.get("Authorization")
            doc.token_auth = auth
            if doc.require_auth and not (auth or "").startswith("Basic "):
                return self._send(403, b"denied")
            return self._send(200, json.dumps({"token": "t"}).encode(), "application/json")
        for digest, blob in doc.blobs.items():
            if self.path.endswith(f"/blobs/{digest}"):
                body = blob
                if doc.corrupt:
                    body = body + b"!"  # the digest no longer matches
                return self._send(200, body)
        if "/manifests/" in self.path:
            name = type(self).media_for(self.path)
            return self._send(200, json.dumps(name).encode(),
                              "application/vnd.oci.image.manifest.v1+json")
        return self._send(404, b"not found")

    @classmethod
    def media_for(cls, path):
        digest = path.rsplit("/", 1)[-1]
        return cls.manifests.get(digest, cls.manifests["index"])


class FetcherTests(unittest.TestCase):
    def _serve(self, members=CLI_MEMBERS, corrupt=False, require_auth=False):
        blob = _layer(members)
        digest = "sha256:" + hashlib.sha256(blob).hexdigest()
        manifest = {"schemaVersion": 2,
                    "mediaType": "application/vnd.oci.image.manifest.v1+json",
                    "layers": [{"digest": digest, "size": len(blob)}]}
        m_digest = "sha256:" + hashlib.sha256(json.dumps(manifest).encode()).hexdigest()
        index = {"schemaVersion": 2,
                 "mediaType": "application/vnd.oci.image.index.v1+json",
                 "manifests": [{
                     "mediaType": "application/vnd.oci.image.manifest.v1+json",
                     "digest": m_digest, "size": 1,
                     "platform": {"os": "linux", "architecture": "amd64"}}]}
        handler = type("Handler", (_RegistryHandler,), {
            "blobs": {digest: blob, m_digest: json.dumps(manifest).encode()},
            "manifests": {"index": index, m_digest: manifest},
            "corrupt": corrupt,
            "require_auth": require_auth,
            "token_auth": None,
        })
        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        # Cleanups run LIFO: join after the loop is told to stop.
        self.addCleanup(thread.join)
        self.addCleanup(server.shutdown)
        self.addCleanup(server.server_close)
        self.handler_class = handler
        return f"http://127.0.0.1:{server.server_address[1]}"

    def _fetch(self, registry, dest, env=None):
        full = dict(os.environ)
        for name in ("GLOG_GHCR_TOKEN", "GITHUB_TOKEN", "GLOG_GHCR_USER"):
            full.pop(name, None)
        if env:
            full.update(env)
        return subprocess.run(
            ["python3", str(FETCHER), "--registry", registry, "--repo", REPO,
             "--tag", "latest", "--dest", str(dest)],
            capture_output=True, text=True, timeout=120, env=full)

    def test_the_cli_directory_is_unpacked_from_the_image_layers(self):
        registry = self._serve()
        with tempfile.TemporaryDirectory() as td:
            dest = Path(td) / "cli"
            result = self._fetch(registry, dest)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual((dest / "glog_sca.py").read_text(), CLI_MEMBERS["glog_sca.py"])
            self.assertTrue((dest / "supply_chain" / "__init__.py").exists())

    def test_a_blob_that_does_not_match_its_digest_is_refused(self):
        registry = self._serve(corrupt=True)
        with tempfile.TemporaryDirectory() as td:
            result = self._fetch(registry, Path(td) / "cli")
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("digest", result.stderr)

    def test_a_hostile_tar_member_cannot_escape_the_destination(self):
        members = dict(CLI_MEMBERS)
        members["../../escaped"] = "nope\n"
        registry = self._serve(members=members)
        with tempfile.TemporaryDirectory() as td:
            dest = Path(td) / "cli"
            result = self._fetch(registry, dest)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertFalse((Path(td) / "escaped").exists())
            self.assertFalse((Path(td) / "escaped").exists())

    def test_a_private_package_without_credentials_says_what_to_set(self):
        registry = self._serve(require_auth=True)
        with tempfile.TemporaryDirectory() as td:
            result = self._fetch(registry, Path(td) / "cli")
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("GLOG_GHCR_TOKEN", result.stderr)

    def test_a_pat_is_offered_as_basic_auth_to_the_token_exchange(self):
        registry = self._serve(require_auth=True)
        with tempfile.TemporaryDirectory() as td:
            result = self._fetch(registry, Path(td) / "cli",
                                 env={"GLOG_GHCR_TOKEN": "ghp_test",
                                      "GLOG_GHCR_USER": "ci-bot"})
            self.assertEqual(result.returncode, 0, result.stderr)
            import base64
            self.assertEqual(
                self.handler_class.token_auth,
                "Basic " + base64.b64encode(b"ci-bot:ghp_test").decode())
            self.assertTrue((Path(td) / "cli" / "glog_sca.py").exists())


STUB_CLI = """import json, os, sys
out = None
argv = sys.argv
for i, a in enumerate(argv):
    if a == "--out":
        out = argv[i + 1]
assert out, argv
os.makedirs(os.path.dirname(out), exist_ok=True)
with open(out, "w") as fh:
    json.dump({"bomFormat": "CycloneDX", "specVersion": "1.6", "components": [
        {"type": "library", "name": "left-pad", "version": "1.3.0",
         "purl": "pkg:npm/left-pad@1.3.0"}]}, fh)
gaps = [a for a in argv[argv.index("--gaps-out") + 1:argv.index("--gaps-out") + 2]]
if gaps:
    with open(gaps[0], "w") as fh:
        json.dump({"gaps": [], "escalate": "stub"}, fh)
print("glog-sca: 1 components (standard) ->", out)
"""


class ScaLiteFlowTests(unittest.TestCase):
    """--sca-lite on a PATH without docker: the daemon is not needed."""

    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory(prefix="glog-sca-lite-")
        self.root = Path(self.tmp.name)
        self.project = self.root / "project"
        self.project.mkdir()
        (self.project / "package.json").write_text('{"name":"app","dependencies":{}}\n')
        self.cli = self.root / "cli"
        self.cli.mkdir()
        (self.cli / "glog_sca.py").write_text(STUB_CLI)
        # A docker that is a tripwire: reaching it means the "docker-free"
        # path reached for the daemon after all.
        self.bin = self.root / "bin"
        self.bin.mkdir()
        self.docker_calls = self.root / "docker-was-called"
        (self.bin / "docker").write_text(
            f"#!/bin/sh\ntouch '{self.docker_calls}'\nexit 127\n")
        (self.bin / "docker").chmod(0o755)
        (self.root / "tmp").mkdir()

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def run_scan(self, *extra: str, env: dict[str, str] | None = None):
        full_env = dict(os.environ)
        for name in ("GLOG_TOKEN", "GLOGSERVICE", "GLOG_API_URL", "GLOG_IMAGE_SBOM",
                     "GLOG_IMAGE_OSS", "GLOG_SCA_CLI_DIR", "GLOG_OFFLINE",
                     "GLOG_MIN_FREE_GB", "GLOG_SKIP_SPACE_CHECK"):
            full_env.pop(name, None)
        full_env["PATH"] = f"{self.bin}{os.pathsep}{os.environ['PATH']}"
        full_env["TMPDIR"] = str(self.root / "tmp")
        full_env["GLOG_SCA_CLI_DIR"] = str(self.cli)
        if env:
            full_env.update(env)
        return subprocess.run(
            ["bash", str(ACTION_DIR / "glog.sh"), "scan", "--path", str(self.project),
             "--sca-lite", *extra],
            cwd=str(self.root), env=full_env, capture_output=True, text=True, timeout=300)

    def test_sbom_and_gaps_are_written_without_any_docker_call(self):
        result = self.run_scan()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("SCA (sca-lite)", result.stdout)
        self.assertFalse(self.docker_calls.exists(),
                         "the docker-free path reached for the daemon")
        sbom = self.project / ".glog" / "sbom.cdx.json"
        self.assertTrue(sbom.exists())
        bom = json.loads(sbom.read_text())
        self.assertEqual(bom["components"][0]["purl"], "pkg:npm/left-pad@1.3.0")
        self.assertTrue((self.project / ".glog" / "sbom.gaps.json").exists())

    def test_cbom_is_warned_not_attempted(self):
        result = self.run_scan("--cbom")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("needs the container stages", result.stderr)

    def test_vex_without_a_token_keeps_the_sbom_local(self):
        result = self.run_scan("--vex")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("without GLOG_TOKEN", result.stderr)


if __name__ == "__main__":
    unittest.main()
