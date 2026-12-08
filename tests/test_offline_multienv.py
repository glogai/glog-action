"""Air-gap / multi-environment contract: the offline, vdb-refresh and proxy inputs.

The action translates the three inputs into the environment contract the
scanner side (glog-tools: gscan.sh / entrypoint.py) consumes --
GLOG_OFFLINE=1, GLOG_VDB_REFRESH=never|<hours> and HTTP_PROXY/HTTPS_PROXY --
and glog.sh honours that contract host-side: offline neutralises every
network attempt the script makes on its own (the registry probe, the forced
image pulls, the VDB seed pull) and forces the supply-chain scan offline, so
an air-gapped run can neither fail on egress it does not have nor report a
silent clean pass it did not earn (the supply-chain result is stamped
'advisories: skipped (offline)' by the scanner side).

Three layers, mirroring how this suite tests a composite action:
  * the input surface: defaults and honest descriptions, read out of action.yml;
  * the "Glog Scan" step executed as the runner would execute it -- its env:
    block expanded from the inputs and its run script replayed against a stub
    glog.sh that records the constructed command environment;
  * glog.sh itself against the stub docker of test_scan_flow.

PyYAML is not otherwise needed by these tests, so a checkout without it skips
rather than errors.
"""
from __future__ import annotations

import os
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

try:
    import yaml
except ImportError:  # pragma: no cover - depends on the checkout
    yaml = None

ACTION_DIR = Path(__file__).resolve().parent.parent
ACTION = ACTION_DIR / "action.yml"
GLOG_SH = ACTION_DIR / "glog.sh"
IMAGES_ENV = ACTION_DIR / "images.env"

from test_scan_flow import DOCKER_STUB  # noqa: E402

DEPSCAN_IMAGE = re.search(
    r"^GLOG_SCAN_IMAGE_OSS_DEPSCAN=(\S+)", IMAGES_ENV.read_text(), re.M
).group(1)

PROXY_NAMES = ("HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy",
               "NO_PROXY", "no_proxy", "ALL_PROXY", "all_proxy")
# Names that change what a scan under test does (or does not) attempt. The
# caller's values must not leak in, the same rule the other flow tests apply.
LEAKED = tuple(sorted({
    "GLOG_OFFLINE", "GLOG_VDB_REFRESH", "GLOG_VDB_CACHE", "GLOG_VDB_CACHE_DIR",
    "GLOG_SKIP_IMAGE_VERIFY", "GLOG_DEPSCAN_VDB_VOLUME",
    "SUPPLY_CHAIN_ENABLED", "SUPPLY_CHAIN_POLICY", "SUPPLY_CHAIN_OFFLINE",
    "SUPPLY_CHAIN_CACHE_ONLY", "SUPPLY_CHAIN_FAIL_ON", "SUPPLY_CHAIN_FORMAT",
    "VDB_AGE_HOURS", "VDB_HOME", "VDB_APP_ONLY", "VDB_DATABASE_URL",
    "GLOG_TOKEN", "GLOGSERVICE", "GLOG_API_URL", *PROXY_NAMES,
}))

# The environment the contract leaves behind, as the glog.sh invocation sees it.
CONTRACT = ("GLOG_OFFLINE", "SUPPLY_CHAIN_OFFLINE", "GLOG_VDB_REFRESH",
            "HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY")

# A stand-in for glog.sh: records argv plus the contract variables the run
# block exported for it, and succeeds. The real script is exercised separately
# against the stub docker.
GLOG_SH_STUB = r"""#!/bin/bash
{
  echo '##ARGS'
  # $0: the command head the run block built ("<action_path>/glog.sh");
  # "$@": the argv that followed it.
  printf '%s\n' "$0"
  for a in "$@"; do printf '%s\n' "$a"; done
  echo '##ENV'
  for v in __VARS__; do
    printf '%s=%s\n' "$v" "${!v-<unset>}"
  done
} >> "$STUB_LOG"
exit 0
""".replace("__VARS__", " ".join(CONTRACT))

EXPANSION = re.compile(r"\$\{\{\s*([^}]+?)\s*\}\}")


def clean_env(extra: dict[str, str]) -> dict[str, str]:
    """The caller's environment minus everything that steers a scan, plus extra."""
    env = dict(os.environ)
    for name in LEAKED:
        env.pop(name, None)
    for name in [k for k in env if k.startswith("GITHUB_") or k.startswith("GLOG_IMAGE_")]:
        del env[name]
    env.update(extra)
    return env


def expand(text: str, inputs: dict[str, str], action_path: str) -> str:
    """Expand ${{ ... }} the way the runner would before the shell sees it."""
    def one(match: re.Match) -> str:
        expr = match.group(1).strip()
        if expr.startswith("inputs."):
            value = inputs.get(expr[len("inputs."):], "")
        elif expr == "github.action_path":
            value = action_path
        else:
            # github.* and env.* knobs: fixed dummies for this step.
            value = ""
        if isinstance(value, bool):
            value = "true" if value else "false"
        return "" if value is None else str(value)
    return EXPANSION.sub(one, text)


class _ActionDoc:
    """The parsed action.yml shared by the source-level tests."""

    @classmethod
    def load(cls):
        if yaml is None:
            raise unittest.SkipTest("PyYAML is not installed")
        cls.doc = yaml.safe_load(ACTION.read_text(encoding="utf-8"))
        cls.steps = cls.doc["runs"]["steps"]
        cls.scan_step = next(s for s in cls.steps if s.get("name") == "Glog Scan")
        cls.defaults = {name: (meta or {}).get("default", "")
                        for name, meta in cls.doc["inputs"].items()}


class OfflineInputSurfaceTests(_ActionDoc, unittest.TestCase):
    """The inputs exist with the shipped defaults and descriptions that say
    what offline actually guarantees."""

    @classmethod
    def setUpClass(cls):
        cls.load()

    def test_inputs_exist_with_shipped_defaults(self):
        for name, default in (("offline", "false"), ("vdb-refresh", ""), ("proxy", "")):
            inp = self.doc["inputs"][name]
            self.assertEqual(inp["default"], default, f"default of {name}")
            self.assertFalse(inp.get("required", False), f"{name} must be optional")

    def test_offline_description_sells_the_air_gap_guarantees(self):
        desc = self.doc["inputs"]["offline"]["description"]
        # The three claims that make offline trustworthy rather than lucky.
        for claim in ("air-gap", "self-hosted", "advisories: skipped (offline)",
                      "docs/airgap-runbook.md"):
            self.assertIn(claim, desc)

    def test_vdb_refresh_description_names_both_accepteds_and_the_default(self):
        desc = self.doc["inputs"]["vdb-refresh"]["description"]
        for claim in ("never", "168", "GLOG_VDB_REFRESH", "docs/airgap-runbook.md"):
            self.assertIn(claim, desc)

    def test_proxy_description_names_the_variables_it_sets_and_passes_through(self):
        desc = self.doc["inputs"]["proxy"]["description"]
        for claim in ("HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY", "docs/airgap-runbook.md"):
            self.assertIn(claim, desc)


class GlogScanStepWiringTests(_ActionDoc, unittest.TestCase):
    """The step follows the INPUT_* convention: the inputs reach the run
    script through env:, never through an expression inside the shell."""

    @classmethod
    def setUpClass(cls):
        cls.load()

    def test_env_block_passes_the_inputs_verbatim(self):
        env = self.scan_step["env"]
        self.assertEqual(env["INPUT_OFFLINE"], "${{ inputs.offline }}")
        self.assertEqual(env["INPUT_VDB_REFRESH"], "${{ inputs.vdb-refresh }}")
        self.assertEqual(env["INPUT_PROXY"], "${{ inputs.proxy }}")

    def test_run_block_carries_no_input_expression_expansion(self):
        self.assertNotIn("${{ inputs.", self.scan_step["run"])

    def test_run_block_validates_before_exporting(self):
        script = self.scan_step["run"]
        self.assertIn("INPUT_VDB_REFRESH", script)
        self.assertRegex(script, r"\^\(never\|\[1-9\]\[0-9\]\*\)\$|\^\(.*never.*\)")
        self.assertIn("::error::", script)
        self.assertIn("export GLOG_OFFLINE=1", script)
        self.assertIn("export SUPPLY_CHAIN_OFFLINE=true", script)
        self.assertIn('export HTTP_PROXY="$INPUT_PROXY"', script)
        self.assertIn('export HTTPS_PROXY="$INPUT_PROXY"', script)


class GlogScanStepContractTests(_ActionDoc, unittest.TestCase):
    """Behavioural contract: replay the run block the way the runner would
    and assert what the constructed glog.sh invocation carries."""

    @classmethod
    def setUpClass(cls):
        cls.load()

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="glog-scan-step-")
        self.root = Path(self.tmp.name)
        self.stub_dir = self.root / "action-stub"
        self.stub_dir.mkdir()
        stub = self.stub_dir / "glog.sh"
        stub.write_text(GLOG_SH_STUB)
        stub.chmod(0o755)
        self.log = self.root / "calls.log"
        self.log.write_text("")

    def tearDown(self):
        self.tmp.cleanup()

    def run_step(self, inputs: dict[str, str] | None = None,
                 extra_env: dict[str, str] | None = None) -> subprocess.CompletedProcess:
        merged = dict(self.defaults)
        merged.update(inputs or {})
        env = clean_env({"STUB_LOG": str(self.log),
                         "GITHUB_WORKSPACE": str(self.root)})
        for name, value in self.scan_step["env"].items():
            env[name] = expand(str(value), merged, str(self.stub_dir))
        script = expand(self.scan_step["run"], merged, str(self.stub_dir))
        if extra_env:
            env.update(extra_env)
        return subprocess.run(["bash", "-c", script], cwd=str(self.root),
                              env=env, capture_output=True, text=True, timeout=120)

    def invocations(self) -> list[dict]:
        out = []
        for block in self.log.read_text().split("##ARGS\n")[1:]:
            args_part, _, env_part = block.partition("##ENV\n")
            out.append({
                "args": args_part.splitlines(),
                "env": dict(line.split("=", 1) for line in env_part.splitlines() if "=" in line),
            })
        return out

    # --- defaults ----------------------------------------------------------

    def test_defaults_construct_a_plain_invocation_without_the_contract(self):
        result = self.run_step()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        calls = self.invocations()
        self.assertEqual(len(calls), 1)
        self.assertTrue(calls[0]["args"][0].endswith("glog.sh"))
        self.assertEqual(calls[0]["args"][1], "scan")
        env = calls[0]["env"]
        # Nothing offline is exported: offline=false exports no GLOG_OFFLINE,
        # empty vdb-refresh leaves the scanner default (168) alone, and an
        # empty proxy must not fabricate the variables.
        self.assertEqual(env["GLOG_OFFLINE"], "<unset>")
        self.assertEqual(env["GLOG_VDB_REFRESH"], "<unset>")
        self.assertEqual(env["HTTP_PROXY"], "<unset>")
        self.assertEqual(env["HTTPS_PROXY"], "<unset>")
        # supply-chain-offline stays at its own input default.
        self.assertEqual(env["SUPPLY_CHAIN_OFFLINE"], "false")

    # --- offline ------------------------------------------------------------

    def test_offline_true_exports_the_offline_contract(self):
        result = self.run_step({"offline": "true"})
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        env = self.invocations()[0]["env"]
        self.assertEqual(env["GLOG_OFFLINE"], "1")
        # Belt and braces even though gscan.sh derives it from GLOG_OFFLINE.
        self.assertEqual(env["SUPPLY_CHAIN_OFFLINE"], "true")

    def test_offline_true_keeps_the_requested_scan_arguments(self):
        result = self.run_step({"offline": "true", "supply-chain": "true"})
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        call = self.invocations()[0]
        self.assertIn("--supply-chain", call["args"])
        self.assertEqual(call["env"]["SUPPLY_CHAIN_OFFLINE"], "true")

    # --- vdb-refresh ---------------------------------------------------------

    def test_vdb_refresh_never_and_hours_reach_glog_vdb_refresh(self):
        for value in ("never", "72"):
            self.log.write_text("")
            result = self.run_step({"vdb-refresh": value})
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertEqual(self.invocations()[0]["env"]["GLOG_VDB_REFRESH"], value)

    def test_vdb_refresh_invalid_is_refused_before_glog_sh_runs(self):
        for value in ("weekly", "0", "-3", "12.5", "8h", "0168", " ", "never-more"):
            self.log.write_text("")
            result = self.run_step({"vdb-refresh": value})
            output = result.stdout + result.stderr
            self.assertNotEqual(result.returncode, 0, f"accepted vdb-refresh={value!r}")
            self.assertIn("vdb-refresh", output)
            self.assertIn("never", output)
            self.assertIn("::error::", output)
            self.assertEqual(self.invocations(), [], "glog.sh must not run")

    # --- proxy ---------------------------------------------------------------

    def test_proxy_sets_both_proxy_variables_when_non_empty(self):
        result = self.run_step({"proxy": "http://proxy.internal:3128"})
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        env = self.invocations()[0]["env"]
        self.assertEqual(env["HTTP_PROXY"], "http://proxy.internal:3128")
        self.assertEqual(env["HTTPS_PROXY"], "http://proxy.internal:3128")

    def test_empty_proxy_leaves_inherited_proxy_variables_untouched(self):
        result = self.run_step({}, extra_env={"HTTP_PROXY": "http://inherited:8080"})
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        env = self.invocations()[0]["env"]
        self.assertEqual(env["HTTP_PROXY"], "http://inherited:8080")
        self.assertEqual(env["HTTPS_PROXY"], "<unset>")

    def test_no_proxy_passes_through_from_the_job_environment(self):
        result = self.run_step({"proxy": "http://proxy.internal:3128"},
                               extra_env={"NO_PROXY": "localhost,169.254.169.254"})
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        env = self.invocations()[0]["env"]
        self.assertEqual(env["NO_PROXY"], "localhost,169.254.169.254")
        self.assertEqual(env["HTTP_PROXY"], "http://proxy.internal:3128")


class GlogShOfflineTests(unittest.TestCase):
    """glog.sh honouring the contract host-side, against the stub docker."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="glog-offline-flow-")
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
        (self.project / "app.kt").write_text("fun main() {}\n")
        # A pre-seeded VDB dir keeps the depscan stage off the seed-copy path
        # unless a test asks for it.
        self.vdb_dir = self.root / "vdb"
        self.vdb_dir.mkdir()
        (self.vdb_dir / "db.sqlite").write_text("seeded\n")

    def tearDown(self):
        self.tmp.cleanup()

    def run_scan(self, *extra: str, env: dict[str, str] | None = None) -> subprocess.CompletedProcess:
        full_env = clean_env({"PATH": f"{self.bin}{os.pathsep}{os.environ['PATH']}",
                              "STUB_LOG": str(self.log),
                              "GLOG_VDB_CACHE_DIR": str(self.vdb_dir)})
        if env:
            full_env.update(env)
        return subprocess.run(
            ["bash", str(GLOG_SH), "scan", "--path", str(self.project),
             "--lang", "kotlin", *extra],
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
            call["image"] = (args[-1] if args else "").removeprefix("ghcr.io/glogai/")
            call["env"] = {}
            for i, arg in enumerate(args[:-1]):
                if arg == "-e" and i + 1 < len(args):
                    name, sep, value = args[i + 1].partition("=")
                    call["env"][name] = value if sep else None
        return out

    def dep_scan_calls(self) -> list[dict]:
        return [c for c in self.calls() if c["image"] == DEPSCAN_IMAGE]

    def stage_calls(self) -> list[dict]:
        # The scan-stage containers: a `docker run` told which stage image it
        # is (the VDB seed / probe runs carry no -e GLOG_IMAGE).
        return [c for c in self.calls()
                if c["args"][:1] == ["run"] and "GLOG_IMAGE" in c["env"]]

    # --- container-side forwarding (gscan.sh's GLOG_OFFLINE_ARGS mirror) ----

    def test_offline_forwards_bare_glog_offline_into_every_stage_container(self):
        result = self.run_scan(env={"GLOG_OFFLINE": "1"})
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        calls = self.stage_calls()
        self.assertTrue(calls, "the offline run must still run stage containers")
        for call in calls:
            self.assertIn("GLOG_OFFLINE", call["env"])
            self.assertIsNone(call["env"]["GLOG_OFFLINE"],
                              "forwarded in the bare -e form, value read by docker "
                              "from the host environment, not baked into the argv")

    def test_proxy_trio_is_forwarded_bare_into_every_stage_container(self):
        proxy = "http://user:pass@proxy.internal:3128"
        result = self.run_scan(env={"GLOG_OFFLINE": "1", "HTTP_PROXY": proxy,
                                    "HTTPS_PROXY": proxy,
                                    "NO_PROXY": "localhost,169.254.169.254"})
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        calls = self.stage_calls()
        self.assertTrue(calls)
        for call in calls:
            for name in ("HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY"):
                self.assertIn(name, call["env"], f"{name} must reach the container")
                self.assertIsNone(call["env"][name], "bare -e form")
            for arg in call["args"]:
                self.assertNotIn("user:pass", arg,
                                 "proxy credentials must not reach the docker argv")

    def test_each_proxy_variable_is_forwarded_independently(self):
        result = self.run_scan(env={"NO_PROXY": "localhost,169.254.169.254"})
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        calls = self.stage_calls()
        self.assertTrue(calls)
        for call in calls:
            self.assertIsNone(call["env"]["NO_PROXY"])
            for name in ("GLOG_OFFLINE", "HTTP_PROXY", "HTTPS_PROXY"):
                self.assertNotIn(name, call["env"],
                                 f"{name} is unset on the host and must not appear")

    def test_unset_offline_and_proxy_forward_none_of_the_four(self):
        result = self.run_scan()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        calls = self.stage_calls()
        self.assertTrue(calls, "the control run must actually reach a stage container")
        for call in calls:
            for name in ("GLOG_OFFLINE", "HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY"):
                self.assertNotIn(name, call["env"],
                                 f"nothing is set on the host, {name} must not appear")

    # --- offline neutralises the host-side network attempts -----------------

    def test_offline_skips_the_registry_probe_and_the_forced_pulls(self):
        result = self.run_scan(env={"GLOG_OFFLINE": "1"})
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("Image verification skipped", result.stdout)
        for call in self.calls():
            self.assertNotIn("manifest", call["args"],
                             "the registry probe must not run when offline")
            self.assertNotIn("--pull", call["args"],
                             "an offline run must not force an image pull")

    def test_default_run_still_probes_the_registry_and_forces_pulls(self):
        # The guard's negative control: the two absences above must be caused
        # by the contract, not by the stub silently never reaching that code.
        result = self.run_scan()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertTrue(any(c["args"][:2] == ["manifest", "inspect"] for c in self.calls()),
                        "the registry probe should run when online")
        runs = [c for c in self.calls() if c["args"][:1] == ["run"]]
        self.assertTrue(runs and all("--pull" in c["args"] for c in runs),
                        "online runs keep --pull always")

    def test_offline_forces_supply_chain_offline_into_the_containers(self):
        result = self.run_scan("--supply-chain", env={"GLOG_OFFLINE": "1"})
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        for call in self.calls():
            if "SUPPLY_CHAIN_OFFLINE" in call["env"]:
                self.assertEqual(call["env"]["SUPPLY_CHAIN_OFFLINE"], "true")

    def test_offline_skips_the_vdb_seed_pull(self):
        cold = self.root / "cold-vdb"
        cold.mkdir()
        result = self.run_scan("--vex",
                               env={"GLOG_OFFLINE": "1", "GLOG_VDB_CACHE_DIR": str(cold),
                                    "GLOG_SKIP_IMAGE_VERIFY": "true"})
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual([c for c in self.calls() if c["args"][:1] == ["pull"]], [],
                         "an offline run must not try to pull the seed image")

    def test_online_vdb_seed_still_pulls_the_image(self):
        cold = self.root / "cold-vdb-online"
        cold.mkdir()
        result = self.run_scan("--vex",
                               env={"GLOG_VDB_CACHE_DIR": str(cold),
                                    "GLOG_SKIP_IMAGE_VERIFY": "true"})
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertTrue(any(c["args"][:1] == ["pull"] for c in self.calls()),
                        "the seed path should still pull when online")

    # --- vdb-refresh ----------------------------------------------------------

    def test_invalid_glog_vdb_refresh_fails_fast_before_any_container(self):
        result = self.run_scan(env={"GLOG_VDB_REFRESH": "weekly"})
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("Invalid GLOG_VDB_REFRESH", result.stdout + result.stderr)
        self.assertEqual(self.calls(), [])

    def test_vdb_refresh_never_pins_the_depscan_refresh_horizon(self):
        result = self.run_scan("--vex",
                               env={"GLOG_VDB_REFRESH": "never",
                                    "GLOG_SKIP_IMAGE_VERIFY": "true"})
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        calls = self.dep_scan_calls()
        self.assertTrue(calls)
        self.assertNotEqual(calls[0]["env"]["VDB_AGE_HOURS"], "168")
        self.assertGreater(int(calls[0]["env"]["VDB_AGE_HOURS"]), 10 ** 8)

    def test_vdb_refresh_hours_reach_vdb_age_hours_verbatim(self):
        result = self.run_scan("--vex",
                               env={"GLOG_VDB_REFRESH": "72",
                                    "GLOG_SKIP_IMAGE_VERIFY": "true"})
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(self.dep_scan_calls()[0]["env"]["VDB_AGE_HOURS"], "72")

    def test_vdb_refresh_unset_leaves_the_scanner_default_alone(self):
        result = self.run_scan("--vex", env={"GLOG_SKIP_IMAGE_VERIFY": "true"})
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(self.dep_scan_calls()[0]["env"]["VDB_AGE_HOURS"], "168")


if __name__ == "__main__":
    sys.exit(unittest.main())
