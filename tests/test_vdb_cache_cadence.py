"""Check the depscan VDB cache-key cadence wiring (vdb-cache-cadence input).

The cadence reaches the cache through three places that have to agree: the
input's default, the rotation branch in the "Compute depscan VDB cache key"
step, and the key prefix on the restore step. The prefix was bumped from v6 to
v7 when the cadence was added, and it has to stay bumped: a v6 (weekly) entry
restored under a daily key -- or a v7 daily entry restored under a v6 key --
hands back a VDB of an age nobody asked for, with nothing in the log to tell.
The restore step's condition is asserted too, because the step keeps publishing
under the cadence-neutral name `week` precisely so that condition never has to
branch on the cadence.

PyYAML is not otherwise needed by these tests, so a checkout without it skips
rather than errors.
"""
from __future__ import annotations

import sys
import unittest
from pathlib import Path

try:
    import yaml
except ImportError:  # pragma: no cover - depends on the checkout
    yaml = None

ACTION = Path(__file__).resolve().parent.parent / "action.yml"


class VdbCacheCadenceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if yaml is None:
            raise unittest.SkipTest("PyYAML is not installed")
        cls.raw = ACTION.read_text(encoding="utf-8")
        cls.doc = yaml.safe_load(cls.raw)
        cls.steps = cls.doc["runs"]["steps"]
        cls.key_step = next(
            s for s in cls.steps if s.get("id") == "vdbkey")
        cls.restore_step = next(
            s for s in cls.steps
            if str(s.get("uses", "")).startswith("actions/cache@"))

    def test_input_exists_and_defaults_to_weekly(self):
        inp = self.doc["inputs"]["vdb-cache-cadence"]
        self.assertEqual(inp["default"], "weekly")
        self.assertFalse(inp.get("required", False))
        # The description must stay honest about the two things that make
        # 'daily' safe: the baked-VDB seed fallback and the disk floor.
        for claim in ("baked", "seed copy per day per repo",
                      "GLOG_MIN_FREE_GB", "GLOG_ALLOW_LOW_DISK"):
            self.assertIn(claim, inp["description"])

    def test_key_step_rotates_both_cadences_and_falls_back(self):
        script = self.key_step["run"]
        self.assertIn("daily", script)
        self.assertIn("date -u +%F", script)      # daily suffix
        self.assertIn("date -u +%G-W%V", script)  # weekly suffix (the fallback)
        # The input reaches the shell through env, as everywhere else in this
        # action, so expression expansion stays out of the script.
        self.assertIn("INPUT_VDB_CACHE_CADENCE", self.key_step["env"])
        self.assertEqual(self.key_step["env"]["INPUT_VDB_CACHE_CADENCE"],
                         "${{ inputs.vdb-cache-cadence }}")

    def test_restore_step_v7_keys_and_cadence_neutral_condition(self):
        self.assertNotIn("v6-", self.raw,
                         "a v6 cache key survived; v6 entries must not be "
                         "restorable under the cadence-versioned keys")
        self.assertEqual(
            self.restore_step["with"]["key"],
            "glog-vdb-${{ runner.os }}-v7-${{ steps.vdbkey.outputs.week }}")
        self.assertEqual(
            self.restore_step["with"]["restore-keys"].strip(),
            "glog-vdb-${{ runner.os }}-v7-")
        self.assertEqual(self.restore_step["if"],
                         "${{ steps.vdbkey.outputs.week != '' }}")


if __name__ == "__main__":
    sys.exit(unittest.main())
