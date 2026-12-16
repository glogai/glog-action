#!/usr/bin/env python3
"""glog.sh must forward remediation throughput/timeout controls into the image."""
from __future__ import annotations

import re
import unittest
from pathlib import Path

GLOG_SH = Path(__file__).resolve().parent.parent / "glog.sh"


class RemediationEnvPassThroughTests(unittest.TestCase):
    def setUp(self):
        text = GLOG_SH.read_text(encoding="utf-8")
        m = re.search(r"run_remediation\(\)\s*\{\n(.*?)^\}\n", text, re.M | re.S)
        self.assertIsNotNone(m, "run_remediation function missing")
        self.body = m.group(1)

    def test_forward_throughput_controls(self):
        for var in (
            "GLOG_REMEDIATION_CONCURRENCY",
            "GLOG_REMEDIATION_FIX_CONCURRENCY",
            "GLOG_LLM_REQUESTS_PER_MINUTE",
            "GLOG_REMEDIATION_AGENT_TIMEOUT",
            "GLOG_REMEDIATION_STALL_SECONDS",
            "GLOG_REMEDIATION_RETRY_TIMEOUTS",
            "GLOG_REMEDIATION_HEARTBEAT_SECONDS",
            "GLOG_LLM_MAX_TOKENS",
        ):
            self.assertIn(f'-e {var}="${{{var}:-}}"', self.body)


if __name__ == "__main__":
    unittest.main()
