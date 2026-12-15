#!/usr/bin/env python3
"""pr_body.py: the client-facing pull-request body is a curated rendering.

The contract is about what it must NOT contain: model identities, relay
endpoints, billing, gate names, container paths and artifact plumbing stay
in the engineer-facing artifacts. Rendering pulls only whitelisted fields.

Run: python3 -m unittest discover -s tests -v
"""
from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import pr_body  # noqa: E402


def _write(glog: Path, name: str, payload) -> None:
    (glog / name).write_text(json.dumps(payload), encoding="utf-8")


class PrBodyTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory(prefix="glog-pr-body-")
        self.glog = Path(self.tmp.name) / ".glog"
        self.glog.mkdir()
        _write(self.glog, "glog-ai-triaged.sarif", {"runs": [{"results": [
            {"message": {"text": "Hardcoded admin password in seed"},
             "level": "error",
             "ruleId": "r1", "ruleIndex": 0,
             "partialFingerprints": {"glog-pfp-ruleFileCode/v1": "fpA"},
             "properties": {"glog-source-cwe": ["CWE-798"]},
             "locations": [{"physicalLocation": {
                 "artifactLocation": {"uri": "bad/db_init.py"},
                 "region": {"startLine": 12}}}]},
            {"message": {"text": "Formatted SQL query"},
             "level": "warning",
             "ruleId": "r2", "ruleIndex": 1,
             "partialFingerprints": {"glog-pfp-ruleFileCode/v1": "fpB"},
             "locations": [{"physicalLocation": {
                 "artifactLocation": {"uri": "bad/db.py"},
                 "region": {"startLine": 18}}}]},
        ], "tool": {"driver": {"name": "Glog.AI", "rules": [
            {"id": "r1", "properties": {"security-severity": "9.8"}},
            {"id": "r2", "properties": {"security-severity": "5.0"}},
        ]}}}]})
        (self.glog / "glog-ai-remediation-progress.jsonl").write_text("\n".join([
            json.dumps({"file": "bad/db_init.py", "status": "applied",
                        "identities": ["fpA"], "finding_outcomes": {"fpA": "applied"}}),
            json.dumps({"file": "bad/db.py", "status": "reverted",
                        "identities": ["fpB"], "finding_outcomes": {"fpB": "reverted"}}),
        ]) + "\n", encoding="utf-8")
        _write(self.glog, "glog-ai-remediation.json", {
            "counts": {"input_findings": 57, "considered": 57, "confirmed": 57,
                       "fix_applied": 1, "findings_fixed": 1, "fix_reverted_by_gate": 1},
            "model": {"transport": "server", "base_url": "https://relay.internal/api",
                      "served": {"fix": ["secret/model-x"]}, "billing": "ledger"},
            "tokens": {"triage": 999, "review": 999, "fix": 999, "total": 2997},
        })
        _write(self.glog, "glog-deps-remediation.json", {
            "targets": [{"status": "verified", "components": ["npm/express@4.16.1->4.19.2"]},
                        {"status": "not_fully_verified", "components": ["npm/cookie@0.4.0->0.7.0"],
                         "strategies": ["overrides"]}]})
        _write(self.glog, "sca-findings.json", {"schema": "glog-sca-findings/v1", "findings": [
            {"index": 0, "id": "a", "cve": "CVE-2019-10744", "ecosystem": "npm",
             "name": "lodash", "version": "4.17.10", "purl": "pkg:npm/lodash@4.17.10",
             "severity": "critical", "fixed_versions": ["4.17.21"],
             "recommendation": "Upgrade lodash", "reach_state": "unknown"},
            {"index": 1, "id": "b", "advisory": {"cve": "CVE-2024-29041", "severity": "high"},
             "component": {"ecosystem": "npm", "name": "express", "version": "4.16.1",
                           "purl": "pkg:npm/express@4.16.1"},
             "fixed_versions": ["4.19.2"]},
            {"index": 2, "id": "c", "advisory": {"cve": "CVE-2015-1166", "severity": "critical"},
             "component": {"ecosystem": "npm", "name": "node-serialize", "version": "0.0.4",
                           "purl": "pkg:npm/node-serialize@0.0.4"},
             "fixed_versions": []},
        ]})
        _write(self.glog, "vex.cdx.json", {"vulnerabilities": [
            {"id": "CVE-2024-29041", "ratings": [{"severity": "high"}],
             "affects": [{"ref": "pkg:npm/express@4.16.1"}],
             "analysis": {"state": "exploitable"}},
            {"id": "CVE-2020-8203", "ratings": [{"severity": "high"}],
             "affects": [{"ref": "pkg:npm/lodash@4.17.10"}],
             "analysis": {"state": "not_affected"}},
        ]})
        _write(self.glog, "supply-chain.json", {"packages": [{"name": "x"}], "findings": []})

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def render(self) -> str:
        return pr_body.render(self.glog, repo="acme/app", run_id="42",
                              server="https://test.dev.glog.ai")

    def test_curated_sections_are_present(self) -> None:
        text = self.render()
        self.assertIn("Glog.AI security scan", text)
        self.assertIn("code findings analysed | 57", text)
        self.assertIn("bad/db_init.py:12", text)
        self.assertIn("Hardcoded admin password in seed", text)
        self.assertIn("CWE-798", text)
        self.assertIn("CRITICAL", text)
        self.assertIn("4.19.2", text)          # applied library upgrade
        self.assertIn("cookie** (npm) 0.4.0->0.7.0 (npm override; verified by install + re-scan)", text)
        self.assertIn("| vulnerable dependencies upgraded | 2 |", text)
        self.assertIn("CVE-2019-10744", text)  # pending advisory table
        self.assertNotIn("upgrade to 4.19.2", text)  # upgraded express leaves the pending table
        self.assertIn("npm/node-serialize@0.0.4", text)  # nested rows render
        self.assertIn("no fix version published", text)
        self.assertIn("upgrade to 4.17.21", text)
        self.assertIn("1 exploitable", text)    # VEX counts
        self.assertIn("1 packages", text)       # supply-chain line
        self.assertIn("https://github.com/acme/app/security/code-scanning", text)
        self.assertIn("actions/runs/42", text)
        self.assertIn("test.dev.glog.ai", text)

    def test_reverted_findings_are_not_listed_as_fixed(self) -> None:
        text = self.render()
        self.assertNotIn("Formatted SQL query", text.split("## Library upgrades")[0].split("## Fixed findings")[1])

    def test_summary_reconciles_reported_fingerprints_with_rendered_fixes(self) -> None:
        summary_path = self.glog / "glog-ai-remediation.json"
        payload = json.loads(summary_path.read_text(encoding="utf-8"))
        payload["counts"].update({"findings_fixed": 3, "fix_reverted_by_gate": 1})
        summary_path.write_text(json.dumps(payload), encoding="utf-8")
        triaged = {
            "runs": [{
                "results": [
                    {
                        "message": {"text": "Hardcoded admin password in seed"},
                        "ruleId": "r1",
                        "ruleIndex": 0,
                        "partialFingerprints": {"glog-pfp-ruleFileCode/v1": fp},
                        "properties": {"glog-severity": "high"},
                        "locations": [{
                            "physicalLocation": {
                                "artifactLocation": {"uri": "bad/db_init.py"},
                                "region": {"startLine": 12},
                            }
                        }],
                    }
                    for fp in ("fpA", "fpB", "fpC")
                ],
                "tool": {"driver": {"name": "Glog.AI", "rules": [
                    {"id": "r1", "properties": {"security-severity": "9.8"}},
                ]}},
            }]
        }
        (self.glog / "glog-ai-triaged.sarif").write_text(json.dumps(triaged), encoding="utf-8")
        (self.glog / "glog-ai-remediation-progress.jsonl").write_text("\n".join([
            json.dumps({"file": "bad/db_init.py", "status": "applied",
                        "identities": ["fpA", "fpB", "fpC"],
                        "finding_outcomes": {"fpA": "applied", "fpB": "applied", "fpC": "applied"}}),
        ]) + "\n", encoding="utf-8")
        text = self.render()
        self.assertIn("| code findings fixed in this PR | 1 |", text)
        self.assertIn("| gate-verified finding fingerprints | 3 |", text)
        self.assertIn("| unique rendered fixed findings | 1 |", text)

    def test_summary_shows_considered_and_excluded_findings(self) -> None:
        summary_path = self.glog / "glog-ai-remediation.json"
        payload = json.loads(summary_path.read_text(encoding="utf-8"))
        payload["counts"].update({"input_findings": 10, "considered": 4,
                                  "excluded_by_filter": 6})
        summary_path.write_text(json.dumps(payload), encoding="utf-8")
        text = self.render()
        self.assertIn("| code findings considered for fix | 4 |", text)
        self.assertIn("| code findings excluded before fix | 6 |", text)

    def test_service_internals_never_render(self) -> None:
        text = self.render()
        for forbidden in ("relay.internal", "secret/model-x", "ledger",
                          "2997", "GLOG_TOKEN", "/app/.glog", "glog-ai-",
                          "semantic-review", "pattern-absent", "verification gate"):
            self.assertNotIn(forbidden, text)

    def test_long_fixed_list_includes_more_suffix(self) -> None:
        with tempfile.TemporaryDirectory(prefix="glog-pr-body-trunc-") as tmp:
            glog = Path(tmp) / ".glog"
            glog.mkdir()
            results = []
            identities = []
            for idx in range(51):
                fp = f"fp{idx}"
                identities.append(fp)
                results.append({
                    "message": {"text": f"Finding {idx}"},
                    "ruleId": "r1", "ruleIndex": 0,
                    "partialFingerprints": {"glog-pfp-ruleFileCode/v1": fp},
                    "properties": {"glog-severity": "high"},
                    "locations": [{"physicalLocation": {
                        "artifactLocation": {"uri": f"src/file{idx:03d}.py"},
                        "region": {"startLine": idx + 1}}}]}
            )
            triaged = {
                "runs": [{
                    "results": results,
                    "tool": {"driver": {"name": "Glog.AI", "rules": [
                        {"id": "r1", "properties": {"security-severity": "9.8"}},
                    ]}},
                }],
            }
            (glog / "glog-ai-triaged.sarif").write_text(json.dumps(triaged), encoding="utf-8")
            (glog / "glog-ai-remediation-progress.jsonl").write_text(json.dumps({
                "file": "src", "status": "applied", "identities": identities,
                "finding_outcomes": {fp: "applied" for fp in identities}}) + "\n",
                encoding="utf-8")
            (glog / "glog-ai-remediation.json").write_text(json.dumps({
                "counts": {"input_findings": 51, "considered": 51, "findings_fixed": 51}}),
                encoding="utf-8")
            text = pr_body.render(glog, repo="acme/app", run_id="42", server="")
            self.assertIn("| code findings fixed in this PR | 51 |", text)
            self.assertIn("and 1 more (see the scan artifacts)", text)

    def test_empty_dir_renders_a_minimal_body(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            empty = Path(tmp) / ".glog"
            empty.mkdir()
            text = pr_body.render(empty, "", "", "")
            self.assertIn("Glog.AI security scan", text)
            self.assertNotIn("acme/app", text)


if __name__ == "__main__":
    unittest.main()
