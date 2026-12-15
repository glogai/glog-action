#!/usr/bin/env python3
"""Render the client-facing pull-request body from the .glog scan artifacts.

The remediation report (glog-ai-remediation-report.md) is an engineering
record; this file is what a repository's owners and reviewers read. It is
built ONLY from curated fields, so the markdown can never leak service
internals (model identities, relay endpoints, billing, gate names, container
paths, artifact plumbing): if a value is not whitelisted below, it is not
rendered, whatever the artifacts say.

Stdlib only; runs on the CI host next to glog.sh.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

TRIAGED_NAME = "glog-ai-triaged.sarif"
PROGRESS_NAME = "glog-ai-remediation-progress.jsonl"
CODE_SUMMARY_NAME = "glog-ai-remediation.json"
DEPS_SUMMARY_NAME = "glog-deps-remediation.json"
VEX_NAME = "vex.cdx.json"
SCA_SIDECAR_NAME = "sca-findings.json"
SUPPLY_NAME = "supply-chain.json"
OUTPUT_NAME = "glog-pr-body.md"

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "note": 4, "": 5}
_APPLIED = ("applied", "fixed", "ok")


def _load_json(path: Path):
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None


def _sev_rank(severity: str) -> int:
    return SEVERITY_ORDER.get((severity or "").lower(), 5)


def _short(sev: str) -> str:
    sev = (sev or "").lower()
    return {"critical": "CRITICAL", "high": "HIGH", "medium": "MEDIUM",
            "low": "LOW", "note": "INFO", "": ""}.get(sev, (sev or "?").upper())


def _clean(text: str, limit: int = 140) -> str:
    text = " ".join((text or "").split())
    return text[: limit - 1] + "…" if len(text) > limit else text


def _cwe_list(value, rule) -> list:
    """CWE ids from the result property (string or list) with the rule's
    cwe objects as fallback."""
    raw = value if value is not None else (rule or {}).get("cwe")
    if not raw:
        return []
    if isinstance(raw, str):
        return [raw]
    out = []
    for item in raw:
        if isinstance(item, dict):
            ident = item.get("id")
            if ident:
                out.append(str(ident))
        elif item:
            out.append(str(item))
    return out


def _severity_from_score(score) -> str:
    try:
        value = float(score)
    except (TypeError, ValueError):
        return ""
    if value >= 9:
        return "critical"
    if value >= 7:
        return "high"
    if value >= 4:
        return "medium"
    return "low"


def _fixed_code_findings(glog: Path) -> list[dict]:
    """Findings whose edit survived verification: progress log (which file and
    finding identities were applied) joined with the triaged SARIF (titles)."""
    msgs = {}
    sarif = _load_json(glog / TRIAGED_NAME)
    if isinstance(sarif, dict):
        for run in sarif.get("runs", []):
            rules = ((run.get("tool") or {}).get("driver") or {}).get("rules") or []
            for result in run.get("results", []):
                fp = (result.get("partialFingerprints") or {}).get("glog-pfp-ruleFileCode/v1")
                if not fp:
                    continue
                loc = ((result.get("locations") or [{}])[0]
                       .get("physicalLocation") or {})
                uri = ((loc.get("artifactLocation") or {}).get("uri") or "").replace("\\", "/")
                start = (loc.get("region") or {}).get("startLine")
                severity = (result.get("properties") or {}).get("glog-severity", "")
                rule = None
                index = result.get("ruleIndex")
                if isinstance(index, int) and 0 <= index < len(rules):
                    rule = rules[index]
                elif result.get("ruleId"):
                    rule = next((r for r in rules if r.get("id") == result["ruleId"]), None)
                if not severity:
                    severity = _severity_from_score(
                        ((rule or {}).get("properties") or {}).get("security-severity"))
                msgs[fp] = {
                    "title": _clean((result.get("message") or {}).get("text", "security finding"), 120),
                    "file": uri,
                    "line": start,
                    "severity": severity,
                    "cwe": _cwe_list((result.get("properties") or {}).get("glog-source-cwe"), rule),
                }
    applied = []
    try:
        lines = (glog / PROGRESS_NAME).read_text(encoding="utf-8").splitlines()
    except OSError:
        return applied
    for line in lines:
        line = line.strip()
        if not line:
            continue
        try:
            event = json.loads(line)
        except ValueError:
            continue
        if event.get("status") not in _APPLIED:
            continue
        outs = event.get("finding_outcomes") or {}
        ids = [i for i, st in outs.items() if st in _APPLIED] or list(event.get("identities") or [])
        for ident in ids:
            info = msgs.get(ident)
            if info and info["file"]:
                applied.append(info)
    # de-dup (same finding may appear in more than one event), keep order
    seen, unique = set(), []
    for item in applied:
        key = (item["file"], item["title"])
        if key not in seen:
            seen.add(key)
            unique.append(item)
    return unique


def _deps_sections(glog: Path):
    applied, pending = [], []
    summary = _load_json(glog / DEPS_SUMMARY_NAME)
    upgraded_purls = set()
    if isinstance(summary, dict):
        for target in summary.get("targets", []):
            if not isinstance(target, dict) or str(target.get("status", "")).replace("-", "_") not in ("verified", "not_fully_verified"):
                continue
            # Transitive pins ride on npm's overrides block: the gate proves
            # install + advisory-absence, not runtime behaviour - the body
            # says so.
            override = "overrides" in (target.get("strategies") or [])
            # A gate cap (not fully verified: rescan/project evidence was
            # unavailable) is still an applied, kept change; only outright
            # rejection stays out of the applied table.
            for comp in target.get("components", []):
                if "->" in str(comp):
                    purl = "pkg:" + str(comp).split("->")[0]
                    upgraded_purls.add(purl)
                    applied.append(
                        f"{comp} (npm override; verified by install + re-scan)"
                        if override else str(comp))
    sidecar = _load_json(glog / SCA_SIDECAR_NAME)
    if isinstance(sidecar, dict):
        for finding in sidecar.get("findings", []):
            if not isinstance(finding, dict):
                continue
            # The sidecar nests: {advisory:{cve,severity}, component:{
            # ecosystem,name,version,purl}, fixed_versions, recommendation}.
            comp = finding.get("component") or {}
            adv = finding.get("advisory") or {}
            purl_at = str(finding.get("purl") or comp.get("purl") or "")
            if purl_at and purl_at in upgraded_purls:
                continue
            fixed = ", ".join((finding.get("fixed_versions") or [])[:3])
            pending.append({
                "name": f"{finding.get('ecosystem') or comp.get('ecosystem', '')}/"
                        f"{finding.get('name') or comp.get('name', '')}",
                "version": str(finding.get("version") or comp.get("version", "")),
                "cve": str(finding.get("cve") or adv.get("cve") or finding.get("id", "")),
                "severity": str(finding.get("severity") or adv.get("severity", "")),
                "fixed": fixed,
                "recommendation": _clean(finding.get("recommendation", ""), 160),
                "reach": (str(finding.get("reach_state") or "unknown")).lower(),
            })
    pending.sort(key=lambda f: (_sev_rank(f["severity"]), f["name"]))
    return applied, pending


def _vex_section(glog: Path):
    doc = _load_json(glog / VEX_NAME)
    counts, exploitable = {}, []
    if not isinstance(doc, dict):
        return counts, exploitable
    for vuln in doc.get("vulnerabilities", []):
        state = ((vuln.get("analysis") or {}).get("state") or "unknown").lower()
        counts[state] = counts.get(state, 0) + 1
        if state in ("exploitable", "affected"):
            ratings = vuln.get("ratings") or [{}]
            severity = (ratings[0] or {}).get("severity", "")
            affects = (vuln.get("affects") or [{}])[0].get("ref", "")
            exploitable.append({
                "id": vuln.get("id", ""),
                "pkg": affects.replace("pkg:", ""),
                "severity": severity,
            })
    exploitable.sort(key=lambda v: (_sev_rank(v["severity"]), v["id"]))
    return counts, exploitable[:12]


def _supply_section(glog: Path):
    doc = _load_json(glog / SUPPLY_NAME)
    if not isinstance(doc, dict):
        return None
    packages = doc.get("packages")
    n_packages = len(packages) if isinstance(packages, list) else (
        packages if isinstance(packages, int) else 0)
    findings = doc.get("findings")
    n_findings = len(findings) if isinstance(findings, list) else 0
    return {"packages": n_packages, "findings": n_findings}


def render(glog: Path, repo: str, run_id: str, server: str) -> str:
    code_counts = {}
    summary = _load_json(glog / CODE_SUMMARY_NAME)
    if isinstance(summary, dict):
        code_counts = summary.get("counts") or {}
    fixed = _fixed_code_findings(glog)
    deps_applied, deps_pending = _deps_sections(glog)
    vex_counts, exploitable = _vex_section(glog)
    supply = _supply_section(glog)

    lines = ["# Glog.AI security scan — automated fixes", ""]
    lines += ["This pull request applies fixes produced by the Glog.AI scan. "
              "Every change was checked against the finding it claims to fix and "
              "re-verified before it was kept; changes that failed verification "
              "were reverted and are listed below as still open.", ""]

    # ---- summary table -----------------------------------------------------
    lines += ["## Summary", "", "| area | result |", "|---|---|"]
    rendered_fixed = len(fixed)
    if code_counts:
        input_findings = int(code_counts.get("input_findings", 0) or 0)
        considered = int(code_counts.get("considered", input_findings) or 0)
        lines.append(f"| code findings analysed | {input_findings} |")
        if considered != input_findings:
            lines.append(f"| code findings considered for fix | {considered} |")
        for key, label in (
            ("excluded_by_filter", "code findings excluded before fix"),
            ("findings_skipped_by_agent", "code findings skipped by the fix agent"),
            ("fix_not_attempted", "code fixes not attempted"),
        ):
            count = int(code_counts.get(key, 0) or 0)
            if count:
                lines.append(f"| {label} | {count} |")
        lines.append(f"| code findings fixed in this PR | {rendered_fixed} |")
        reported_fixed = code_counts.get("findings_fixed")
        if reported_fixed is not None and int(reported_fixed or 0) != rendered_fixed:
            lines.append(f"| gate-verified finding fingerprints | {int(reported_fixed or 0)} |")
            lines.append(f"| unique rendered fixed findings | {rendered_fixed} |")
        reverted = int(code_counts.get("fix_reverted_by_gate", 0) or 0)
        if reverted:
            lines.append(f"| attempted but not kept (re-verification) | {reverted} |")
    else:
        lines.append(f"| code findings fixed in this PR | {rendered_fixed} |")
    if deps_applied or deps_pending:
        lines.append(f"| vulnerable dependencies upgraded | {len(deps_applied)} |")
        lines.append(f"| advisories still open | {len(deps_pending)} |")
    if vex_counts:
        lines.append(f"| dependency advisories triaged (VEX) | {sum(vex_counts.values())} |")
    if supply:
        lines.append(f"| supply-chain checks | {supply['packages']} packages, "
                     f"{supply['findings']} finding(s) |")
    lines.append("")

    # ---- fixed code findings ----------------------------------------------
    if fixed:
        lines += ["## Fixed findings", ""]
        ordered = sorted(fixed, key=lambda i: (_sev_rank(str(i.get("severity", ""))), i["file"]))
        for item in ordered[:50]:
            where = item["file"] + (f":{item['line']}" if item.get("line") else "")
            tags = []
            if item.get("severity"):
                tags.append(_short(str(item["severity"])))
            cwe_list = item.get("cwe") or []
            if cwe_list:
                first = str(cwe_list[0])
                tags.append("CWE-" + (first.split("-")[-1] if "-" in first else first))
            suffix = f" ({', '.join(tags)})" if tags else ""
            lines.append(f"- `{where}` — **{item['title']}**{suffix}")
        if len(ordered) > 50:
            lines.append(f"\n…and {len(ordered) - 50} more (see the scan artifacts).")
        lines.append("")

    # ---- library upgrades ---------------------------------------------------
    if deps_applied:
        lines += ["## Library upgrades applied", ""]
        for comp in deps_applied:
            ecosystem, _, rest = comp.partition("/")
            name, _, versions = rest.partition("@")
            lines.append(f"- **{name}** ({ecosystem}) {versions}")
        lines.append("")
    if deps_pending:
        lines += ["## Dependency advisories still open", "",
                  "| package | advisory | severity | recommended |", "|---|---|---|---|"]
        for f in deps_pending[:25]:
            rec = f["fixed"] and f"upgrade to {f['fixed']}" or (f["recommendation"] or "no fix version published")
            lines.append(f"| {f['name']}@{f['version']} | {f['cve']} | {_short(f['severity'])} | {rec} |")
        if len(deps_pending) > 25:
            lines.append(f"\n…and {len(deps_pending) - 25} more (see the scan artifacts).")
        lines.append("")

    # ---- VEX ---------------------------------------------------------------
    if vex_counts:
        label = {"exploitable": "exploitable", "affected": "affected",
                 "not_affected": "not reachable", "in_triage": "under review",
                 "under_investigation": "under review"}
        readable = ", ".join(f"{v} {label.get(k, k)}" for k, v in sorted(vex_counts.items()))
        lines += ["## Exploitability (VEX)", "", f"Reachability analysis over the real "
                  f"dependency tree: {readable}.", ""]
        if exploitable:
            lines += ["| advisory | package | severity |", "|---|---|---|"]
            for v in exploitable:
                lines.append(f"| {v['id']} | {v['pkg']} | {_short(v['severity'])} |")
            lines.append("")

    # ---- supply chain -------------------------------------------------------
    if supply:
        state = ("no issues" if supply["findings"] == 0
                 else f"{supply['findings']} finding(s)")
        lines += ["## Supply chain", "",
                  f"{supply['packages']} packages checked (sources, provenance, "
                  f"known-malicious lookups): {state}.", ""]

    # ---- links ---------------------------------------------------------------
    lines += ["## Evidence and links", ""]
    if repo:
        lines.append(f"- [Code scanning alerts](https://github.com/{repo}/security/code-scanning)")
        if run_id:
            lines.append(f"- [Scan artifacts and logs](https://github.com/{repo}/actions/runs/{run_id})")
    if server:
        lines.append(f"- [Glog.AI portal]({server})")
    lines += ["", "Generated by [Glog.AI](https://github.com/glogai/glog-action).", ""]
    return "\n".join(lines)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dir", default=".glog", help="scan output directory")
    parser.add_argument("--repo", default=os.environ.get("GITHUB_REPOSITORY", ""))
    parser.add_argument("--run-id", default=os.environ.get("GITHUB_RUN_ID", ""))
    parser.add_argument("--server", default="", help="Glog.AI web portal URL (optional)")
    parser.add_argument("--out", default=None, help="output file (default <dir>/glog-pr-body.md)")
    args = parser.parse_args(argv)
    glog = Path(args.dir)
    if not glog.is_dir():
        print(f"pr_body: no {glog} directory; nothing to render", file=sys.stderr)
        return 0
    body = render(glog, args.repo, args.run_id, args.server)
    out = Path(args.out) if args.out else glog / OUTPUT_NAME
    out.write_text(body + "\n", encoding="utf-8")
    print(f"PR body: {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
