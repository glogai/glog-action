#!/usr/bin/env python3
"""Create GitLab issues from a Glog.AI scan SARIF and a remediation merge request.

This is the GitLab-side port of the glogai/glog-action GitHub steps
``Create / update issues from SARIF (dedupe by fingerprint)`` and ``Open
remediation pull request``. The scan artifacts under ``.glog/`` are identical
between platforms; only the "who do I talk to" half changes - ``gh`` and the
GitHub REST API become the GitLab REST API, and a pull request becomes a merge
request. The fingerprint that joins an issue to a gate-verified fix is the same
key on both platforms (``glog-pfp-ruleFileCode/v1``), so the Closes lines and
the per-finding commits line up exactly as they do on GitHub.

Pure standard library: ``git`` through subprocess, GitLab through ``urllib``.
Nothing here is GitLab-hardcoded into a GitHub path - this file is a separate,
additive entry point that a GitLab CI job invokes; the GitHub action keeps its
own JS steps untouched.

Runs are idempotent:
  * issues are deduped by a ``glog-fingerprint: <fp>`` marker in the body;
  * every issue a run speaks on carries a ``glog-run: <pipeline-id>`` marker
    so a re-run of the same pipeline never double-comments.

Environment (GitLab CI provides all of these):
  GITLAB_BASE_URL  API base, e.g. http://gitlab:8929        (default http://localhost)
  GITLAB_PAT       token with ``api`` scope
  CI_PROJECT_ID    numeric project id
  CI_PIPELINE_ID   pipeline id, used as the run id / idempotency key
  CI_DEFAULT_BRANCH default target branch for the MR
  CI_REPOSITORY_URL source for the push URL

Optional tuning:
  GLOG_MR_MAX_ISSUES   cap on NEW issues created per run       (default 10)
  GLOG_MR_MAX_CLOSES   cap on Closes lines in the MR body       (default 150)
  GLOG_MR_TARGET       override the MR target branch
  GLOG_MR_LABEL_PREFIX label prefix kept for symmetry (unused)
  GLOG_MR_DRY_RUN      "true" prints the plan without touching GitLab or git

Run: python3 gitlab_mr.py            (from the repository root that holds .glog)
     python3 -m unittest discover -s tests
"""
from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

# --- fingerprint keys (kept identical to the GitHub JS step) ---------------
FULL_FP_KEY = "glog-fp-ruleFileCode/v1"
PFP_LINE_KEY = "glog-pfp-ruleFileLineCode/v1"
PFP_CODE_KEY = "glog-pfp-ruleFileCode/v1"

MANIFEST_RE = re.compile(
    r"(package\.json|package-lock\.json|yarn\.lock|pnpm-lock\.yaml|"
    r"requirements[^/]*\.txt|pyproject\.toml|Pipfile|pom\.xml|"
    r"build\.gradle(\.kts)?|go\.mod|go\.sum|composer\.json|Gemfile\.lock)$"
)

LABEL_COLORS = {
    "sarif": "0e8a16",
    "security": "d93f0b",
    "glog": "1d76db",
    "copilot": "6f42c1",
    "glog-fix-pending": "0e8a16",
    "glog-fix-ready": "1d76db",
    "glog-gate-reverted": "d93f0b",
}

MR_PIPELINE_SOURCE = "merge_request_event"


def ensure_not_merge_request_pipeline(env=None) -> str | None:
    """Defense-in-depth guard against the MR-spawning porter loop.

    The CI template already rules `glog-remediate` off for merge-request
    pipelines, but a copied/modified template can drop that rule. Keep the
    refusal close to the GitLab mutation code too: opening an MR from an MR
    pipeline can immediately trigger another remediation MR.
    """
    source = (os.environ if env is None else env).get("CI_PIPELINE_SOURCE", "")
    if source == MR_PIPELINE_SOURCE:
        return (
            "gitlab_mr.py must never run on merge-request pipelines; it can push "
            "remediation branches and open MRs, which re-triggers MR pipelines. "
            "Run remediation on branch pipelines (push/schedule/api/web) instead."
        )
    return None


def pick_fingerprint(result: dict) -> str | None:
    """The identity an issue is keyed by, in the same precedence the GitHub
    step uses: the full file+code fingerprint, else a line+code partial, else a
    code partial."""
    fp = (result.get("fingerprints") or {}).get(FULL_FP_KEY)
    if fp:
        return fp
    pfp = result.get("partialFingerprints") or {}
    return pfp.get(PFP_LINE_KEY) or pfp.get(PFP_CODE_KEY)


def _first_result_fingerprints(result: dict) -> set:
    """Every fingerprint this result could be matched on. Used to link a
    gate-verified fix (whose identity comes from the progress log) back to the
    issue a scan created for it, which may have been keyed on any of the three
    fingerprints."""
    out = set()
    for v in (result.get("fingerprints") or {}).values():
        if v:
            out.add(v)
    for v in (result.get("partialFingerprints") or {}).values():
        if v:
            out.add(v)
    return out


def build_issue(result: dict, rule: dict | None) -> tuple[str, str]:
    """Return (title, body) for one SARIF result, mirroring the GitHub step's
    rendering closely enough that the two platforms produce equivalent issues.
    """
    rule = rule or {}
    message = (result.get("message") or {}).get("text") or rule.get("name") or "Finding"
    severity_word = (rule.get("properties") or {}).get("severity") or result.get("level") or "UNKNOWN"
    severity_score = (rule.get("properties") or {}).get("security-severity")
    severity = f"{severity_word} ({severity_score})" if severity_score else severity_word

    loc = (result.get("locations") or [{}])[0]
    phys = loc.get("physicalLocation") or {}
    uri = ((phys.get("artifactLocation") or {}).get("uri")) or "unknown"
    region = phys.get("region") or {}
    start_line = region.get("startLine", "?")
    start_col = region.get("startColumn", "?")
    snippet = (region.get("snippet") or {}).get("text", "")
    source_lang = region.get("sourceLanguage", "text")

    def _as_list(x):
        if x is None:
            return []
        return x if isinstance(x, list) else [x]

    cwe = ", ".join(
        (x if isinstance(x, str) else (x or {}).get("id"))
        for x in _as_list((rule.get("properties") or {}).get("cwe"))
        if (x if isinstance(x, str) else (x or {}).get("id"))
    ) or "(none)"
    tags = ", ".join(str(t) for t in _as_list((rule.get("properties") or {}).get("tags")) if t) or "(none)"
    help_md = (rule.get("help") or {}).get("markdown") or "(No remediation markdown in rule)"

    fp = pick_fingerprint(result) or f"{result.get('ruleId')}:{uri}:{start_line}:{start_col}"
    marker = f"glog-fingerprint: {fp}"

    body = "\n".join(filter(None, [
        marker,
        "",
        "> **Glog.AI remediation task:**",
        "> - Treat this issue as a **focused security remediation task**. Do **not** refactor unrelated code.",
        "> - Assess whether the finding is a real, actionable risk in the current code context.",
        ">   - If not applicable, document the reasoning and close the issue.",
        ">   - If applicable, remediate and test as described below.",
        "",
        f"**RuleId:** {result.get('ruleId')}",
        f"**Message:** {message}",
        f"**Severity:** {severity}",
        f"**CWE:** {cwe}",
        f"**Tags:** {tags}",
        f"**Language:** {source_lang}",
        "",
        "## Location",
        f"- File: `{uri}`",
        f"- Line: {start_line}, Column: {start_col}",
        "",
        (f"## Snippet\n```{source_lang}\n{snippet}\n```" if snippet else ""),
        "",
        "## Remediation (rule help.markdown)",
        help_md,
        "",
        "## Acceptance criteria",
        "- Apply a safe and minimal fix that resolves the finding without changing existing behavior.",
        "- Validate the fix against the surrounding code context.",
        "- Keep the change small, reviewable, and well-scoped.",
    ]))
    title = f"[Glog] {message} ({uri}:{start_line})"
    return title, body


def parse_progress(progress_lines, triaged_sarif):
    """Fold the remediation progress log + triaged SARIF into the inputs the
    commit grouping and the Closes lines need.

    Returns (fix_groups, fixed_fps, reverted_fps) where fix_groups is a list of
    (file, commit_label) in the order the progress log recorded them, and the
    two sets hold the fingerprints whose fixes were gate-verified or reverted.
    """
    msgs = {}
    if triaged_sarif:
        for run in triaged_sarif.get("runs", []):
            for r in run.get("results", []):
                fp = (r.get("partialFingerprints") or {}).get(PFP_CODE_KEY)
                if fp:
                    try:
                        text = r["message"]["text"].strip().replace("\n", " ")
                    except Exception:
                        text = "security finding"
                    msgs.setdefault(fp, text[:110])

    fix_groups, fixed_fps, reverted_fps = [], set(), set()
    for line in progress_lines:
        line = line.strip()
        if not line:
            continue
        try:
            e = json.loads(line)
        except Exception:
            continue
        status = e.get("status")
        outs = e.get("finding_outcomes") or {}
        ids = [i for i, st in outs.items() if st in ("applied", "fixed", "ok")] or list(e.get("identities") or [])
        if status in ("applied", "fixed", "ok"):
            fixed_fps.update(ids)
            f = e.get("file")
            if not f:
                continue
            texts = [msgs[i] for i in ids if i in msgs]
            label = texts[0] if texts else (f"security fixes in {f}")
            extra = "" if len(texts) < 2 else f" (+{len(texts) - 1} more)"
            fix_groups.append((f, f"{label}{extra}"))
        elif status == "reverted":
            reverted_fps.update(e.get("identities") or [])
    return fix_groups, fixed_fps, reverted_fps


def _issue_fingerprint(issue: dict) -> str:
    m = re.search(r"glog-fingerprint:\s*([^\s]+)", issue.get("description") or "")
    return m.group(1) if m else ""


def _rendered_fixed_count(body: str) -> int:
    m = re.search(r"\|\s*code findings fixed in this PR\s*\|\s*(\d+)", body or "")
    return int(m.group(1)) if m else 0


def _append_linked_issues(body: str, closes: list, rendered_fixed: int) -> str:
    if not closes:
        return body
    lines = ["", "## Linked issues", ""]
    lines += [f"- Closes #{n}" for n in closes]
    if len(closes) != rendered_fixed:
        lines += ["", f"> Count note: the summary lists {rendered_fixed} unique rendered "
                      f"fix(es); this section closes {len(closes)} gate-verified finding "
                      f"fingerprint(s)."]
    return body.rstrip() + "\n" + "\n".join(lines) + "\n"


def _cleanup_stale_fix_ready(client, fixed_fps) -> int:
    """Remove the 'ready to merge' marker from issues that are no longer fixed.

    This keeps issue labels honest across retries/re-runs: a fingerprint may be
    labelled ready by an earlier run and then regress (or be excluded) later.
    """
    fixed_fps = set(fixed_fps or [])
    cleaned = 0
    for iss in client.list_issues(labels="glog-fix-ready", state="opened"):
        fp = _issue_fingerprint(iss)
        iid = iss.get("iid")
        if iid is None or fp in fixed_fps:
            continue
        client.ensure_label("glog-fix-pending", LABEL_COLORS.get("glog-fix-pending", "1d76db"))
        _relabel(client, iid, add=["glog-fix-pending"], remove=["glog-fix-ready"])
        cleaned += 1
    return cleaned


def _is_stale_branch_400(code: int, payload) -> bool:
    """True for GitLab's misleading "source_branch does not exist" 400, which
    the branch cache can return for a ref that was pushed seconds ago and that
    verifiably exists. Only that specific answer is retryable; every other 4xx
    is a real rejection and must not be retried."""
    if code != 400:
        return False
    msg = str(payload).lower()
    return "source_branch" in msg and "does not exist" in msg

def sweep_commit_message(staged_paths) -> str:
    """One remaining-change commit: deps wording if every staged file is a
    manifest/lockfile, generic security wording otherwise."""
    paths = [p for p in staged_paths if p]
    if paths and all(MANIFEST_RE.search(p) for p in paths):
        return "chore(deps): upgrade vulnerable libraries (per-finding verified)"
    return "fix(security): remaining gate-verified remediation changes"


class GitLabClient:
    def __init__(self, base_url: str, token: str, project_id: str, timeout: int = 30):
        self.base = base_url.rstrip("/")
        self.token = token
        self.project = urllib.parse.quote(str(project_id), safe="")
        self.timeout = timeout

    def _url(self, path: str) -> str:
        return f"{self.base}/api/v4/projects/{self.project}{path}"

    def request(self, method: str, path: str, body=None, raw=False):
        url = self._url(path)
        data = None
        headers = {"PRIVATE-TOKEN": self.token}
        if body is not None:
            data = json.dumps(body).encode()
            headers["Content-Type"] = "application/json"
        req = urllib.request.Request(url, data=data, headers=headers, method=method)
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                raw_bytes = resp.read()
                if raw:
                    return resp.status, raw_bytes
                return resp.status, json.loads(raw_bytes or b"null")
        except urllib.error.HTTPError as e:
            err = e.read().decode("utf-8", "replace")
            try:
                parsed = json.loads(err)
            except Exception:
                parsed = err
            return e.code, parsed
        except urllib.error.URLError as e:
            return 0, str(e)

    def ensure_label(self, name: str, color: str = "1d76db"):
        code, _ = self.request("GET", f"/labels?search={urllib.parse.quote(name)}")
        if code != 200:
            self.request("POST", "/labels", {"name": name, "color": color})

    def list_issues(self, labels="sarif", state="all", per_page=100):
        out, page = [], 1
        while True:
            q = f"/issues?labels={urllib.parse.quote(labels)}&state={state}&per_page={per_page}&page={page}"
            code, data = self.request("GET", q)
            if code != 200 or not data:
                break
            out.extend(data)
            if len(data) < per_page:
                break
            page += 1
        return out


def _run_git(args, cwd=None):
    return subprocess.run(["git", *args], cwd=cwd, capture_output=True, text=True)


# Dependency / build output directories a CI job may create inside the checkout
# (venv, node_modules, mvn target, ...). The scan job installs these to make
# reachability and SCA accurate, but they are never part of a remediation
# commit - and not every scanned project gitignores them, so the sweep commit
# has to exclude them explicitly rather than trust .gitignore.
DEP_BUILD_DIRS = (".glog", ".glog-bin", ".glog-deps.sh", ".venv", "venv", "env", "node_modules", "target",
                  "__pycache__", ".m2", ".gradle", "build", "dist", ".tox",
                  ".pytest_cache", ".mypy_cache", ".eggs")


def _is_dep_build(path: str) -> bool:
    if path.startswith(".glog/") or path in DEP_BUILD_DIRS:
        return True
    segs = path.split("/")
    return (any(seg in DEP_BUILD_DIRS for seg in segs[:-1])
            or (segs[-1] in DEP_BUILD_DIRS and segs[-1].startswith(".")))


def build_add_pathspecs():
    """`git add` argument vector for the sweep commit: the whole tree, minus
    every dependency / build / scan-artifact directory (so a venv or node_modules
    the job installed is never swept into a remediation commit)."""
    specs = ["-A", "--ignore-errors", "--", "."]
    for d in DEP_BUILD_DIRS:
        specs += [f":(exclude,glob){d}/**", f":(exclude){d}", f":(exclude,glob)**/{d}/**"]
    return specs


def _staged_source_changes(cwd):
    """Staged paths excluding .glog/ and dependency/build directories."""
    r = _run_git(["diff", "--cached", "--name-only"], cwd=cwd)
    return [p for p in r.stdout.splitlines() if p and not _is_dep_build(p)]


def _sanitize(cwd):
    # Keep scan artifacts (and any installed dependency tree) out of the commit.
    _run_git(["restore", "--staged", "--", ".glog"], cwd=cwd)


def load_triaged(glog_dir: str):
    p = os.path.join(glog_dir, "glog-ai-triaged.sarif")
    try:
        with open(p, encoding="utf-8") as fh:
            return json.load(fh)
    except Exception:
        return None


def load_scan_sarif(glog_dir: str):
    p = os.path.join(glog_dir, "glog-scan.sarif")
    try:
        with open(p, encoding="utf-8") as fh:
            return json.load(fh)
    except Exception:
        return None


def run(repo_dir, base_url, token, project_id, run_id, target, *,
        max_issues=10, max_closes=150, dry_run=False, log=print):
    refusal = ensure_not_merge_request_pipeline()
    if refusal:
        return {"error": refusal, "issues_created": [], "mr": None}

    glog = os.path.join(repo_dir, ".glog")
    client = GitLabClient(base_url, token, project_id)

    # ---- Phase A: issues from the scan SARIF (dedupe by fingerprint) -------
    sarif = load_scan_sarif(glog)
    created_iids = []
    if not sarif:
        log("glog-scan.sarif not found; skipping issue creation.")
    else:
        run0 = (sarif.get("runs") or [{}])[0]
        rules = {r.get("id"): r for r in (run0.get("tool", {}).get("driver", {}).get("rules") or [])}
        results = run0.get("results") or []
        existing = {}
        for iss in client.list_issues():
            m = re.search(r"glog-fingerprint:\s*([^\s]+)", iss.get("description") or "")
            if m:
                existing[m.group(1)] = iss
        log(f"Loaded {len(existing)} existing fingerprint issues; {len(results)} scan results.")
        for r in results:
            rule = rules.get(r.get("ruleId"))
            fp = pick_fingerprint(r)
            title, body = build_issue(r, rule)
            fp = re.search(r"glog-fingerprint:\s*([^\s]+)", body).group(1)
            ex = existing.get(fp)
            if ex:
                iid = ex.get("iid")
                if (ex.get("state") == "closed") and ex.get("state_reason") != "not_planned":
                    if not dry_run:
                        client.request("PUT", f"/issues/{iid}", {"state_event": "reopen"})
                        client.request("POST", f"/issues/{iid}/notes",
                                       {"body": f"glog-run: {run_id}\n\nGlog.AI re-detected this finding "
                                                f"after the issue had been closed: reopening it."})
                    log(f"Reopened issue #{iid} (regressed {fp})")
                continue
            if len(created_iids) >= max_issues:
                break
            labels = ["sarif", "security", "glog", "glog-fix-pending"]
            if dry_run:
                log(f"[dry-run] would create issue: {title}")
                created_iids.append(-len(created_iids))
                continue
            for lab in labels:
                client.ensure_label(lab, LABEL_COLORS.get(lab, "1d76db"))
            code, data = client.request("POST", "/issues",
                                        {"title": title, "description": body, "labels": labels})
            if code in (200, 201):
                created_iids.append(data.get("iid"))
                log(f"Created issue #{data.get('iid')}: {title}")
            else:
                log(f"issue create failed ({code}): {data}")

    # ---- Phase B: per-finding commits + merge request ----------------------
    triaged = load_triaged(glog)
    try:
        progress_lines = open(os.path.join(glog, "glog-ai-remediation-progress.jsonl"),
                              encoding="utf-8").read().splitlines()
    except OSError:
        progress_lines = []
    fix_groups, fixed_fps, reverted_fps = parse_progress(progress_lines, triaged)

    stale_ready = _cleanup_stale_fix_ready(client, fixed_fps) if not dry_run else 0
    if stale_ready:
        log(f"Cleared glog-fix-ready from {stale_ready} stale issue(s).")

    # Everything the progress log did not attribute (new files, cross-file).
    if not fix_groups and not fixed_fps:
        log("No gate-verified source fixes; skipping merge request.")
        return {"issues_created": created_iids, "mr": None, "stale_ready_cleared": stale_ready}

    base = target or "main"
    branch = f"glog/remediation-{time.strftime('%Y%m%d-%H%M%S')}"

    if dry_run:
        for f, label in fix_groups:
            log(f"[dry-run] commit fix(security): {label}  ({f})")
        return {"issues_created": created_iids, "mr": None, "branch": branch,
                "groups": fix_groups, "fixed": len(fixed_fps), "reverted": len(reverted_fps)}

    _run_git(["config", "user.name", "glog-ai-bot"], cwd=repo_dir)
    _run_git(["config", "user.email", "glog-ai-bot@users.noreply.gitlab"], cwd=repo_dir)
    _run_git(["checkout", "-b", branch], cwd=repo_dir)

    for f, label in fix_groups:
        if _run_git(["add", "--", f], cwd=repo_dir).returncode != 0:
            continue
        _sanitize(repo_dir)
        if _run_git(["diff", "--cached", "--quiet"], cwd=repo_dir).returncode == 0:
            continue
        _run_git(["commit", "-q", "-m", f"fix(security): {label}", "-m",
                  f"File: {f} - fix produced by glogai/glog-action AI remediation and "
                  f"verified by the remediation gate."], cwd=repo_dir)

    _run_git(["add", *build_add_pathspecs()], cwd=repo_dir)
    _sanitize(repo_dir)
    if _run_git(["diff", "--cached", "--quiet"], cwd=repo_dir).returncode != 0:
        msg = sweep_commit_message(_staged_source_changes(repo_dir))
        _run_git(["commit", "-q", "-m", msg], cwd=repo_dir)

    count = _run_git(["rev-list", "--count", "HEAD", "^origin/" + base], cwd=repo_dir)
    try:
        new_commits = int(count.stdout.strip() or "0")
    except ValueError:
        new_commits = _run_git(["rev-list", "--count", branch]).stdout.strip()
        new_commits = int(new_commits or "0")
    if not new_commits:
        log("No committable source fixes; skipping merge request.")
        _run_git(["checkout", "-q", base], cwd=repo_dir)
        return {"issues_created": created_iids, "mr": None}

    # Push. Token rides the URL (CI-ephemeral; masked in the job log).
    host = urllib.parse.urlparse(base_url).netloc
    repo_path = ""
    # Derive namespace/project from CI_REPOSITORY_URL when available.
    repo_url = os.environ.get("CI_REPOSITORY_URL", "")
    if repo_url:
        m = re.search(r"[:/](?P<ns>[^/]+/[^/]+?)(?:\.git)?$", repo_url)
        if m:
            repo_path = m.group("ns")
    user = os.environ.get("GIT_PUSH_USER", "oauth2")
    push_url = f"http://{user}:{token}@{host}/{repo_path}.git"
    pr = _run_git(["push", push_url, f"HEAD:refs/heads/{branch}"], cwd=repo_dir)
    if pr.returncode != 0:
        log(f"git push failed: {pr.stderr.strip()[:400]}")
        return {"issues_created": created_iids, "mr": None, "push_error": True}

    # MR body: the curated pr-body, plus Closes lines after we know the issues.
    body_file = os.path.join(glog, "glog-pr-body.md")
    if os.path.exists(body_file) and os.path.getsize(body_file) > 0:
        mr_body = open(body_file, encoding="utf-8").read()
    else:
        mr_body = "## Glog.AI security remediation\n\nAutomated fixes from " \
                  "glogai/glog-action (each fix verified by the remediation gate; " \
                  "reverted fixes never enter this diff).\n"

    # GitLab validates merge-request branches through Gitaly's branch cache:
    # a ref pushed seconds ago can still answer "does not exist" (observed on
    # CE 19.6 - the push succeeded, the ref exists, the MR POST 400s). Retry
    # with backoff until the cache catches up; a different 4xx is real.
    code, mr = 0, {}
    for attempt in range(8):
        if attempt:
            time.sleep(5 * attempt)
        code, mr = client.request("POST", "/merge_requests", {
            "source_branch": branch, "target_branch": base,
            "title": f"Glog.AI security remediation ({base})",
            "description": mr_body,
        })
        if code in (200, 201) or not _is_stale_branch_400(code, mr):
            break
    if code not in (200, 201):
        log(f"MR create failed ({code}): {mr}")
        return {"issues_created": created_iids, "mr": None}
    mr_iid = mr.get("iid")
    log(f"Opened merge request !{mr_iid} ({base_url}/{repo_path}/-/merge_requests/{mr_iid})")

    # ---- Phase C: link issues by fingerprint (Closes + relabel + comment) --
    closes = []
    marker_re = re.compile(r"glog-fingerprint:\s*([^\s]+)")
    for iss in client.list_issues():
        m = marker_re.search(iss.get("description") or "")
        if not m:
            continue
        fp, iid = m.group(1), iss.get("iid")
        if fp in fixed_fps and len(closes) < max_closes:
            closes.append(iid)
            _relabel(client, iid, add=["glog-fix-ready"], remove=["glog-fix-pending", "glog-gate-reverted"])
            _comment(client, iid, run_id,
                     f"Glog.AI produced a gate-verified fix in !{mr_iid}; merging that "
                     f"merge request closes this issue.")
        elif fp in reverted_fps:
            _relabel(client, iid, add=["glog-gate-reverted"])
            _comment(client, iid, run_id,
                     f"Glog.AI attempted an automated fix (run {run_id}) but the change "
                     f"failed the verification gate and was reverted; the issue stays open "
                     f"for a manual fix.")

    if closes:
        mr_body = _append_linked_issues(mr_body, closes, _rendered_fixed_count(mr_body))
        client.request("PUT", f"/merge_requests/{mr_iid}", {"description": mr_body})

    return {"issues_created": created_iids, "mr": mr_iid, "branch": branch,
            "closes": closes, "fixed": len(fixed_fps), "reverted": len(reverted_fps),
            "stale_ready_cleared": stale_ready}


def _relabel(client, iid, add=(), remove=()):
    code, iss = client.request("GET", f"/issues/{iid}")
    labels = set(iss.get("labels") or []) if code == 200 else set()
    labels.update(add)
    labels.difference_update(remove)
    client.request("PUT", f"/issues/{iid}", {"labels": sorted(labels)})


def _comment(client, iid, run_id, body):
    marker = f"glog-run: {run_id}"
    code, notes = client.request("GET", f"/issues/{iid}/notes?per_page=100")
    if code == 200 and any(marker in (n.get("body") or "") for n in notes):
        return
    client.request("POST", f"/issues/{iid}/notes", {"body": f"{marker}\n\n{body}"})


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="GitLab issues + remediation MR from .glog artifacts")
    ap.add_argument("--dir", default=".", help="repository root (holds .glog)")
    ap.add_argument("--base-url", default=os.environ.get("GITLAB_BASE_URL", "http://localhost"))
    ap.add_argument("--token", default=os.environ.get("GITLAB_PAT", ""))
    ap.add_argument("--project", default=os.environ.get("CI_PROJECT_ID", ""))
    ap.add_argument("--run-id", default=os.environ.get("CI_PIPELINE_ID", ""))
    ap.add_argument("--target", default=os.environ.get("GLOG_MR_TARGET",
                       os.environ.get("CI_DEFAULT_BRANCH", "main")))
    ap.add_argument("--max-issues", type=int, default=int(os.environ.get("GLOG_MR_MAX_ISSUES", "10")))
    ap.add_argument("--max-closes", type=int, default=int(os.environ.get("GLOG_MR_MAX_CLOSES", "150")))
    ap.add_argument("--dry-run", action="store_true",
                    default=os.environ.get("GLOG_MR_DRY_RUN", "").lower() == "true")
    a = ap.parse_args(argv)

    refusal = ensure_not_merge_request_pipeline()
    if refusal:
        print(f"ERROR: {refusal}", file=sys.stderr)
        return 3

    if not a.dry_run and not (a.token and a.project):
        print("ERROR: GITLAB_PAT and CI_PROJECT_ID are required (or --dry-run).", file=sys.stderr)
        return 2
    res = run(a.dir, a.base_url, a.token, a.project, a.run_id, a.target,
              max_issues=a.max_issues, max_closes=a.max_closes, dry_run=a.dry_run)
    print(json.dumps(res, default=str))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
