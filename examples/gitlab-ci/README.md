# Glog.AI on GitLab CI (full pipeline)

`glog-full-scan.gitlab-ci.yml` is the production template: SAST (+secrets),
full SCA (SBOM, CBOM, VEX reachability, supply-chain), AI remediation through
the glog-server LLM relay, verified dependency upgrades, and the issue/MR
correlation layer (one commit per gate-verified fix, `Closes #N`, lifecycle
labels). `smoke.yml` is the no-secrets SCA smoke; `scan-and-vex.yml` covers
scan + VEX only.

Unlike the GitHub action, nothing is vendored into the project: the driver
scripts (`glog.sh`, `images.env`, `pr_body.py`, `sca_cli_fetch.py`,
`rebuild_client.py`, `gitlab_mr.py`) are fetched from
`$GLOG_RAW_BASE/$GLOG_REF` at job start, so the repo can never drift from the
action. For client and production pipelines, pin both the include URL and
`GLOG_REF` to the same immutable commit SHA.

## Production pinning

Use the same 40-character commit SHA for the included template and the fetched
driver:

```yaml
include:
  - remote: "https://raw.githubusercontent.com/glogai/glog-action/<commit-sha>/examples/gitlab-ci/glog-full-scan.gitlab-ci.yml"

variables:
  GLOG_REF: "<commit-sha>"
```

Do not use `main`, `v1`, or feature branches such as `feat/*` for production
projects; they are mutable and can change the scan/remediation behavior under
the client's nose. The template's `v1` default is a convenience for trials only.
When the driver needs to be upgraded, cut a release or pin a reviewed commit SHA
and roll it out through a merge request.

## Project setup

`.gitlab-ci.yml` (a few variables, nothing else):

```yaml
include:
  - remote: "https://raw.githubusercontent.com/glogai/glog-action/<commit-sha>/examples/gitlab-ci/glog-full-scan.gitlab-ci.yml"
variables:
  GLOG_REF: "<commit-sha>"
  GLOG_LANG: "javascript,secrets"
  GLOG_IGNORE: "node_modules,public"
  GLOG_JOB_IMAGE: "node:20-bookworm"        # image that can build the project
  GLOG_DEPS_BEFORE: |
    npm install --legacy-peer-deps --ignore-scripts
```

Project CI variables (Settings → CI/CD → Variables):

| key | scope | notes |
|---|---|---|
| `GLOG_TOKEN` | masked | scan upload + LLM relay auth (`glog.ai` account token) |
| `GITLAB_PAT` | masked | **project** access token, scopes `api` + `write_repository` + `read_repository`. Not a personal/root PAT: it is what `gitlab_mr.py` uses to open the MR, create issues and flip labels; the bot user is the issue/MR author. |

`GITLAB_BASE_URL` needs no setup - the porter falls back to
`http://$CI_SERVER_HOST:$CI_SERVER_PORT`, which is the routable name for jobs
on the instance's network.

Key overrides (defaults in the template): `GLOG_REMEDIATE` (`true`),
`GLOG_MIN_SEVERITY` (`LOW`), `GLOG_REMEDIATE_MAX_FINDINGS` (empty = every
triaged finding), `GLOG_MR_MAX_ISSUES` (`10` issues opened per run),
`GLOG_CLIENT`/`GLOG_ENV` (`test`/`dev`), `GLOG_REGISTRY` (`ghcr.io/glogai/`).

## Runner requirements

Docker executor jobs that themselves run docker:

* `privileged = true` and `volumes = ["/var/run/docker.sock:/var/run/docker.sock"]`
  (the driver orchestrates scan/remediation containers through the socket).
  This grants jobs root on the host: run it on a dedicated runner for
  trusted projects, or move to an isolated executor (Kubernetes/Kata) for
  multi-tenant ones.
* The template installs `docker-cli`, `python3`, `curl`, `git`, `ca-certificates`
  into job images that lack them - any of `python:*-slim`, `node:*`,
  `maven:*-temurin-17`, `alpine` works.
* `pull_policy = ["if-not-present"]` keeps the (large) stage images warm.
* Plan ~8 GB RAM per concurrent job (deps build + scan containers + the
  remediation agent). `concurrent` on the runner, not a global
  `resource_group`, is the right throughput/RAM knob: a single
  `resource_group` shared across projects turns a fleet into a queue.
  If jobs die with **exit 137**, RAM is the limit: lower `concurrent` or
  give the host more memory.
* Mount a shared cache dir and point the tool caches at it
  (`GLOG_CACHE_DIR`, default `/glog-cache`; the template already wires
  `PIP_CACHE_DIR`, `npm_config_cache` and `MAVEN_OPTS` to it). Second and
  subsequent runs drop `npm install` / `mvn go-offline` from minutes to
  seconds. Example host entry in `config.toml`:

  ```toml
  volumes = ["/cache", "/var/run/docker.sock:/var/run/docker.sock",
             "/srv/glog-cache:/glog-cache"]
  ```

## Why two stages

`glog-scan` writes every artifact to `.glog/` (SARIF, SBOM, CBOM, VEX,
supply-chain); `glog-remediate` re-uses them via `needs:` on a fresh clone,
runs `glog.sh remediate` (triage → gate-verified fixes → verified dependency
upgrades) and then `gitlab_mr.py` (issues + MR + `Closes` + labels). A
transient relay outage or an MR-create hiccup therefore re-runs only the
second stage instead of paying for the whole scan again. The gate runs the
project's build/tests to verify each fix, so `GLOG_DEPS_BEFORE` executes in
both stages - keep it cache-backed.

## What lands in `.glog/`

`glog.sh` curates `.glog/` to the contract the pipeline reads back - merged
scan SARIF, triaged SARIF (the issue/PR fingerprint join), remediation
summaries + progress, dependency outcomes, SCA artifacts (SBOM, CBOM, VEX,
`sca-findings.json`, supply-chain), the human report, and the rendered PR
body. Scanner logs, false-positive dumps, rejected/accepted patch scratch
(the remediation branch already carries the changes), resolver/dependency
intermediates, raw per-stage SARIF, and stage working directories are pruned
by default. Set the `GLOG_KEEP_OPTIONAL=true` CI variable to keep the full
diagnostic set - do that when auditing a gate revert or a triage demotion.

## Speed defaults

The template sets bounded, conservative remediation throughput defaults:

| variable | default | purpose |
|---|---:|---|
| `GLOG_REMEDIATION_CONCURRENCY` | `8` | batches LLM triage calls |
| `GLOG_REMEDIATION_FIX_CONCURRENCY` | `2` | runs a bounded number of fix attempts concurrently while keeping the verification gate serial |
| `GLOG_REMEDIATION_AGENT_TIMEOUT` | `900` | caps a single fix-agent attempt instead of inheriting the relay's full upper bound |
| `GLOG_REMEDIATION_STALL_SECONDS` | `300` | aborts wedged agent streams after 5 minutes of no output |

Raise `GLOG_REMEDIATION_FIX_CONCURRENCY` only when runner RAM and LLM relay
capacity are known good. The verification gate remains serial, but each fix
worker uses project-tree copies, so CPU and RAM are the practical limit.

## Merge requests

`glog-scan` runs on merge-request pipelines, so every MR gets the SAST/SCA
verdict. `glog-remediate` deliberately never runs there: a porter pushing
from an MR pipeline would open a new MR whose pipeline remediates again -
an MR-spawning feedback loop. Remediation (fixes + MR + issue linking)
runs on branch pipelines (push/schedule/api/web).

## CE merge approval

GitLab CE cannot require approvals in the merge widget, so the template adds
`glog-merge-gate` as a CI-enforced stand-in. On merge-request pipelines it
fails unless the MR has the `security-review-approved` label.

Workflow:

1. reviewer checks scan findings, dependency proof, CI, and diff;
2. reviewer applies `security-review-approved`;
3. reviewer re-runs the latest MR pipeline (label changes do not auto-start a
   new pipeline);
4. project merge settings still require a successful pipeline and resolved
   discussions.

The gate is controlled by:

| variable | default | effect |
|---|---|---|
| `GLOG_REQUIRE_SECURITY_APPROVAL` | `true` | disable only for throwaway/trial projects |
| `GLOG_SECURITY_APPROVAL_LABEL` | `security-review-approved` | label that unlocks the gate |

## Troubleshooting (all observed on live CE 19.6 pipelines)

| symptom | cause | fix |
|---|---|---|
| job exit 137 | OOM (deps build + scan containers) | runner `concurrent` down, or more RAM |
| exit 127 `python3: command not found` | slim/maven job image | template installs it; verify the runner allows `apt-get` (or bake an image) |
| `MR create failed (400) source_branch does not exist` right after a successful push | Gitaly branch-cache lag | `gitlab_mr.py` retries with backoff (glog-action !32); if it persists the ref really is missing - check push scope (`write_repository`) |
| `Cannot start the LLM transport ... URLError`, remediation skipped, scan green | relay/network blip | by design the scan is unaffected; retry the `glog-remediate` job only |
| issues/MRs opened by a human, not the bot | `GITLAB_PAT` is a personal token | issue per-project access tokens (see table above) |
| `chore(deps)` commit sweeps `node_modules`/`target` | project lacks a `.gitignore` entry | porter excludes build dirs explicitly (`build_add_pathspecs`) |

## Verified end-to-end (GitLab CE 19.6, docker runner)

vulpy (python+secrets), WebGoat (java+secrets) and DVNA (javascript+secrets)
ran the template green: SAST SARIF, SBOM/CBOM/VEX/supply-chain artifacts,
gate-verified `fix(security)` + `chore(deps)` commits, curated MR body with
`Closes #N`, and `glog-fix-pending → glog-fix-ready` label transitions with
per-run idempotency markers. See the maintainer's E2E notes for timings and
per-run statistics.
