# Glog.AI vendor-neutral CI stage model

The goal is one scanning and remediation contract that can be driven from
GitHub Actions, GitLab CI, Bitbucket Pipelines, Azure Pipelines, Jenkins, or a
plain shell. The provider-specific file should stay thin and only translate
provider events, artifacts, status reporting, and PR/MR behavior.

Current practical path:

- keep Docker as the scan runtime because the scanners are distributed as
  reproducible container images;
- keep provider examples thin and stage-based;
- run scan-only jobs on PR/MR pipelines;
- run remediation only on trusted branch/scheduled pipelines;
- publish `.glog/` artifacts from the scan stage so remediation or reporting
  stages can be retried without rescanning;
- isolate privileged Docker runners from untrusted jobs.

## Recommended stages

| Stage | Command | Notes |
|---|---|---|
| Prefetch | `glog.sh` + helpers fetched from a pinned `glogai/glog-action` ref | avoids drift and keeps provider files thin |
| Dependency install | project-specific `npm ci`, `pip install`, `mvn`, etc. | required for better VEX reachability and dependency proofs |
| Scan | `glog.sh clean scan ... --sbom --vex --cbom --supply-chain` | produces `.glog/` |
| Publish scan artifacts | upload `.glog/` | lets retry/reporting stages avoid a full rescan |
| Remediate | `glog.sh remediate ...` | branch pipelines only |
| Provider publish | upload SARIF/SBOM/VEX/CBOM and open PR/MR/status | provider-specific |
| Security gate | provider label/review/status check | should not need Docker |

## Why split stages

Splitting improves the practical end-to-end analysis loop when:

- scan and dependency-install/image pull dominate the wall clock;
- a provider API hiccup after the scan would otherwise pay for another scan;
- PR/MR pipelines need to be fast and safe while branch pipelines can afford
  remediation;
- teams want different runner pools for scan, remediation, and approval gates.

The current GitLab template already splits scan and remediation. The GitHub,
Bitbucket, and Azure full examples now follow the same split-by-risk model:
PR/MR pipelines scan only, and trusted branch pipelines run remediation.

## Docker runtime guidance

Full Docker scans need access to a compatible container runtime. The simplest
setup is a trusted runner with Docker CLI and daemon access.

The raw Docker socket is convenient but dangerous. Treat it like root access to
the runner host. Safer progression:

1. keep privileged/socket runners for trusted internal/local work;
2. use runner tags and separate pools for scan, remediation, and lightweight
   gate jobs;
3. replace raw socket mounts with a Docker socket proxy;
4. move client-facing or multi-tenant deployments to Kubernetes or another
   isolated executor.

Use the least privileged runtime that still passes the required scanner stages.

## Provider examples

- GitHub Actions scan-only: `examples/github-actions/scan-and-vex.yml`
- GitHub Actions full: `examples/github-actions/full-scan.yml`
- GitLab CI full: `examples/gitlab-ci/glog-full-scan.gitlab-ci.yml`
- GitLab CI SCA: `examples/gitlab-ci/scan-and-vex.yml`
- Bitbucket Pipelines SCA: `examples/bitbucket-pipelines/scan-and-vex.yml`
- Bitbucket Pipelines full: `examples/bitbucket-pipelines/full-scan.yml`
- Azure Pipelines SCA: `examples/azure-pipelines/scan-and-vex.yml`
- Azure Pipelines full: `examples/azure-pipelines/full-scan.yml`

## Minimal required variables

Common across providers:

| variable | required | purpose |
|---|---:|---|
| `GLOG_TOKEN` | yes for server upload/LLM relay | authenticates to the Glog server |
| `GLOG_CLIENT` | yes for tenant routing | selects the Glog tenant |
| `GLOG_ENV` | optional | selects `dev`, staging, or production |
| `GLOG_API_URL` | optional | self-hosted or non-default server URL |
| `GLOG_LANG` | optional | scan language list; auto-detection is still supported |

Provider-specific write tokens are only needed on trusted remediation or
publishing stages.
