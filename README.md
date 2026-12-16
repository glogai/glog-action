# Glog Scan Action

`glog-action` is a composite GitHub Action that runs Glog.AI scanners in Docker, writes SARIF output, and can optionally publish findings to GitHub code scanning, create GitHub issues, and hand newly created issues to Copilot for remediation.

## What This Action Does

- runs `glog.sh scan` against the repository root or a subdirectory
- auto-detects scan targets when `lang` is not provided
- always adds the `resolver` scanner to each run
- writes scan artifacts under `<path>/.glog/`
- stages and pushes the generated SARIF report when it changes
- optionally uploads SARIF to GitHub code scanning
- optionally creates or updates GitHub issues from SARIF findings
- optionally assigns newly created issues to `copilot-swe-agent[bot]`

## Requirements

- Linux runner with Docker available; `ubuntu-latest` is the expected target
- access to the `ghcr.io/glogai/*` scanner images
- a valid `glog-token`
- a GitHub token that can read packages from GHCR and write to the target repository
- if `upload: true` is enabled, SARIF upload support for the repository and `security-events: write`
- if `issue: true` or `autofix: true` is enabled, `issues: write`
- branch protection rules must allow the workflow token to push commits if you want the generated SARIF committed back to the branch

Recommended workflow permissions:

```yaml
permissions:
  contents: write
  packages: read
  security-events: write
  issues: write
```

If your repository cannot use GitHub code scanning or GitHub Advanced Security, or if GitHub rejects the generated file as invalid SARIF, set `upload: false`.

## Supported Scan Keys

When you set `lang`, use the following programming language to scan key mapping:

| Programming language | Scan key |
| --- | --- |
| C / C++ | `cpp` |
| Java | `java` |
| JavaScript / TypeScript | `javascript` |
| Python | `python` |
| Kotlin | `kotlin` |
| PHP | `php` |
| Ruby | `ruby` |
| C# | `csharp` |
| Terraform | `terraform` |
| ObjectScript | `objectscript` |

Additional non-language scan keys are also available:

| Scanner type | Scan key |
| --- | --- |
| Open source dependency scan | `oss` |
| Dependency / reference resolver | `resolver` |

When `lang` is omitted, the action auto-detects programming languages from file extensions in the selected scan path. JavaScript detection also covers `js`, `ts`, `jsx`, and `tsx` files.

The non-language scan keys `oss` and `secrets` are available through `lang`, but are not auto-detected. `resolver` is always added automatically.

## Usage

### Recommended Workflow

Use this pattern when the action repository is private or otherwise not directly resolvable by GitHub Actions.

```yaml
name: Glog.AI Scan

on:
  workflow_dispatch:

permissions:
  contents: write
  packages: read
  security-events: write
  issues: write

jobs:
  glog-scan:
    runs-on: ubuntu-latest

    steps:
      - uses: actions/checkout@v6

      - name: Checkout glog-action repository
        uses: actions/checkout@v6
        with:
          repository: glogai/glog-action
          token: ${{ secrets.PAT_TOKEN }}
          path: .github/glog-action
          ref: main

      - name: Run Glog.AI
        uses: ./.github/glog-action
        with:
          lang: 'python'
          upload: 'true'
          client: 'test'
          env: 'dev'
          github-token: ${{ secrets.PAT_TOKEN }}
          glog-token: ${{ secrets.GLOG_TOKEN }}
```

`PAT_TOKEN` should have the repository and package permissions needed for GHCR login, pushing the SARIF commit, and optional issue operations.

### Direct Repository Reference

Use `uses: glogai/glog-action@main` only if GitHub Actions can resolve that repository directly in your environment, for example when the action repository is public or explicitly shared for private action reuse.

```yaml
steps:
  - uses: actions/checkout@v6

  - name: Run Glog.AI
    uses: glogai/glog-action@main
    with:
      lang: 'python'
      upload: 'true'
      client: 'test'
      env: 'dev'
      github-token: ${{ secrets.PAT_TOKEN }}
      glog-token: ${{ secrets.GLOG_TOKEN }}
```

### Scanning Only Selected Files

`files` is relative to `path`. The action copies only those files into a temporary scan directory and then persists the resulting `.glog` artifacts back into the real project path.

```yaml
steps:
    - uses: actions/checkout@v6
    
    - name: Checkout glog-action repository
      uses: actions/checkout@v6
      with:
        repository: glogai/glog-action
        token: ${{ secrets.PAT_TOKEN }}
        path: .github/glog-action
        ref: main
    
    - name: Run Glog.AI
      uses: ./.github/glog-action
      with:
        lang: 'python'
        upload: 'true'
        client: 'test'
        env: 'dev'
        path: 'backend'
        files: 'src/api/routes.py,src/db/models.py'
        github-token: ${{ secrets.PAT_TOKEN }}
        glog-token: ${{ secrets.GLOG_TOKEN }}
```

If you see `Unable to resolve action 'glogai/glog-action', not found`, GitHub could not fetch the action repository during workflow planning. In that case, use the checked-out local-path form shown above.

If you see `Unable to upload "./.glog/glog-scan.sarif" as it is not valid SARIF`, disable SARIF upload with `upload: false` as shown in the examples above.

## Inputs

| Input | Required | Default | Description |
| --- | --- | --- | --- |
| `glog-token` | Yes | - | Token passed to the scanner containers. |
| `github-token` | Usually | - | Token used for GHCR login and for git / issue operations. In practice most workflows need this. |
| `path` | No | `.` | Relative path inside the repository to scan. Scan artifacts are written to `<path>/.glog/`. |
| `lang` | No | auto-detect | Comma-separated scan keys such as `python,javascript,terraform`. |
| `files` | No | - | Comma-separated file list relative to `path`; limits the scan to specific files. |
| `ignore` | No | - | Comma-separated ignore patterns passed through to the scanner containers. |
| `client` | No | - | Client name forwarded to the scanner containers. |
| `env` | No | - | Environment suffix, for example `dev` for `https://<client>.dev.glog.ai`. |
| `debug` | No | `false` | Stages `.glog/glog-scan.log` in addition to the SARIF report. |
| `upload` | No | `true` | Uploads `<path>/.glog/glog-scan.sarif` to **GitHub code scanning**. If GitHub rejects the file as invalid SARIF, set this to `false`. |
| `on-prem-upload` | No | `false` | Uploads SARIF (and SBOM if `sbom: true`) to the **Glog on-prem dashboard**. Independent from `upload` above. |
| `inventory` | No | `false` | Forces the `inventory` scanner to run in addition to auto-detected languages. Use when you want components/dependencies inventoried even though no language triggers it. |
| `sbom` | No | `false` | Generates a CycloneDX SBOM via the resolver scanner (`--with-sbom`). The SBOM is written under `<path>/.glog/` as `*.cdx.json`. If `on-prem-upload: true`, the SBOM is also persisted on the Glog server alongside the SARIF (`persist` mode); otherwise it stays local (`stateless` mode). |
| `sbom-only` | No | `false` | Skip SARIF and only produce the SBOM (passes `--sbom-only` to the resolver). Implies `sbom: true`. |
| `sca-lite` | No | `false` | Docker-free SCA: fetches the `glog-sca` CLI from ghcr.io through the registry HTTP API and resolves dependencies on the runner - **no docker daemon needed** (works on any hosted runner). Produces `.glog/sbom.cdx.json` + `.glog/sbom.gaps.json`; with `vex: true` and a `glog-token`, the SBOM goes to the server for VEX. Implies `sbom: true`. |
| `sca-quality` | No | `standard` | Quality dial for `sca-lite`: `draft` (declared deps from manifests), `standard` (transitive closure from public registries), `full` (adds build-tool deep resolution when the toolchain is on the runner). |
| `scl-uuid` | No | - | Source Code Location UUID on the Glog server that both the SARIF and the SBOM upload bind to. When set it is **authoritative**: the server does a read-only lookup and never creates inventory rows, so an unknown UUID fails the run with `404 source code location not found` instead of silently creating a new location. If omitted, the server matches an existing SCL from the scan metadata (branch and component name matched case-insensitively, every repository-root spelling treated as the same location) and creates one only when nothing matches. |
| `issue` | No | `false` | Creates or updates GitHub issues from SARIF findings, deduplicated by fingerprint. |
| `autofix` | No | `false` | Assigns newly created issues to `copilot-swe-agent[bot]`. This is only meaningful when `issue: true`. |
| `max-issues` | No | `30` | Maximum number of SARIF findings converted into issues in one run. |
| `max-assign` | No | `30` | Maximum number of newly created issues assigned to Copilot in one run. |
| `supply-chain` | No | `false` | Runs the bounded supply-chain scan over manifests, SBOMs and safe archive content. |
| `supply-chain-policy` | No | - | Policy file relative to `path`; enables policy gating. |
| `supply-chain-offline` | No | `false` | No registry network access; only the persistent cache is used. |
| `supply-chain-cache-only` | No | `false` | Use only cached registry metadata (implies offline). |
| `supply-chain-fail-on` | No | policy value | Severity threshold override: `INFO`, `LOW`, `MEDIUM`, `HIGH`, `CRITICAL`. |
| `supply-chain-format` | No | `both` | Supply-chain output format: `json`, `sarif` or `both`. |
| `rebuild` | No | `false` | Discovers all pinned dependencies in lockfiles, runs the worker on the runner, and uploads only manifests. |
| `rebuild-artifact` | No | - | Optional single package artifact; omit it for automatic all-dependency mode. |
| `rebuild-package` | No | - | Optional package name for single-artifact mode. |
| `rebuild-version` | No | - | Optional package version for single-artifact mode. |
| `rebuild-ecosystem` | No | - | Optional ecosystem for single-artifact mode: `npm`, `pypi`, `go`, `cargo`, `maven` or `rubygems`. |
| `rebuild-manifest` | No | - | Optional published path-to-SHA256 manifest for single-artifact mode. |
| `rebuild-image` | No | `ghcr.io/glogai/glog-scan-rebuild-4673` | Rebuild worker image. |
| `remediate` | No | `false` | Runs AI remediation after the scan. See [AI Remediation](#ai-remediation-quick-guide). |
| `remediation-mode` | No | `patch` | `patch`, `branch` or `local`. |
| `remediate-dry-run` | No | `false` | Triage only, no edits. |
| `remediate-min-severity` | No | `LOW` | Severity floor for the fix agent. |
| `remediate-max-findings` | No | - | Cap on findings handed to the fix agent. |
| `remediate-require-verified` | No | `false` | Accept only fixes whose project checks passed. |
| `commit-report` | No | `true` | Stage/commit/push the generated SARIF report. Set `false` for scan-only PR/MR pipelines that should not modify the head branch. |

### Supply-chain & reproducible-build example

```yaml
- name: Run Glog.AI supply-chain scan
  uses: ./.github/glog-action
  with:
    client: 'acme'
    on-prem-upload: 'true'
    supply-chain: 'true'
    supply-chain-fail-on: 'HIGH'
    rebuild: 'true'
    github-token: ${{ secrets.PAT_TOKEN }}
    glog-token: ${{ secrets.GLOG_TOKEN }}
```

With `rebuild: true`, Glog reads pinned dependencies from supported lockfiles, downloads
published artifacts, rebuilds them in a network-disabled sandbox on the runner, and
submits only path-to-SHA256 manifests. Package contents never leave CI. Single-artifact
flags remain available when a specific artifact must be tested. Details: [Supply-chain
security architecture](../glog-server/docs/docs/software-security/architecture/supply-chain-security.md).

### CI platform smoke tests

`examples/{gitlab-ci,azure-pipelines,bitbucket-pipelines}/smoke.yml` are
minimal, secret-free pipelines for the docker-free `--sca-lite` path on each
provider's real infrastructure: they fetch `glog.sh` (pinned to `@v1`) and
the glog-sca CLI from ghcr.io **anonymously**, scan the repo, and fail unless
`.glog/sbom.cdx.json` contains components. Use them to verify a platform (or
a ghcr package-visibility change) in one pipeline run.

### Vendor-neutral CI stage model

`examples/ci/README.md` documents the provider-neutral stage contract:
prefetch pinned `glog.sh`, install project dependencies, scan, publish `.glog/`
artifacts, remediate only on trusted branch pipelines, then let the provider
publish SARIF/SBOM/VEX/CBOM and PR/MR status.

Full examples are available for GitHub Actions, GitLab CI, Bitbucket Pipelines,
and Azure Pipelines. The split-stage model keeps PR/MR pipelines scan-only and
fast, while branch pipelines can afford AI/dependency remediation. Full Docker
scans require a runner with Docker access; keep privileged/socket runners
restricted to trusted internal work and use runner pools or isolated executors
for client-facing deployments.



### Inventory & SBOM examples

Generate an SBOM and push it (with the SARIF) to the on-prem Glog dashboard, bound to a known Source Code Location:

```yaml
- name: Run Glog.AI
  uses: ./.github/glog-action
  with:
    client: 'acme'
    env: 'dev'
    inventory: 'true'
    sbom: 'true'
    on-prem-upload: 'true'
    scl-uuid: '92c3d09d-bfad-4ca7-a4a7-d22e8b4462f7'
    github-token: ${{ secrets.PAT_TOKEN }}
    glog-token: ${{ secrets.GLOG_TOKEN }}
```

Let the server auto-match or auto-create the inventory entry (omit `scl-uuid`):

```yaml
- name: Run Glog.AI
  uses: ./.github/glog-action
  with:
    client: 'acme'
    inventory: 'true'
    sbom: 'true'
    on-prem-upload: 'true'
    github-token: ${{ secrets.PAT_TOKEN }}
    glog-token: ${{ secrets.GLOG_TOKEN }}
```

Produce only an SBOM locally (no SARIF, no upload):

```yaml
- name: Generate SBOM
  uses: ./.github/glog-action
  with:
    sbom-only: 'true'
    upload: 'false'
    glog-token: ${{ secrets.GLOG_TOKEN }}
```

Docker-free SCA on runners without a daemon (fetches the glog-sca CLI
from ghcr.io through the registry API, resolves on the runner):

```yaml
- name: SCA without docker
  uses: ./.github/glog-action
  with:
    sca-lite: 'true'
    sca-quality: standard   # draft | standard | full
    vex: 'true'
    glog-token: ${{ secrets.GLOG_TOKEN }}
```

> **Note:** `upload` controls the **GitHub code scanning** upload of SARIF. `on-prem-upload` controls the **Glog server** upload of SARIF and (when enabled) SBOM. The two are independent — you can enable either, both, or neither.


## Generated Files and Side Effects

The action does more than just scan source code:

- generates `<path>/.glog/glog-scan.sarif`
- stages `<path>/.glog/glog-scan.sarif` with `git add`
- stages `<path>/.glog/glog-scan.log` when `debug: true`
- commits and pushes the generated report when the staged content changed
- uploads the SARIF file to GitHub code scanning when `upload: true`
- creates new issues with the labels `sarif`, `security`, `glog`, and `copilot`, and updates matching open issues when `issue: true`
- assigns newly created issues to Copilot when `autofix: true`

Important notes:

- closed issues matched by fingerprint are intentionally left closed
- `autofix` only assigns issues created in the current run, not previously existing issues
- if there are no staged changes after the scan, the commit and push steps are skipped

## AI Remediation (quick guide)

Besides handing issues to Copilot (`autofix: true`), Glog can fix findings itself.
With `remediate: 'true'` the remediation image from
[glog-tools](https://github.com/glogai/glog-tools) runs after the resolver,
re-triages `.glog/glog-scan.sarif` with the real source in view, and applies the
recommended fix for each finding that survives. Every edit passes a verification
gate (syntax check, reported pattern gone, the project's own build/test/lint
where available, and an LLM review of the diff) and is rolled back if it fails.

```yaml
- uses: glogai/glog-action@main
  with:
    glog-token: ${{ secrets.GLOG_TOKEN }}
    github-token: ${{ secrets.GITHUB_TOKEN }}
    client: acme
    on-prem-upload: 'true'
    remediate: 'true'              # patch mode by default
    remediate-max-findings: '20'   # optional cap, highest severity first
```

The model calls go through the Glog server relay, authenticated with
`glog-token`: the model is chosen on the server's AI Providers page and billed to
the tenant's AI budget, so the runner needs no provider key. The outputs are
uploaded as the `glog-ai-remediation` workflow artifact and the head of the
report is added to the job summary.

| Input | Default | Meaning |
|---|---|---|
| `remediate` | `false` | turn remediation on |
| `remediation-mode` | `patch` | `patch`: tree untouched, fixes in `.glog/glog-ai-remediation.patch`. `branch`: local commit on `glog/remediation/<id>-<hash>`, never pushed. `local`: edits left uncommitted in the workspace for later steps (for example a step that opens a pull request) |
| `remediate-dry-run` | `false` | triage only: verdicts and report, no edits |
| `remediate-min-severity` | `LOW` | lowest severity handed to the fix agent |
| `remediate-max-findings` | no cap | findings per run, highest severity first |
| `remediate-require-verified` | `false` | accept a fix only when the project's own checks ran and passed |

What to look at afterwards, all under `.glog/` and in the artifact:

- `glog-ai-remediation-report.md`: per-finding outcome and the reason for each skip or rollback
- `glog-ai-remediation.patch` / `glog-ai-rejected.patch`: accepted and rolled-back edits; apply the first with `git apply` after review
- `glog-ai-triaged.sarif` / `glog-ai-false-positive.sarif`: confirmed and demoted findings

The same step runs locally with `glog.sh scan ... --remediate` or
`glog.ps1 scan ... --remediate`, and on an earlier scan's result with
`glog.sh remediate ...` (see [CLI.md](CLI.md)). In PyCharm, IntelliJ IDEA and
other ACP editors it runs from the chat panel through
[glog-acp](https://github.com/glogai/glog-acp). Large files are fixed in
chunks of 4 findings, a rejected chunk keeps the parts the gate still accepts,
and a fully rejected chunk gets one retry that is told why it was rejected. The
full reference is the "AI remediation" section of the glog-tools README.

## Local CLI

For manual usage of local helper scripts (`glog.sh` for Bash and `glog.ps1` for PowerShell/Windows), see [CLI.md](CLI.md).

## Support

Open an issue in this repository or contact `info@glog.ai`.

## VEX (depscan + reachability)

Set `vex: 'true'` to produce `.glog/vex.cdx.json` with OWASP depscan over the source,
using the SBOM of the same run as input and reachability analysis. With
`on-prem-upload: 'true'` it is uploaded to the Glog server and applied to SCA findings.

**Install dependencies before the Glog step** (`npm ci`, a `.venv` inside the repo with
requirements installed, `mvn dependency:resolve`, `go mod download`, `dotnet restore`).
Without them reachability cannot prove packages unused and most results stay `in_triage`.

## Known issues

- **Cosmetic message duplication in server-generated SARIF for `--vex`
  findings** (observed 2026-12-08): the finding message renders the CVE id
  twice, e.g. `Vulnerability CVE-... in CVE-.../pkg:npm/...`. The findings,
  rule ids, severities and locations are correct; only the human-readable
  message text is duplicated.
