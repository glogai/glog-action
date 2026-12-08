# Command Line Interface

`glog-action` includes two local helper scripts:

- `glog.sh` — **Linux/macOS only** (Bash)
- `glog.ps1` — **Windows** (Bash, cmd, or PowerShell) and PowerShell Core on Linux/macOS
       
**Windows users: always use `glog.ps1`, even from Git Bash or WSL-adjacent shells.**
       
`glog.sh` uses a direct bind mount (`-v /host/path:/app`) which Docker Desktop on Windows cannot resolve from Git Bash paths (e.g. `/c/Projects/...`). 
The containers will run but see an empty `/app` and produce no output.

`glog.ps1` works around this by creating a named Docker volume, copying sources into it via an `alpine` container, running the scanner against the volume, and copying `.glog` results back out.

Both scripts run Glog.AI scanner Docker images against a project directory and support running multiple commands in order (for example: `clean scan`).

---

## Requirements

### Bash (`glog.sh`)

- Bash
- Docker
- Access to the configured image registry (for example `ghcr.io/glogai/`)
- A valid Glog token

### PowerShell (`glog.ps1`)

- PowerShell 5.1+ (`powershell`) or PowerShell 7+ (`pwsh`)
- Docker Desktop / Docker Engine
- Access to the configured image registry (for example `ghcr.io/glogai/`)
- A valid Glog token

---

## Usage

### Bash

```bash
./glog.sh [clean] [scan] [options]
```

### PowerShell

```powershell
./glog.ps1 [clean] [scan] [options]
```

You can also call the Windows wrapper from `cmd.exe`:

```bat
glog.cmd [clean] [scan] [options]
```

If script execution is blocked by Windows policy, run:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\glog.ps1 [clean] [scan] [options]
```

You can provide `clean` and/or `scan` in the same command line. They execute in the order they appear.

Examples:

- Clean only (Bash):
  ```bash
  ./glog.sh clean --path /path/to/project
  ```

- Clean only (PowerShell):
  ```powershell
  ./glog.ps1 clean --path C:\path\to\project
  ```

- Scan only (Bash):
  ```bash
  ./glog.sh scan --path /path/to/project --glogtoken "$GLOG_TOKEN" --registry "ghcr.io/glogai/"
  ```

- Scan only (PowerShell):
  ```powershell
  ./glog.ps1 scan --path C:\path\to\project --glogtoken $env:GLOG_TOKEN --registry "ghcr.io/glogai/"
  ```

- Scan selected files (PowerShell):
  ```powershell
  ./glog.ps1 scan --path C:\repo --files "bad/db.py,api/routes.py" --glogtoken $env:GLOG_TOKEN --registry "ghcr.io/glogai/"
  ```

- Clean then scan (PowerShell):
  ```powershell
  ./glog.ps1 clean scan --path C:\repo --glogtoken $env:GLOG_TOKEN --registry "ghcr.io/glogai/"
  ```

---

## Commands

### `clean`

Cleans the `.glog` directory inside `--path` (removes all contents if the directory exists).

### `scan`

Runs language scanners via Docker images against the directory specified by `--path`.

- If `--lang` is not provided, the script auto-detects languages by file extensions.
- `resolver` is always appended to the language list and executed.

---

## Options

### `--path PATH`

Project/workspace directory to scan/clean.

- Default: current working directory

Example:

```bash
--path ~/Documents/Projects/my-repo
```

### `--lang l1,l2,l3`

Comma-separated list of languages to scan.

- If omitted, languages are auto-detected.

Example:

```bash
--lang java,python,terraform
```

### `--client CLIENT`

Client identifier passed to containers as `CLIENT`.

Example:

```bash
--client test
```

### `--env ENV`

Environment identifier passed to containers as `ENV`.

Example:

```bash
--env dev
```

### `--glogtoken TOKEN`

Glog service token passed to containers as `GLOGSERVICE`.

Examples:

```bash
--glogtoken "$GLOG_TOKEN"
```

```powershell
--glogtoken $env:GLOG_TOKEN
```

### `--registry REGISTRY_PREFIX`

Docker registry prefix used to build full image names.

Example:

```bash
--registry "ghcr.io/glogai/"
```

### `--ignore VALUE`

Ignore rule(s) passed to containers as `IGNORE`.

Example:

```bash
--ignore "vendor/**,node_modules/**"
```

### `--files FILE1,FILE2`

Comma-separated list of file paths to scan, relative to `--path`.

Example:

```bash
--files "bad/db.py,api/routes.py"
```

### `--sarif-format-type TYPE`

Sets `SARIF_FORMAT_TYPE` passed to containers.

Allowed values:

- `GITHUB` (default)
- `GITLAB`
- `STANDARD`

Examples:

```bash
--sarif-format-type GITHUB
--sarif-format-type GITLAB
--sarif-format-type STANDARD
```

### `-u`, `--upload`

Upload scan results to the **Glog on-prem dashboard**. Sets `RESOLVER_UPLOAD=true` for the scanner containers. When combined with `--sbom`, the generated SBOM is also persisted on the server (`SBOM_MODE=persist`); otherwise the SBOM stays local (`SBOM_MODE=stateless`).

This is independent from the GitHub code-scanning SARIF upload exposed by the GitHub Action (`upload` input).

### `--inventory`

Forces the `inventory` scanner to run in addition to the auto-detected languages. Use when you want components/dependencies inventoried even though no language triggers it.

Example:

```bash
--inventory
```

### `--sbom`

Generates a CycloneDX SBOM via the resolver scanner (passes `WITH_SBOM=true`, which the resolver image consumes as `--with-sbom`). The SBOM is written under `<path>/.glog/` as `*.cdx.json`.

Combine with `--upload` to also persist the SBOM on the Glog server alongside the SARIF.

Example:

```bash
--sbom
--sbom --upload
```

### `--sbom-only`

Skip SARIF and only produce the SBOM (sets `SBOM_ONLY=true`, consumed by the resolver image as `--sbom-only`). Implies `--sbom`.

Example:

```bash
--sbom-only
```

### `--sca-lite`

Docker-free SCA for runners without a daemon (Bitbucket Pipelines,
Microsoft-hosted agents, disk-poor runners). `glog.sh` fetches the
`glog-sca` CLI from the ghcr image `glog-scan-scacli-<tag>` through the
registry HTTP API (`sca_cli_fetch.py`, no docker required) and resolves
dependencies with the runner's own `python3`. Produces
`.glog/sbom.cdx.json` + `.glog/sbom.gaps.json`; with `--vex` and a
`GLOG_TOKEN` (plus `--api-url`/`--client`/`--env`) the SBOM is sent to
the server for VEX and findings land in `.glog/sca-findings.json`.
`--cbom` needs the container stages and is skipped with a warning.
Implies `--sbom`. Overrides: `GLOG_SCA_CLI_DIR` (pre-fetched CLI copy,
also required with `GLOG_OFFLINE=1`), `GLOG_IMAGE_SCACLI` (image tag),
`GLOG_GHCR_TOKEN` + `GLOG_GHCR_USER` (PAT with `read:packages` for a
private package; the pull is anonymous otherwise, and `GITHUB_TOKEN` is
used as a fallback when present).

The CLI is fetched from `ghcr.io/glogai/glog-scan-scacli-<tag>` (default tag
`glog-scan-scacli-4df5` from `images.env`) through the registry HTTP API
(`sca_cli_fetch.py`). If the package is **private or internal**, the
anonymous pull fails with `registry refused the pull token (HTTP 401)`.
Remedies, any one of:

- `GLOG_GHCR_TOKEN` - a PAT with `read:packages` (user name from
  `GLOG_GHCR_USER`, default `glog-ci`);
- `GITHUB_TOKEN` - picked up automatically when present in the environment;
- air-gapped runners: `GLOG_SCA_CLI_DIR` pointing at a pre-seeded CLI copy
  plus `GLOG_OFFLINE=1` (offline mode requires the pre-seeded directory).

Example:

```bash
--sca-lite --sca-quality standard --vex
```

### `--sca-quality LEVEL`

Quality dial for `--sca-lite`: `draft` (declared deps from manifests),
`standard` (transitive closure from public registries, default) or
`full` (adds build-tool deep resolution when the toolchain is installed
on the runner).

Example:

```bash
--sca-quality draft
```

### `--sca-frozen` / `--sca-lock-update`

Reproducible sca-lite runs. `--sca-lock-update` records the run's registry
responses into `.glog-sca.lock` (at the scanned project root; override with
`GLOG_SCA_LOCK`); commit that file. Later runs pass `--sca-frozen` and
resolve **only** from the lock - no registry network, byte-stable SBOMs,
and anything missing from the lock shows up as an honest gap rather than a
silently different version. The GitHub Action inputs are `sca-lock-update`
and `sca-frozen`.

```bash
# once, to create the lock:
--sca-lite --sca-lock-update
# in CI afterwards, for reproducible runs:
--sca-lite --sca-frozen
```

### `--fail-on SEVERITY`

Gate the run on server-side findings (`--vex` with `GLOG_TOKEN`/`--api-url`
configured): exits **4** when any finding reaches `low`, `medium`, `high`
or `critical`. Exit 4 is distinct from the scanner-failure code 3, so a
pipeline can tell "vulnerable" from "broken". Ignored (with a warning) when
no server findings were requested. Action input: `fail-on`.

```bash
--sca-lite --vex --fail-on high
```

### `--scl-uuid UUID`

Source Code Location UUID to bind SARIF/SBOM uploads to on the Glog server. If omitted, the server tries to match an existing SCL from the scan metadata and creates a new one automatically if no match is found.

Example:

```bash
--scl-uuid 92c3d09d-bfad-4ca7-a4a7-d22e8b4462f7
```

---

## Supply-chain options

| Flag | Purpose |
|---|---|
| `--supply-chain` | Run the bounded supply-chain scan over manifests, SBOMs and safe archive content |
| `--supply-chain-policy FILE` | Policy file relative to `--path`; enables policy gating |
| `--supply-chain-offline` | No registry network access; only the persistent cache is used |
| `--supply-chain-cache-only` | Use only cached registry metadata (implies offline) |
| `--supply-chain-fail-on LEVEL` | Severity threshold: `INFO`, `LOW`, `MEDIUM`, `HIGH`, `CRITICAL` |
| `--supply-chain-format FORMAT` | Output: `json`, `sarif` or `both` (default `both`) |

## Reproducible-build (rebuild) options

The rebuild worker runs on the runner/client machine, next to the code being
scanned. Only the resulting path-to-SHA256 manifest is uploaded; package bytes
never leave the runner and the server needs no Docker socket.

| Flag | Purpose |
|---|---|
| `--rebuild` | Discover all pinned dependencies in lockfiles and run the worker for each one |
| `--rebuild-artifact PATH` | Optional single package artifact; omit for automatic all-dependency mode |
| `--rebuild-package NAME` | Optional package name for single-artifact mode |
| `--rebuild-version VERSION` | Optional package version for single-artifact mode |
| `--rebuild-ecosystem NAME` | Optional ecosystem for single-artifact mode |
| `--rebuild-manifest PATH` | Optional published path-to-SHA256 manifest for single-artifact mode |
| `--rebuild-image IMAGE` | Rebuild worker image (default `ghcr.io/glogai/glog-scan-rebuild-4673`) |

Automatic mode needs no package parameters:

```bash
./glog.sh scan --path /repo --client acme --glogtoken "$GLOG_TOKEN" \
  --supply-chain --rebuild --upload
```

Glog reads pinned dependencies from supported lockfiles, downloads their published
artifacts, processes them in the client-side network-disabled worker, and sends only
path-to-SHA256 manifests. The default limit is 10,000 dependencies and can be changed
with `REBUILD_MAX_PACKAGES`. The server fetches and caches the published baseline and
compares each job asynchronously.

---


## AI remediation options

`--remediate` runs the glog-tools remediation image after the resolver, on the
project path (not a `--files` scoped copy). It reads `.glog/glog-scan.sarif`,
triages the findings again and applies the recommended fixes behind a
verification gate. A failed remediation run warns and never fails the scan.

| Option | Meaning |
|---|---|
| `--remediate` | turn remediation on (patch mode) |
| `--remediation-mode patch\|branch\|local` | `patch` (default) leaves the tree untouched and writes `.glog/glog-ai-remediation.patch`; `branch` commits on `glog/remediation/...` and never pushes; `local` leaves the edits uncommitted |
| `--remediate-branch` / `--remediate-local` | shorthands for the two modes |
| `--remediate-dry-run` | triage only, no edits |
| `--remediate-min-severity S` | `LOW` (default), `MEDIUM`, `HIGH` or `CRITICAL` |
| `--remediate-max-findings N` | cap per run, highest severity first |
| `--require-verified` | accept a fix only when the project's own build/test/lint passed |
| `--allow-dirty` | let `branch` / `local` mode run on a tree with uncommitted changes |

Transport: with a scan token and no `GLOG_LLM_API_KEY`, model calls go through
the Glog server relay at `<server>/api/remediation/llm`, where the server is
`--api-url` or the one derived from `--client` / `--env` (a `*.localhost` server
is reached on the host network). Without a token, set `GLOG_LLM_BASE_URL`,
`GLOG_LLM_API_KEY` and optionally `GLOG_LLM_MODEL` for an OpenAI-compatible
endpoint; the key is passed to the container from the environment and never
appears on the docker command line. `GLOG_IMAGE_REMEDIATION` runs a local image
instead of the published one. `GLOG_REMEDIATION_CHUNK_SIZE`,
`GLOG_REMEDIATION_SALVAGE_PARTIAL` and `GLOG_REMEDIATION_RETRY_ON_REVERT` are
forwarded when set.

```bash
GLOG_TOKEN=... ./glog.sh scan --path /path/to/repo --client acme -u --remediate
git -C /path/to/repo apply .glog/glog-ai-remediation.patch   # after review
```

To remediate the result of an earlier scan without scanning again, use the
`remediate` command with the same options:

```bash
GLOG_TOKEN=... ./glog.sh remediate --path /path/to/repo --client acme --remediate-max-findings 5
```

[glog-acp](https://github.com/glogai/glog-acp) uses both forms to run Glog from
the chat panel of an ACP editor (JetBrains IDEs, Zed).

## Bulk remediation env vars

These are read from the environment (no CLI flags) and forwarded into the scanner
containers by both `glog.sh` and `glog.ps1`. The GitHub Action forwards them too,
so setting them at workflow/job level is enough.

| Env | Default | Purpose |
|---|---|---|
| `GLOG_REMEDIATION_BULK` | `1` | Set `0` to disable batching (one POST per finding) |
| `GLOG_REMEDIATION_BATCH` | `20` | Findings per remediation POST |
| `GLOG_REMEDIATION_BATCH_LINGER_MS` | `750` | Max wait before flushing a partial batch |
| `GLOG_REMEDIATION_INFLIGHT_BATCHES` | `8` | Max concurrent batches |
| `GLOG_PROFILE` | unset | `1` enables resolver timing profiling |

If a batch fails or the server answers with an unexpected item count, the resolver
falls back to single-item calls automatically.

---




## Full examples

### Bash

```bash
./glog.sh clean scan \
  --path ~/Documents/Projects/javaspringvulny-glog-fork \
  --glogtoken "*************" \
  --registry "ghcr.io/glogai/" \
  --client test \
  --env dev \
  --sarif-format-type STANDARD
```

### PowerShell

```powershell
./glog.ps1 clean scan `
  --path C:\Projects\javaspringvulny-glog-fork `
  --glogtoken $env:GLOG_TOKEN `
  --registry "ghcr.io/glogai/" `
  --client test `
  --env dev `
  --sarif-format-type STANDARD
```

## depscan VDB cache

For the `oss`/`vex` scanner, `glog.sh` mounts a host cache `~/.glog-vdb` (override with
`GLOG_VDB_CACHE_DIR`, disable with `GLOG_VDB_CACHE=false`) at `/vdb`. A cold cache is seeded
from the DB baked into the image; depscan refreshes it when older than `VDB_AGE_HOURS`
(default 168, i.e. once a week). The GitHub Action persists it with `actions/cache`
(`vdb-cache`, `vdb-age-hours` inputs).
