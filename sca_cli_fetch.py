#!/usr/bin/env python3
"""Fetch the glog-sca CLI image from ghcr without a docker daemon.

The --sca-lite path of glog.sh: runners with no docker daemon (Bitbucket
Pipelines, disk-tight hosted agents) still get everything from ghcr.io -
this pulls the glog-scan-scacli image through the OCI distribution HTTP
API (pull token -> manifest -> blobs; anonymously for public packages,
with GLOG_GHCR_TOKEN/GITHUB_TOKEN basic auth for private ones, exactly
like the docker login the action performs) and unpacks its /glog-sca-cli
directory, which the runner then executes with its own python3. Same
registry, same images.env tag, same delivery route as every other stage;
only the puller is not docker.

Blobs are verified against the manifest digest before use, layers are size
capped, and tar members are confined to the destination: a lying registry
or a hostile layer cannot write outside the target directory.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import io
import json
import os
import sys
import tarfile
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

MANIFEST_ACCEPT = ",".join((
    "application/vnd.oci.image.index.v1+json",
    "application/vnd.docker.distribution.manifest.list.v2+json",
    "application/vnd.oci.image.manifest.v1+json",
    "application/vnd.docker.distribution.manifest.v2+json",
))
_MAX_LAYER_BYTES = 64 * 1024 * 1024
_PREFIX = "glog-sca-cli/"


def _pull_basic_auth() -> str | None:
    """Basic header for the token exchange, mirroring the docker login the
    action performs for private/internal packages: GLOG_GHCR_TOKEN is the
    explicit knob (PAT with read:packages), GITHUB_TOKEN the CI fallback."""
    token = os.environ.get("GLOG_GHCR_TOKEN") or os.environ.get("GITHUB_TOKEN") or ""
    if not token:
        return None
    user = os.environ.get("GLOG_GHCR_USER") or "glog-ci"
    raw = f"{user}:{token}".encode()
    return "Basic " + base64.b64encode(raw).decode()


def _get(url: str, token: str | None = None, accept: str | None = None,
         timeout: float = 60.0, basic: str | None = None) -> bytes:
    req = urllib.request.Request(url)
    if token:
        req.add_header("Authorization", f"Bearer {token}")
    elif basic:
        req.add_header("Authorization", basic)
    if accept:
        req.add_header("Accept", accept)
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return resp.read()


def _image_manifest(registry: str, repo: str, tag: str, token: str) -> dict:
    """Follow an index to the linux/amd64 image manifest, skipping attestations."""
    doc = json.loads(_get(f"{registry}/v2/{repo}/manifests/{urllib.parse.quote(tag)}",
                          token, MANIFEST_ACCEPT))
    for _ in range(3):
        entries = doc.get("manifests")
        if not entries:
            return doc
        candidates = [m for m in entries
                      if "manifest" in m.get("mediaType", "")
                      and "attestation" not in m.get("mediaType", "")
                      and m.get("platform", {}).get("os", "linux") == "linux"]
        if not candidates:
            raise RuntimeError(f"no image manifest under the index for {repo}:{tag}")
        amd64 = [m for m in candidates
                 if m.get("platform", {}).get("architecture", "amd64") == "amd64"]
        chosen = (amd64 or candidates)[0]
        doc = json.loads(_get(
            f"{registry}/v2/{repo}/manifests/{chosen['digest']}", token, MANIFEST_ACCEPT))
    return doc


def _safe_member(member: tarfile.TarInfo) -> Path | None:
    """Destination path for a layer member, or None unless it is a plain file
    under the prefix with nothing that could escape the destination."""
    name = member.name.lstrip("./")
    if not name.startswith(_PREFIX) or not member.isfile():
        return None
    rel = name[len(_PREFIX):]
    parts = rel.split("/")
    if not rel or any(part in ("", ".", "..") for part in parts):
        return None
    return Path(*parts)


def fetch(registry: str, repo: str, tag: str, dest: Path) -> int:
    basic = _pull_basic_auth()
    token_url = (f"{registry}/token?service={urllib.parse.urlparse(registry).hostname}"
                 f"&scope=repository:{repo}:pull")
    try:
        # Anonymous first: a stray token (a workflow GITHUB_TOKEN without
        # packages:read) must not turn a public pull into a 401.
        try:
            token = json.loads(_get(token_url))["token"]
        except urllib.error.HTTPError:
            if not basic:
                raise
            token = json.loads(_get(token_url, basic=basic))["token"]
    except urllib.error.HTTPError as exc:
        hint = "" if basic else \
            " - the package may be private; set GLOG_GHCR_TOKEN to a PAT with read:packages"
        raise RuntimeError(f"registry refused the pull token (HTTP {exc.code}){hint}") from exc
    manifest = _image_manifest(registry, repo, tag, token)
    layers = manifest.get("layers") or []
    if not layers:
        raise RuntimeError("manifest carries no layers")
    dest.mkdir(parents=True, exist_ok=True)
    extracted = 0
    for layer in layers:
        digest = layer.get("digest", "")
        if int(layer.get("size") or 0) > _MAX_LAYER_BYTES:
            raise RuntimeError(f"layer {digest[:20]} exceeds the size cap")
        blob = _get(f"{registry}/v2/{repo}/blobs/{digest}", token, timeout=180)
        if hashlib.sha256(blob).hexdigest() != digest.removeprefix("sha256:"):
            raise RuntimeError(f"layer {digest[:20]} does not match its digest")
        with tarfile.open(fileobj=io.BytesIO(blob), mode="r:*") as tar:
            for member in tar.getmembers():
                rel = _safe_member(member)
                if rel is None:
                    continue
                target = dest / rel
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(tar.extractfile(member).read())
                extracted += 1
    if not (dest / "glog_sca.py").exists():
        raise RuntimeError("the fetched image carries no glog_sca.py")
    return extracted


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog="sca_cli_fetch", description=__doc__.splitlines()[0])
    parser.add_argument("--registry", default="https://ghcr.io")
    parser.add_argument("--repo", required=True,
                        help="repository path, e.g. glogai/glog-scan-scacli-4df5")
    parser.add_argument("--tag", default="latest")
    parser.add_argument("--dest", required=True)
    args = parser.parse_args(argv)
    try:
        count = fetch(args.registry.rstrip("/"), args.repo.strip("/"), args.tag, Path(args.dest))
    except Exception as exc:  # noqa: BLE001 - one clean line for the pipeline log
        print(f"sca_cli_fetch: {args.repo}:{args.tag} could not be fetched ({exc})",
              file=sys.stderr)
        return 1
    print(f"sca_cli_fetch: {count} files -> {args.dest}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
