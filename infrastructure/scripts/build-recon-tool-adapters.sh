#!/usr/bin/env sh
# Build the versioned recon adapter images used by the Git tool manifests.
# Base images are digest-pinned in tool-adapters/recon/Dockerfile.*; rebuild
# and update the manifest/image version together when adapter source changes.
set -eu

ROOT="$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)"
CONTEXT="$ROOT/tool-adapters/recon"
DOCKER_BIN="${METIS_TOOL_DOCKER_BIN:-docker}"

build() {
    dockerfile="$1"
    tag="$2"
    "$DOCKER_BIN" build -f "$CONTEXT/$dockerfile" -t "$tag" "$CONTEXT"
}

build Dockerfile.dns metis/recon-dns:1.0.0
build Dockerfile.subdomains metis/recon-subdomains:1.0.0
build Dockerfile.nmap metis/recon-nmap:1.3.0
build Dockerfile.tls metis/recon-tls:1.0.0
build Dockerfile.http metis/recon-http:1.0.0
build Dockerfile.httpx metis/recon-httpx:1.4.0
