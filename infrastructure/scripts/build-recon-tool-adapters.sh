#!/usr/bin/env sh
# Build the digest-pinned recon adapter images referenced by the Git tool
# manifests. The lock file records immutable registry digests, locked base
# digests, and hashes of every adapter source file copied into each image.
set -eu

ROOT="$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)"
CONTEXT="$ROOT/tool-adapters/recon"
SOURCE_DATE_EPOCH="${SOURCE_DATE_EPOCH:-0}"
export SOURCE_DATE_EPOCH
DOCKER_BIN="${METIS_TOOL_DOCKER_BIN:-docker}"
PYTHON_BIN="${METIS_PYTHON_BIN:-$ROOT/.venv/bin/python}"
if [ ! -x "$PYTHON_BIN" ]; then
    PYTHON_BIN="${METIS_PYTHON_BIN:-python3}"
fi
HELPER="$ROOT/infrastructure/scripts/recon_adapter_images.py"

"$PYTHON_BIN" "$HELPER" verify

PLAN="$(mktemp)"
trap 'rm -f "$PLAN"' EXIT
"$PYTHON_BIN" "$HELPER" plan > "$PLAN"

while IFS="$(printf '\t')" read -r platform image_key dockerfile repository tag pinned_ref; do
    echo "Building ${pinned_ref} (${repository}:${tag}) from ${dockerfile}"
    "$DOCKER_BIN" build \
        --platform "$platform" \
        --build-arg SOURCE_DATE_EPOCH="$SOURCE_DATE_EPOCH" \
        -f "$CONTEXT/$dockerfile" \
        -t "${repository}:${tag}" \
        "$CONTEXT"
done < "$PLAN"

echo "Built recon adapters. Publish/promote only by the immutable digests in"
echo "tool-adapters/recon/images.lock.json; verify registry digests match the lock."
