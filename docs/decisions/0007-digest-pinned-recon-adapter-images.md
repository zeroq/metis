# ADR 0007: Digest-pinned recon adapter images

## Status

Accepted

## Context

The recon tool pack ships source, Dockerfiles, and Git tool manifests. Dockerfile
base images were already pinned by digest, but the resulting adapter images
were referenced only by mutable version tags. Operators could build local
images, but there was no verified lock tying a manifest reference to adapter
source hashes, locked base digests, and an immutable published image digest.

## Decision

- `tool-adapters/recon/images.lock.json` is the source of truth for adapter
  image repositories, versions, immutable `@sha256:` digests, locked base image
  digests, and SHA-256 hashes of every Dockerfile-copied source file.
- `tools/*.yaml` manifests reference only immutable `repository@sha256:<digest>`
  values, rendered deterministically from the lock by
  `infrastructure/scripts/recon_adapter_images.py`.
- The verifier fails when adapter source, Dockerfile base digests, manifest
  references, or lock metadata drift, and rejects secret-looking files or baked
  Dockerfile secrets.
- A GitHub Actions workflow verifies the lock, builds each adapter twice with
  BuildKit timestamp rewriting to check reproducibility, and publishes to GHCR
  only when the resulting immutable digest matches the lock.
- Operators mirror/promote images by preserving digests and rendering the
  updated references with the same tool; commands, scope checks, allowlists,
  approval flags, and resource limits remain unchanged.

## Consequences

Adapter image versions are auditable and reproducible from reviewed source and
CI verification. Changing adapter source requires publishing a new image digest
and updating the lock/manifests rather than mutating a tag in place. Mirror
registries require an explicit lock/manifest update but no runtime policy
changes.
