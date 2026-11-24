# 19. Release images: ghcr.io, two architectures, signed with Sigstore

Date: 2026-11-24

## Status

Accepted. Meets the release requirement in CLAUDE.md (signed images with an SBOM) and the "Easy to try" principle for people who do not build from source.

## Context

Until now every Lykoi image was built from a checkout with `docker compose ... --build`. A release needs images people can pull, know where they came from and check before running: the API (which also runs the worker, the migrations, the demo and the MCP server) and the three managed runners (Trivy, Prowler, Nuclei).

The repository is private until launch, and the organisation is on GitHub's free plan. Decided with the maintainer:

- **Images are published on version tags**, not on every push to `main`.
- **amd64 and arm64**, so servers and Apple Silicon laptops both get a native image.
- **Keyless Sigstore signing now.** GitHub's own artifact attestations need a paid plan for private repositories. Sigstore's keyless signing needs no key to keep. It writes each signature to Sigstore's public transparency log, which shows the repository's name, the release workflow and the image digests, though never code or content. That is accepted before launch.

## Decision

- **Registry:** `ghcr.io/lykoisec/lykoi-api`, `lykoi-runner-trivy`, `lykoi-runner-prowler`, `lykoi-runner-nuclei`. The packages follow the repository's visibility: private now, public when the repository is.
- **Workflow** `.github/workflows/release.yml`, on a tag `vX.Y.Z` (or `vX.Y.Z-rc.N`), one job per image:
  1. build the amd64 image and scan it with Trivy (the image Lykoi already pins), HIGH and CRITICAL vulnerabilities that have a fix, written to the run's summary;
  2. build amd64 and arm64 from the same cache, with an SPDX SBOM and SLSA provenance (`mode=max`) attached by BuildKit, and push them tagged `X.Y.Z`, `X.Y` and the commit's SHA;
  3. sign the image index by digest with cosign, keyless, as the workflow's GitHub identity. The signature covers both platforms, the SBOM and the provenance.
  Run by hand, the workflow builds and scans both architectures and publishes nothing: a rehearsal before tagging.
- **The scan reports, it does not block.** The runner images are built on their tools' upstream images (Prowler, Trivy, Nuclei), whose vulnerabilities Lykoi cannot fix in a release. The summary is part of the release check-list.
- **Every action is pinned by commit SHA**, and the base images by index digest, as everywhere else. No third-party scanning action is used: Trivy runs from its pinned image.
- **Compose** takes `LYKOI_IMAGE_REGISTRY` and `LYKOI_VERSION`. Empty, it builds from the checkout as `:dev`, as today. Set to `ghcr.io/lykoisec/` and a version, it pulls the release.
- **Verification**, documented in `deploy/README.md`: `cosign verify` with the release workflow's identity and GitHub's OIDC issuer, and `docker buildx imagetools inspect` for the SBOM and provenance.

## Consequences

- Trying Lykoi from a release is `docker compose pull` and `up`, with no Node or Python build on the user's machine.
- A user can prove an image was built by this repository's release workflow from a given tag, and read what is in it.
- Releases take longer: arm64 is emulated on GitHub's runners (the portal is built once, natively, since its files are the same on both).
- While the repository is private, pulling needs a GitHub token with `read:packages`; that goes away at launch.
- The Sigstore log already shows the repository's name before launch.
- Helm charts and signed charts come with the Helm chart, later.
