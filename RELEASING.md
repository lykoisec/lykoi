# Releasing Lykoi

How a maintainer publishes a version. A release is a Git tag, `vX.Y.Z`, plus the signed images that the tag builds ([ADR 0019](docs/adr/0019-release-images.md)) and the GitHub release that announces it.

`main` only takes pull requests with green checks, so the version change goes through a pull request too. Tags that start with `v` can only be created by admins, and **nobody can move or delete them** afterwards. A wrong tag is fixed with the next patch release, never by moving it. Check every step before you push the tag.

## Versions

- Semantic versions. Before 1.0, a minor version (`0.2.0`) may change the API or the configuration, and the release notes say how to upgrade. A patch (`0.1.1`) holds fixes and dependency updates only.
- Pre-releases are tagged `vX.Y.Z-rc.N`. Their Python version is `X.Y.ZrcN`, which is what `scripts/check_release_tag.py` expects.

## 1. The release pull request

Start from an up-to-date `main` whose CI is green:

```sh
git switch main && git pull --ff-only
git switch -c release/X.Y.Z
uv run python scripts/bump_version.py X.Y.Z
```

The script sets the version in every `pyproject.toml` of the workspace and refreshes `uv.lock` and `api/openapi.json`. For a final release, it also moves the install examples to the new version (`deploy/README.md`, `deploy/.env.example` and the docs page "Run a release").

Then, by hand:

- The status line in `README.md` and the supported-versions sentence in `SECURITY.md`, when the minor version changes.
- `docs/ROADMAP.md`, if the release closes a phase.
- Any upgrade step the release needs (a new setting, a migration that takes time), in the docs.

Commit as `chore: release X.Y.Z` and open the pull request. Before merging, you can run **Release images** by hand from the Actions tab on the release branch. It builds and scans every image without publishing anything.

Squash-merge it once the checks are green.

## 2. The tag

Tag the merge commit on `main` with an annotated tag. Its message holds the release notes: what changed since the last release, written for the people who run Lykoi.

```sh
git switch main && git pull --ff-only
git log --oneline vPREVIOUS..HEAD      # what goes in the notes
git tag -a vX.Y.Z                      # the editor opens for the notes
git show vX.Y.Z --stat                 # last check: right commit, right notes
git push origin vX.Y.Z
```

The tag starts **Release images**. It refuses to run if the tag does not match the workspace version. Then it builds the four images for amd64 and arm64, scans them, pushes them to `ghcr.io/lykoisec` with their SBOM and build provenance, and signs them. Follow it until it finishes:

```sh
gh run watch "$(gh run list --workflow release.yml --limit 1 --json databaseId --jq '.[0].databaseId')"
```

## 3. Check what was published

For each image (`lykoi-api`, `lykoi-runner-trivy`, `lykoi-runner-prowler` and `lykoi-runner-nuclei`):

```sh
cosign verify ghcr.io/lykoisec/lykoi-api:X.Y.Z \
  --certificate-identity-regexp '^https://github.com/lykoisec/lykoi/.github/workflows/release.yml@refs/tags/v' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

Then try the release the way users will. In a fresh clone, set `LYKOI_IMAGE_REGISTRY=ghcr.io/lykoisec/` and `LYKOI_VERSION=X.Y.Z` in `deploy/.env`, and run `./deploy/demo.sh`. It should download the images instead of building them, and `/health` should report `X.Y.Z`.

## 4. The GitHub release

Releases are immutable once published, so create the release as a draft, add everything, read it, then publish:

```sh
git tag -l --format='%(contents:body)' vX.Y.Z > notes.md   # start from the tag's notes
gh release create vX.Y.Z --verify-tag --draft --title vX.Y.Z --notes-file notes.md
```

In the draft, add the image list and the `cosign verify` command from the previous release, and anything users must do to upgrade. Then publish it. For a pre-release, add `--prerelease` to `gh release create`.

## After the release

- The documentation site deploys from `main` on its own. Check that "Run a release" shows the new version.
- If a release goes wrong (a broken image, a bad migration), say so in the release notes and fix it in the next patch release. Tags and published releases are never changed.
