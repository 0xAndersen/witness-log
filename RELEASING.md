# Releasing

Publishing is irreversible (crates.io and PyPI never let a version be
re-uploaded), so the order matters: nothing goes public until CI is green
on the exact commit being released. `release.yml` enforces what it can in
code (the commit is on `main`, the tag and the release are new, the tests
and cargo-deny pass on that commit); the settings below enforce the rest
and are the owner's to set, once.

## Once, before the first release

1. **PyPI Trusted Publishing.** On pypi.org → *Your account → Publishing →
   Add a pending publisher*: project `witness-log`, owner `0xAndersen`,
   repository `witness-log`, workflow `release.yml`, environment `pypi`.
2. **crates.io Trusted Publishing.** For each of `witness-log-core`,
   `witness-log-network` and `witness-log-cli`: crates.io → the crate →
   *Settings → Trusted Publishing → Add*: GitHub, owner `0xAndersen`,
   repository `witness-log`, workflow filename `publish-crates.yml`,
   environment `crates-io`. If crates.io offers a per-crate setting that
   allows only trusted publishing, turn it on. Once one release has
   published this way (the job log says "publishing with a short-lived
   Trusted Publishing token" instead of a warning), revoke the old crates.io
   API token and delete the `CARGO_REGISTRY_TOKEN` secret from the
   `crates-io` environment; until then `publish-crates.yml` falls back to
   it with a warning.
3. **Environments with a required reviewer.** GitHub → *Settings →
   Environments*: for each of `pypi`, `crates-io`, `npm` and `fleet`, add
   yourself under *Required reviewers* (every publish or fleet deploy
   then waits for your approval in the Actions UI) and restrict
   *Deployment branches and tags*: `pypi` to `main` and tags `v*`
   (release.yml runs on either); `crates-io` and `fleet` to `main`; `npm`
   to tags `node-v*`, `ts-v*`, `ai-sdk-v*` and `create-witness-log-v*`.
4. **npm.** Create the `witness-log` organisation on npmjs.com, make a
   granular automation token (publish, packages `@witness-log/*` and
   `create-witness-log`, 2FA bypass), and store it as the secret
   `NPM_TOKEN` in the `npm` environment. The `npm.yml` and
   `npm-node.yml` workflows use it for the first publish of each package
   when the tags are pushed (`ts-v0.3.0`, `node-v0.2.0`, `ai-sdk-v0.2.0`,
   `create-witness-log-v0.2.0`). Afterwards configure Trusted Publishing
   on each package (GitHub Actions, repo `0xAndersen/witness-log`,
   workflow `npm.yml` or `npm-node.yml`, environment `npm`) and delete the
   secret; an empty token falls back to OIDC.
5. **Container image.** The `docker` workflow pushes
   `ghcr.io/0xandersen/witness-log` with a build-provenance attestation;
   make the package public once in its GitHub settings.
   `image-public-check.yml` confirms an anonymous pull and `/health` from
   a clean runner.
6. **Rules on `main` and on release tags** (*Settings → Rules →
   Rulesets*, or branch protection):
   - `main`: require a pull request, require the `CI` workflow's checks to
     pass, and *Require review from Code Owners* (`.github/CODEOWNERS`:
     the registry, workflows, `action.yml`, `deploy/`, this file). Keep
     yourself on the bypass list so your own changes can still be merged.
     `register-witness.yml` and `deploy-fleet.yml` push to `main` as
     github-actions[bot]: either put GitHub Actions on the bypass list
     too, or run those two by hand and merge their changes as pull
     requests, or they will be rejected.
   - Tags `v*`: block updates and deletions, so a published release tag
     can never be moved to another commit (creation stays allowed:
     `release.yml` creates the tag).
   - *Settings → Actions → General*: workflow permissions *Read
     repository contents*; do not allow GitHub Actions to create or
     approve pull requests. Every workflow asks for what it needs per job.
7. **Browser verifier on Pages.** *Settings → Pages → Source: GitHub
   Actions*, then *Settings → Secrets and variables → Actions → Variables*:
   `PAGES_ENABLED` = `true`. Until both are set, `pages.yml` builds and
   browser-tests the page on every push but skips the deploy job.
8. **Repository profile.** *Settings → General*: website
   `https://github.com/0xAndersen/witness-log/wiki`; topics
   `transparency-log audit-log merkle-tree ai-agents tamper-evident rfc6962
   c2sp tlog-witness mcp rust cryptography`. *Settings → Code security*:
   enable Dependabot alerts and security updates (`.github/dependabot.yml`
   schedules action, Cargo, npm, Go, pip and Docker updates).

Not enabled, on purpose: GitHub's *release immutability*. `release.yml`
creates the release and then uploads its assets, which an immutable
release refuses; it needs a draft-then-publish release step first.

## Every release

1. Bump `version` in `Cargo.toml` (workspace) and
   `crates/witness-log-python/Cargo.toml`, and the `version = "…"` on the
   inter-crate dependencies in `crates/*/Cargo.toml`. Move the CHANGELOG's
   top section under the new version and date. Bump `VER=` in
   `deploy/witness/AGENT_OPERATOR.md` and `docs/wiki/Operator-Onboarding.md`,
   plus the image tag in the operator docs (not `cloud-init.yaml`: its
   `WL_VERSION`, `WL_REF` and both checksums move together in step 7); `grep -rn 'v0\.[0-9]*\.[0-9]' deploy docs/wiki/Operator-Onboarding.md`
   finds them, except cloud-init's pins (step 7). If
   `deploy/witness/witness-log-witness.service` changed, CI names the new
   `UNIT_SHA256` for the two guides. (`cloud-init.yaml` keeps installing
   the previous release, binary and unit together, until step 7.) Bump the npm packages when their code changed
   (`clients/*/package.json`, the node platform packages under
   `clients/node/npm/`, the inter-package ranges and the
   create-witness-log templates), then `npm install --package-lock-only`
   in `clients/`, and the Go wasm engine's `version` in
   `clients/go/cmd/witness-log-wasm/main.go`.
2. Merge to `main` and wait for **every** CI job to go green (Linux, macOS,
   Windows, release mode, MSRV, clippy, fmt, corpus, Python 3.9 + 3.13,
   cargo-deny).
3. Release: Actions → *release* → Run workflow, **branch `main`**, tag
   `vX.Y.Z` (`gh workflow run release.yml --ref main -f tag=vX.Y.Z`). It
   refuses a dispatch from any other branch, a tag or a GitHub release
   that already exists, a commit that is not on `main`, and a tag that is
   not the version in `Cargo.toml`; then it runs the workspace tests and
   cargo-deny on that commit and publishes nothing unless they pass. It
   builds wheels for Linux (x86_64, aarch64, musl), macOS (Intel, Apple
   Silicon) and Windows plus an sdist, publishes them to PyPI (after your
   approval of the `pypi` environment), creates the tag and a GitHub
   Release with CLI binaries and `SHA256SUMS`, each with a
   build-provenance attestation, and tags the Go module
   (`clients/go/vX.Y.Z`; *Go module tag* backfills one). Pushing an
   annotated tag on a `main` commit runs the same checks:
   ```sh
   git tag -a vX.Y.Z -m "witness-log X.Y.Z" && git push origin vX.Y.Z
   ```
4. crates.io: Actions → *publish-crates* → Run workflow, tag `vX.Y.Z`.
   It checks that the tag is on `main`, matches `Cargo.toml`, and that
   the release's `SHA256SUMS` carries `release.yml`'s attestation for the
   tag's commit (so the gates above passed); then it publishes core →
   network → cli in order with a Trusted Publishing token, skips versions
   already on crates.io, and verifies with `cargo install`. Locally, the
   equivalent (with a token of your own) is:
   ```sh
   cargo publish -p witness-log-core
   cargo publish -p witness-log-network
   cargo publish -p witness-log-cli
   ```
5. Container image: `gh workflow run docker.yml --ref vX.Y.Z -f
   tag=vX.Y.Z` (tags created by `release.yml` do not trigger workflows).
   With the tag as the ref, the image's provenance names the tag's commit
   as its source. The image is built from the Dockerfile at the tag, from
   release binaries whose provenance it checks, and gets its own
   attestation.
   Push the tags for the npm packages whose version changed (`ts-v…`,
   `node-v…`, `ai-sdk-v…`, `create-witness-log-v…`; each tag runs its
   publish job).
6. Check from a clean machine: `cargo install witness-log-cli && witness-log
   demo`, and `pip install witness-log && python -c "import witness_log"`.
   Run *action-test* and *cloud-init-test* (`-f version=vX.Y.Z`).
7. **Bump the cloud-init release pin** in a follow-up commit on `main`:
   in `deploy/witness/cloud-init.yaml`, `WL_VERSION="vX.Y.Z"`,
   `WL_REF="vX.Y.Z"` (the unit comes from the same release as the binary),
   `UNIT_SHA256` = the SHA-256 of `deploy/witness/witness-log-witness.service`
   at that tag, and `WL_SUMS_SHA256` = the SHA-256 of the new release's
   `SHA256SUMS`. A release's own commit cannot pin its own checksums, so
   cloud-init always installs a release that is already published. Take
   the value after checking its provenance (SECURITY.md, "Verifying a
   release"), then `sha256sum SHA256SUMS`; or push the version bump alone
   and copy the value from the failing *deploy-configs* job, which checks
   the provenance itself and prints it. A Caddy upgrade is the same pair:
   `CADDY_VERSION` and `CADDY_SUMS_SHA256` (the SHA-256 of
   `caddy_<version>_checksums.txt`). *deploy-configs* must pass, then run
   *cloud-init-test* with its default (`pinned`), which boots the file
   exactly as an operator pastes it.

## If something goes wrong

- A crate published with a bug: `cargo yank --version X -p <crate>`, fix,
  release X+1 (a version can never be reused).
- PyPI upload failed partway: fix and re-run the failed job; files already
  uploaded are skipped. A bad PyPI release: yank it in the web UI.
- A release whose GitHub release step failed after PyPI published: the
  version is spent. `release.yml` refuses to touch an existing tag or
  release, so delete a half-made GitHub release by hand only if no asset
  was ever downloaded, or release X+1.
- `v0.3.0` exists only as a git tag and was never published. It is
  superseded; do not publish it.
