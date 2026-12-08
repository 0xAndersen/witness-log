#!/usr/bin/env bash
# verify-release.sh <tag> <path to that release's SHA256SUMS>
#
# Proves that SHA256SUMS of witness-log release <tag> was built by
# .github/workflows/release.yml, on a GitHub-hosted runner, from the commit
# the tag points to:
#
#   gh attestation verify SHA256SUMS --repo 0xAndersen/witness-log \
#     --signer-workflow 0xAndersen/witness-log/.github/workflows/release.yml \
#     --source-digest <commit of the tag> --deny-self-hosted-runners
#
# The tag's commit is read with `git ls-remote` (the peeled ^{} line of an
# annotated tag, else the lightweight tag itself), not from the releases
# API. --source-digest and not --source-ref: releases cut by dispatching
# release.yml from main carry refs/heads/main as their source ref, at the
# commit the workflow then tagged.
#
# Releases before v0.6.1 carry no attestation and are refused. Prints the
# tag's commit on stdout; everything else goes to stderr. Needs gh (with
# GH_TOKEN) and git. Used by the workflows that install a release binary.
set -euo pipefail

tag=${1:?usage: verify-release.sh <tag> <SHA256SUMS>}
sums=${2:?usage: verify-release.sh <tag> <SHA256SUMS>}
repo=${WL_REPO:-0xAndersen/witness-log}

[[ "$tag" =~ ^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.]+)?$ ]] \
  || { echo "::error::'$tag' is not a release tag like v1.2.3" >&2; exit 1; }
core=${tag#v}; core=${core%%-*}
IFS=. read -r major minor patch <<< "$core"
if ! { [ "$major" -gt 0 ] || [ "$minor" -gt 6 ] || { [ "$minor" -eq 6 ] && [ "$patch" -ge 1 ]; }; }; then
  echo "::error::witness-log $tag predates build provenance (v0.6.1); its SHA256SUMS can only be checked against itself" >&2
  exit 1
fi
[ -s "$sums" ] || { echo "::error::$sums is missing or empty" >&2; exit 1; }

refs=$(git ls-remote "https://github.com/${repo}.git" "refs/tags/${tag}" "refs/tags/${tag}^{}")
commit=$(awk -v r="refs/tags/${tag}^{}" '$2 == r { print $1; exit }' <<< "$refs")
[ -n "$commit" ] || commit=$(awk -v r="refs/tags/${tag}" '$2 == r { print $1; exit }' <<< "$refs")
[[ "$commit" =~ ^[0-9a-f]{40}$ ]] \
  || { echo "::error::could not read the commit of tag $tag from https://github.com/$repo" >&2; exit 1; }

gh attestation verify "$sums" --repo "$repo" \
  --signer-workflow "${repo}/.github/workflows/release.yml" \
  --source-digest "$commit" --deny-self-hosted-runners >&2
echo "SHA256SUMS of $tag: build provenance verified (release.yml at $commit)" >&2
echo "$commit"
