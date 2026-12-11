#!/usr/bin/env bash
# Decides which platforms the release tests natively before it builds anything.
#
# Usage: scripts/release-plan.sh <tag> <base>
#
# <base> is the last PUBLISHED release (not merely the nearest tag: a tag whose
# release run failed or was cancelled never passed the full matrix). The release
# workflow looks it up with the GitHub API; for a local dry run, name it yourself.
#
# The hub and the agent (cmd/infra-hub, cmd/infra-agent, internal/fleet) are
# Linux-only programs, so a release that changed nothing but them, the docs and
# Markdown files in the repository root gains nothing from the macOS and Windows
# test runs. In that case the script prints linux_only=true; in every other case,
# and on any error (no base, base equal to the tag, base not a tag or not an
# ancestor of the tag), it prints linux_only=false and the full matrix runs. It
# always exits 0 and prints two lines: linux_only=<true|false> and
# note=<one sentence for the release notes>.
# The release still builds and publishes every archive for every platform.

# True when every path read from stdin is one the other platforms cannot exercise.
only_linux_paths() {
  ! grep -qvE '^([^/]+\.md|(cmd/infra-hub/|cmd/infra-agent/|internal/fleet/|docs/).*)$'
}

main() {
  local tag=${1:-} base=${2:-} changed

  full() {
    echo "linux_only=false"
    echo "note=**Tested natively on:** Linux, macOS and Windows (amd64 and arm64): $1"
    exit 0
  }

  [ -n "$tag" ] || full "the tag was not given."
  [ -n "$base" ] || full "there is no published release to compare with."
  [ "$base" != "$tag" ] || full "the last published release is the tag being released."
  git rev-parse -q --verify "refs/tags/$tag^{commit}" >/dev/null 2>&1 || full "the tag $tag does not exist."
  git rev-parse -q --verify "refs/tags/$base^{commit}" >/dev/null 2>&1 || full "the last published release $base is not a tag here."
  git merge-base --is-ancestor "refs/tags/$base" "refs/tags/$tag" 2>/dev/null || full "the last published release $base is not an ancestor of $tag."

  if ! changed=$(git diff --name-only --no-renames "refs/tags/$base" "refs/tags/$tag" -- 2>/dev/null); then
    full "the changes since $base could not be listed."
  fi
  [ -n "$changed" ] || full "no file differs from $base."

  if ! printf '%s\n' "$changed" | only_linux_paths; then
    full "the release changes more than the hub, the agent and the documents since $base."
  fi

  echo "linux_only=true"
  echo "note=**Tested natively on:** Linux (amd64 and arm64). Since $base, the last published release, only the hub, the agent and the documents changed, and the hub and the agent run on Linux only. The macOS and Windows archives are built and checked as always."
}

# Run only when executed, so the path rule can be sourced and tested on its own.
if [ "${BASH_SOURCE[0]}" = "$0" ]; then
  set -u
  main "$@"
fi
