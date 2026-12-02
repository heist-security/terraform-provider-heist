#!/usr/bin/env bash
# Updates the heist-go SDK in go.mod to its newest published release, then
# copies that release's API contract with scripts/sync-contract.sh.
#
# Only published SDK releases (vX.Y.Z) count: CLI releases (cmd/heist/vX.Y.Z)
# and drafts are skipped. The release workflow creates a release's tag before
# publishing it, so a tag alone doesn't mean the release is done.
#
# Prints the new version (for example v0.11.0) on stdout if it changed
# go.mod, and nothing if the pinned version is already the newest. Needs gh,
# authenticated through GH_TOKEN.
#
# Usage: scripts/bump-sdk.sh
set -euo pipefail

module=github.com/heist-security/heist-go
current="$(go list -m -f '{{.Version}}' "$module")"
latest="$(gh api --paginate repos/heist-security/heist-go/releases \
  --jq '.[] | select(.draft == false and .prerelease == false) | .tag_name' |
  grep -E '^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$' |
  sort -V | tail -n 1 || true)"

if [ -z "$latest" ]; then
  echo "no published $module release found" >&2
  exit 1
fi
if [ "$(printf '%s\n%s\n' "$current" "$latest" | sort -V | tail -n 1)" = "$current" ]; then
  echo "$module $current is up to date (newest release: $latest)" >&2
  exit 0
fi

echo "updating $module from $current to $latest" >&2
go get "$module@$latest" >&2
go mod tidy >&2
"$(dirname "$0")/sync-contract.sh"
echo "$latest"
