#!/usr/bin/env bash
# Copies api/openapi.json and api/openapi.lock.json from the heist-go version
# pinned in go.mod. The files come from the Go module cache, verified against
# go.sum, so they are exactly what that SDK release was generated from.
#
# Usage: scripts/sync-contract.sh
set -euo pipefail

module=github.com/heist-security/heist-go
dir="$(go mod download -json "$module" | sed -n 's/^[[:space:]]*"Dir": "\(.*\)",$/\1/p')"
if [ -z "$dir" ]; then
  echo "could not download $module" >&2
  exit 1
fi

for file in api/openapi.json api/openapi.lock.json; do
  # The module cache is read-only; copy the content, not the permissions.
  cat "$dir/$file" > "$file"
done
