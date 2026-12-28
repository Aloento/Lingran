#!/usr/bin/env bash
# Build the h3-edge sidecar. Dependencies come from go.mod/go.sum; no files
# outside this module are modified except the Go build cache.
set -eu
cd "$(dirname "$0")"

GO="${GO:-go}"
GO="$(command -v "$GO")"
out="bin/h3-edge"
if [ "$("$GO" env GOOS)" = "windows" ]; then
  out="$out.exe"
fi
mkdir -p bin
CGO_ENABLED=0 "$GO" build -trimpath -buildvcs=false -o "$out" ./cmd/h3-edge
printf 'built %s\n' "$out"
