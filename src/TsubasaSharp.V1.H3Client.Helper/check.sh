#!/usr/bin/env bash
# Local verification for the h3-client Go helper module: formatting, vet, tests.
set -eu
cd "$(dirname "$0")"

GO="${GO:-go}"
GO="$(command -v "$GO")"
GOFMT="${GOFMT:-gofmt}"
GOFMT="$(command -v "$GOFMT")"

unformatted="$("$GOFMT" -l .)"
if [ -n "$unformatted" ]; then
  printf 'gofmt required for:\n%s\n' "$unformatted" >&2
  exit 1
fi
printf 'gofmt: clean\n'
"$GO" vet ./...
printf 'go vet: ok\n'
"$GO" test ./... -count=1
printf 'go test: ok\n'
