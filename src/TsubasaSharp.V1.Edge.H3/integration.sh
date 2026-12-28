#!/usr/bin/env bash
# Optional cross-language check: real Go h3-edge client/server plus the real
# .NET H3Bridge introspection endpoint and authenticated Fabric listener.
set -eu
cd "$(dirname "$0")"

GO="${GO:-go}"
GO="$(command -v "$GO")"
DOTNET="${DOTNET:-dotnet}"
DOTNET_BIN="$(command -v "$DOTNET")"
CONFIGURATION="${DOTNET_CONFIGURATION:-Release}"

host_path() {
  if command -v cygpath >/dev/null 2>&1; then
    cygpath -m "$1"
  else
    printf '%s\n' "$1"
  fi
}

if [ -z "${H3_DOTNET_HOST:-}" ]; then
  project="../../tests/TsubasaSharp.V1.H3Bridge.IntegrationHost/TsubasaSharp.V1.H3Bridge.IntegrationHost.csproj"
  printf 'building .NET integration host (%s)\n' "$CONFIGURATION" >&2
  "$DOTNET_BIN" build "$project" -c "$CONFIGURATION" --nologo -v:minimal >&2
  host_dll="../../tests/TsubasaSharp.V1.H3Bridge.IntegrationHost/bin/$CONFIGURATION/net11.0/TsubasaSharp.V1.H3Bridge.IntegrationHost.dll"
  if [ ! -f "$host_dll" ]; then
    printf 'built integration host not found at %s\n' "$host_dll" >&2
    exit 1
  fi
  host_dll="$(cd "$(dirname "$host_dll")" && pwd)/$(basename "$host_dll")"
else
  host_dll="$H3_DOTNET_HOST"
  if [ ! -f "$host_dll" ]; then
    printf 'H3_DOTNET_HOST does not name a file: %s\n' "$host_dll" >&2
    exit 1
  fi
  host_dll="$(cd "$(dirname "$host_dll")" && pwd)/$(basename "$host_dll")"
fi

export H3_DOTNET_HOST="$(host_path "$host_dll")"
test_dotnet="${H3_DOTNET:-$DOTNET_BIN}"
case "$test_dotnet" in
  /*) test_dotnet="$(host_path "$test_dotnet")" ;;
esac
export H3_DOTNET="$test_dotnet"

printf 'running tagged Go/.NET integration test\n' >&2
"$GO" test -tags integration ./internal/edge -run '^TestDotnetHostTS1DatagramIntegration$' -count=1 -v
