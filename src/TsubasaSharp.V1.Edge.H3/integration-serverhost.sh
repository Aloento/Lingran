#!/usr/bin/env bash
# Optional real-process check: actual .NET ServerHost, its h3-edge child,
# real Auth services and the existing TS1 session runtime over loopback H3.
set -eu
cd "$(dirname "$0")"

GO="${GO:-go}"
GO="$(command -v "$GO")"
DOTNET="${DOTNET:-dotnet}"
DOTNET_BIN="$(command -v "$DOTNET")"
CONFIGURATION="${DOTNET_CONFIGURATION:-Release}"

edge="$(pwd)/bin/h3-edge"
if [ -f "$edge.exe" ]; then edge="$edge.exe"; fi
GO="$GO" ./build.sh >&2
if [ ! -f "$edge" ]; then
  printf 'built h3-edge executable not found\n' >&2
  exit 1
fi

project="../../tests/TsubasaSharp.V1.ServerHost.H3Probe/TsubasaSharp.V1.ServerHost.H3Probe.csproj"
printf 'building ServerHost H3 probe (%s)\n' "$CONFIGURATION" >&2
"$DOTNET_BIN" build "$project" -c "$CONFIGURATION" --nologo -v:minimal >&2
dll="../../tests/TsubasaSharp.V1.ServerHost.H3Probe/bin/$CONFIGURATION/net11.0/TsubasaSharp.V1.ServerHost.H3Probe.dll"
if [ ! -f "$dll" ]; then
  printf 'built ServerHost probe not found at %s\n' "$dll" >&2
  exit 1
fi

host_path() {
  if command -v cygpath >/dev/null 2>&1; then cygpath -m "$1"; else printf '%s\n' "$1"; fi
}
dll_abs="$(cd "$(dirname "$dll")" && pwd)/$(basename "$dll")"
export H3_SERVERHOST_PROBE_DLL="$(host_path "$dll_abs")"
export H3_SERVERHOST_PROBE_EDGE="$(host_path "$edge")"
test_dotnet="${H3_DOTNET:-$DOTNET_BIN}"
case "$test_dotnet" in
  /*) test_dotnet="$(host_path "$test_dotnet")" ;;
esac
export H3_DOTNET="$test_dotnet"

printf 'running tagged ServerHost/.NET/Go integration test\n' >&2
"$GO" test -tags integration ./internal/edge -run '^TestServerHostH3RealProcessIntegration$' -count=1 -v
