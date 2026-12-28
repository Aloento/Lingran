#!/usr/bin/env bash
# Optional real-process check: config-driven ServerHost H3 composition through
# the actual ServerConfig loader, Go child, quic-go client and TCP exit.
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

probe_project="../../tests/TsubasaSharp.V1.ServerHost.H3Probe/TsubasaSharp.V1.ServerHost.H3Probe.csproj"
cli_project="../../src/TsubasaSharp.V1.ServerHost/TsubasaSharp.V1.ServerHost.csproj"
printf 'building ServerHost H3 probe and CLI (%s)\n' "$CONFIGURATION" >&2
"$DOTNET_BIN" build "$probe_project" -c "$CONFIGURATION" --nologo -v:minimal >&2
"$DOTNET_BIN" build "$cli_project" -c "$CONFIGURATION" --nologo -v:minimal >&2
probe_dll="../../tests/TsubasaSharp.V1.ServerHost.H3Probe/bin/$CONFIGURATION/net11.0/TsubasaSharp.V1.ServerHost.H3Probe.dll"
cli_dll="../../src/TsubasaSharp.V1.ServerHost/bin/$CONFIGURATION/net11.0/TsubasaSharp.V1.ServerHost.dll"
for file in "$probe_dll" "$cli_dll"; do
  if [ ! -f "$file" ]; then
    printf 'built artifact not found: %s\n' "$file" >&2
    exit 1
  fi
done

host_path() {
  if command -v cygpath >/dev/null 2>&1; then cygpath -m "$1"; else printf '%s\n' "$1"; fi
}
absolute_host() {
  host_path "$(cd "$(dirname "$1")" && pwd)/$(basename "$1")"
}
export H3_SERVERHOST_PROBE_DLL="$(absolute_host "$probe_dll")"
export H3_SERVERHOST_CLI_DLL="$(absolute_host "$cli_dll")"
export H3_SERVERHOST_PROBE_EDGE="$(host_path "$edge")"
test_dotnet="${H3_DOTNET:-$DOTNET_BIN}"
case "$test_dotnet" in
  /*) test_dotnet="$(host_path "$test_dotnet")" ;;
esac
export H3_DOTNET="$test_dotnet"

printf 'running tagged config-driven ServerHost/.NET/Go integration test\n' >&2
"$GO" test -tags integration ./internal/edge -run '^TestServerHostH3ConfigRealProcessIntegration$' -count=1 -v
