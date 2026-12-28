#!/usr/bin/env bash
# Optional cross-language check: the real Go h3-client helper + real Go h3-edge +
# the real .NET H3Bridge host and TS1 runtime on synthetic loopback certificates.
set -eu
cd "$(dirname "$0")"

module_dir="$(pwd)"
root="$(cd ../.. && pwd)"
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

printf 'building HTTP/3 client helper (%s)\n' "$CONFIGURATION" >&2
GO="$GO" bash "$module_dir/build.sh" >&2
helper="$module_dir/bin/h3-client"
if [ "$("$GO" env GOOS)" = "windows" ]; then
  helper="$helper.exe"
fi
if [ ! -f "$helper" ]; then
  printf 'built helper not found at %s\n' "$helper" >&2
  exit 1
fi

printf 'building Go h3-edge\n' >&2
GO="$GO" bash "$root/src/TsubasaSharp.V1.Edge.H3/build.sh" >&2
edge="$root/src/TsubasaSharp.V1.Edge.H3/bin/h3-edge"
if [ "$("$GO" env GOOS)" = "windows" ]; then
  edge="$edge.exe"
fi
if [ ! -f "$edge" ]; then
  printf 'built edge not found at %s\n' "$edge" >&2
  exit 1
fi

printf 'building .NET H3Bridge integration host (%s)\n' "$CONFIGURATION" >&2
"$DOTNET_BIN" build "$root/tests/TsubasaSharp.V1.H3Bridge.IntegrationHost/TsubasaSharp.V1.H3Bridge.IntegrationHost.csproj" -c "$CONFIGURATION" --nologo -v:minimal >&2
host="$root/tests/TsubasaSharp.V1.H3Bridge.IntegrationHost/bin/$CONFIGURATION/net11.0/TsubasaSharp.V1.H3Bridge.IntegrationHost.dll"
if [ ! -f "$host" ]; then
  printf 'built integration host not found at %s\n' "$host" >&2
  exit 1
fi

export TSUBASA_H3_CLIENT_INTEGRATION=1
export TSUBASA_H3_CLIENT_HELPER="$(host_path "$helper")"
export TSUBASA_H3_CLIENT_EDGE="$(host_path "$edge")"
export TSUBASA_H3_CLIENT_HOST="$(host_path "$host")"
export TSUBASA_H3_CLIENT_DOTNET="$(host_path "$DOTNET_BIN")"

printf 'running real loopback HTTP/3 client integration tests\n' >&2
"$DOTNET_BIN" test "$root/tests/TsubasaSharp.V1.H3Client.Tests/TsubasaSharp.V1.H3Client.Tests.csproj" -c "$CONFIGURATION" --nologo -v:minimal
