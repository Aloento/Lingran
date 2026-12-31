#!/usr/bin/env bash
# Prepare the WSL2 Linux gateway test build from a tracked repository snapshot.
set -euo pipefail
ROOT=/opt/tsubasa
ARCHIVE=
MSQUIC=
while [[ $# -gt 0 ]]; do
  case "$1" in
    --root) ROOT="$2"; shift 2 ;;
    --archive) ARCHIVE="$2"; shift 2 ;;
    --msquic) MSQUIC="$2"; shift 2 ;;
    *) echo "unknown argument: $1" >&2; exit 2 ;;
  esac
done
[[ -n "$ARCHIVE" && -f "$ARCHIVE" ]] || { echo '--archive must name a readable tracked snapshot tar' >&2; exit 2; }
[[ -n "$MSQUIC" && -f "$MSQUIC" ]] || { echo '--msquic must name the staged libmsquic.so.2' >&2; exit 2; }
[[ -x /opt/dotnet/dotnet ]] || { echo 'dotnet SDK missing at /opt/dotnet/dotnet' >&2; exit 2; }
rm -rf "$ROOT"
mkdir -p "$ROOT/tmp/native-staged"
tar -C "$ROOT" -xf "$ARCHIVE"
cp "$MSQUIC" "$ROOT/tmp/native-staged/libmsquic.so.2"
cd "$ROOT"
export DOTNET_ROOT=/opt/dotnet
export PATH=/opt/dotnet:$PATH
export DOTNET_CLI_TELEMETRY_OPTOUT=1
export DOTNET_NOLOGO=1
export DOTNET_CLI_USE_MSBUILD_SERVER=0
export MSBUILDDISABLENODEREUSE=1
/opt/dotnet/dotnet build tests/TsubasaSharp.L3.Hosts.Tests/TsubasaSharp.L3.Hosts.Tests.csproj -c Release \
  -p:MsQuicNativeDll="$ROOT/tmp/native-staged/libmsquic.so.2" --nologo -v:minimal
echo "L3_WSL_LINUX_TEST_BUILD_OK root=$ROOT"
