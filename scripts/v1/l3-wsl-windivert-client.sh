#!/usr/bin/env bash
# privacy-scan: allow-file ip.public reason="Linux client E2E fixture addresses live in the test code; no hosts configured here"
# Windows WinDivert server gateway end-to-end gate: real Linux client role executed inside WSL2 as root.
# It runs the production Linux L3TunHost + /dev/net/tun + Linux client platform and connects QUIC to the Windows
# host's real L3QuicServer + L3WindowsWinDivertGatewayBackend. Unlike the gateway-side script, this keeps WSL's
# default namespace (no netns move): the Windows host reaches the WSL QUIC peer by its normal vEthernet address.
set -euo pipefail

ROOT=/opt/tsubasa
STATE_DIR=
FAMILIES=all
MSQUIC=/opt/tsubasa/tmp/native-staged/libmsquic.so.2
while [[ $# -gt 0 ]]; do
  case "$1" in
    --root) ROOT="$2"; shift 2 ;;
    --state) STATE_DIR="$2"; shift 2 ;;
    --families) FAMILIES="$2"; shift 2 ;;
    --msquic) MSQUIC="$2"; shift 2 ;;
    *) echo "unknown argument: $1" >&2; exit 2 ;;
  esac
done
[[ -n "$STATE_DIR" ]] || { echo '--state is required' >&2; exit 2; }
[[ "$(id -u)" == 0 ]] || { echo 'wsl client script must run as root' >&2; exit 2; }
mkdir -p "$STATE_DIR"
DOTNET=/opt/dotnet/dotnet
PROJECT="$ROOT/tests/TsubasaSharp.L3.Hosts.Tests/TsubasaSharp.L3.Hosts.Tests.csproj"
[[ -x "$DOTNET" ]] || { echo "dotnet missing at $DOTNET" >&2; exit 2; }
[[ -f "$MSQUIC" ]] || { echo "staged libmsquic missing at $MSQUIC" >&2; exit 2; }
echo "L3_WSL_WINDIVERT_CLIENT_START families=$FAMILIES state=$STATE_DIR underlay=$(ip -4 route show default | head -n 1)"
cd "$ROOT"
set +e
env -u LD_PRELOAD \
  TSUBASHARP_L3_E2E_TEST=1 \
  TSUBASHARP_L3_E2E_ROLE=windows-gateway-client \
  TSUBASHARP_L3_E2E_FAMILIES="$FAMILIES" \
  TSUBASHARP_L3_E2E_STATE_DIR="$STATE_DIR" \
  DOTNET_ROOT=/opt/dotnet \
  DOTNET_CLI_TELEMETRY_OPTOUT=1 \
  DOTNET_NOLOGO=1 \
  DOTNET_CLI_USE_MSBUILD_SERVER=0 \
  MSBUILDDISABLENODEREUSE=1 \
  "$DOTNET" test "$PROJECT" -c Release --no-build --no-restore \
  --filter "FullyQualifiedName~WindowsGatewayClientRole" \
  --logger "console;verbosity=detailed" \
  -p:MsQuicNativeDll="$MSQUIC" > "$STATE_DIR/client-test.log" 2>&1
RC=$?
set -e
echo "L3_WSL_WINDIVERT_CLIENT_EXIT rc=$RC"
if [[ "$RC" != 0 ]]; then
  echo '--- client-test.log (tail) ---' >&2
  tail -n 160 "$STATE_DIR/client-test.log" >&2 || true
  echo '--- client-failure.txt (tail) ---' >&2
  tail -n 80 "$STATE_DIR/client-failure.txt" >&2 || true
  echo '--- ip rules (tail) ---' >&2
  ip -4 rule show >&2 || true
  echo '--- ip routes table 51830 ---' >&2
  ip -4 route show table 51830 >&2 || true
fi
exit "$RC"
