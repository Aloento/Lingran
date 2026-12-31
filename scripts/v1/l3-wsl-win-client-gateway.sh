#!/usr/bin/env bash
# privacy-scan: allow-file ip.public reason="Linux E2E target-namespace fixture addresses reused from scripts/v1/l3-linux-e2e-test.sh; isolated test namespaces, never public hosts"
# Second-stack gateway for the Windows L3 host end-to-end gate, executed inside WSL2 as root.
# It runs the existing Linux gateway role (real TUN + netns + nftables NAT44/NAT66 + L3QuicServer)
# and the existing Linux target helper. The Windows client (on the host) reaches the QUIC listener
# by moving the WSL eth0 into the gateway namespace, so no lease address of the Windows client Wintun
# is local to the Linux server stack. Only the WSL2 kernel is used as the server/peer stack; this does
# not prove the Windows WinDivert/Wintun server gateway in the same topology (see Stage B packet gates).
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
[[ "$(id -u)" == 0 ]] || { echo 'wsl gateway script must run as root' >&2; exit 2; }
mkdir -p "$STATE_DIR"

DOTNET=/opt/dotnet/dotnet
PROJECT="$ROOT/tests/TsubasaSharp.L3.Hosts.Tests/TsubasaSharp.L3.Hosts.Tests.csproj"
GW_NS=tsl3e2egw
TARGET_NS=tsl3e2etarget
TARGET_PID=""
GW_PID=""

cleanup() {
  set +e
  [[ -n "$GW_PID" ]] && kill "$GW_PID" 2>/dev/null
  [[ -n "$TARGET_PID" ]] && kill "$TARGET_PID" 2>/dev/null
  [[ -n "$GW_PID" ]] && wait "$GW_PID" 2>/dev/null
  [[ -n "$TARGET_PID" ]] && wait "$TARGET_PID" 2>/dev/null
  ip netns del "$TARGET_NS" >/dev/null 2>&1 || true
  ip netns del "$GW_NS" >/dev/null 2>&1 || true
  ip link del e2e-egress >/dev/null 2>&1 || true
  ip link del e2e-target >/dev/null 2>&1 || true
}
trap cleanup EXIT

for ns in "$GW_NS" "$TARGET_NS"; do
  if ip netns list 2>/dev/null | awk '{print $1}' | grep -qx "$ns"; then echo "namespace $ns already exists; refusing" >&2; exit 2; fi
done
for link in e2e-egress e2e-target; do
  if ip link show "$link" >/dev/null 2>&1; then echo "link $link already exists; refusing" >&2; exit 2; fi
done
[[ -x "$DOTNET" ]] || { echo "dotnet missing at $DOTNET" >&2; exit 2; }
[[ -f "$MSQUIC" ]] || { echo "staged libmsquic missing at $MSQUIC" >&2; exit 2; }

IP_PATH="$(readlink -f "$(command -v ip)")"
NFT_PATH="$(readlink -f "$(command -v nft)")"
WSL_CIDR="$(ip -4 -o addr show dev eth0 | awk '{print $4}' | head -n 1)"
WSL_IP="${WSL_CIDR%%/*}"
[[ -n "$WSL_IP" ]] || { echo 'could not read WSL eth0 IPv4 address' >&2; exit 1; }
echo "$WSL_IP" > "$STATE_DIR/wsl-ip.txt"
echo "L3_WSL_GATEWAY_START wsl_ip=$WSL_IP families=$FAMILIES state=$STATE_DIR"

modprobe nf_conntrack >/dev/null 2>&1 || true
modprobe nf_nat >/dev/null 2>&1 || true
for ns in "$GW_NS" "$TARGET_NS"; do
  ip netns add "$ns"
  ip -n "$ns" link set lo up
  ip netns exec "$ns" sysctl -qw net.ipv6.conf.all.disable_ipv6=0
  ip netns exec "$ns" sysctl -qw net.ipv6.conf.default.disable_ipv6=0
done

ip link add e2e-egress type veth peer name e2e-target
ip link set e2e-egress netns "$GW_NS"
ip link set e2e-target netns "$TARGET_NS"
ip -n "$GW_NS" addr add 203.0.113.1/24 dev e2e-egress
ip -n "$GW_NS" -6 addr add fd00:300::1/64 dev e2e-egress nodad
ip -n "$GW_NS" link set e2e-egress up
ip -n "$GW_NS" route add default via 203.0.113.2 dev e2e-egress
ip -n "$GW_NS" -6 route add default via fd00:300::2 dev e2e-egress
ip netns exec "$GW_NS" sysctl -qw net.ipv4.ip_forward=0
ip netns exec "$GW_NS" sysctl -qw net.ipv6.conf.all.forwarding=0

ip -n "$TARGET_NS" addr add 203.0.113.2/24 dev e2e-target
ip -n "$TARGET_NS" -6 addr add fd00:300::2/64 dev e2e-target nodad
ip -n "$TARGET_NS" link set e2e-target up
ip -n "$TARGET_NS" route add default via 203.0.113.1 dev e2e-target
ip -n "$TARGET_NS" -6 route add default via fd00:300::1 dev e2e-target
ip -n "$TARGET_NS" addr add 8.8.8.8/32 dev lo
ip -n "$TARGET_NS" addr add 1.1.1.1/32 dev lo
ip -n "$TARGET_NS" -6 addr add 2606:4700:4700::1111/128 dev lo nodad
ip -n "$TARGET_NS" -6 addr add 2606:4700:4700::1112/128 dev lo nodad
ip netns exec "$TARGET_NS" sysctl -qw net.ipv4.ip_forward=0 || true
ip netns exec "$TARGET_NS" sysctl -qw net.ipv6.conf.all.forwarding=0 || true

# Move the WSL vNIC into the gateway namespace. Linux flushes addresses on namespace move, so restore
# the original WSL IPv4 CIDR in the new namespace. The Windows host reaches the QUIC listener on the
# same WSL IPv4 address; the Linux gateway preflight still sees the default route via e2e-egress.
ip link set eth0 netns "$GW_NS"
ip -n "$GW_NS" -4 addr replace "$WSL_CIDR" dev eth0
ip -n "$GW_NS" link set eth0 up
ip -n "$GW_NS" -4 addr show dev eth0 | tee "$STATE_DIR/eth0-in-gateway.txt"
if ! ip -n "$GW_NS" -4 addr show dev eth0 | grep -q "$WSL_IP/"; then echo "restored eth0 address $WSL_CIDR missing in gateway namespace" >&2; exit 1; fi

rm -f "$STATE_DIR/target-ready.json" "$STATE_DIR/target.jsonl" "$STATE_DIR/ready.json" "$STATE_DIR/gateway-failure.txt" "$STATE_DIR/client-failure.txt"
ip netns exec "$TARGET_NS" env -u LD_PRELOAD python3 "$ROOT/scripts/v1/l3-linux-e2e-target.py" \
  --log "$STATE_DIR/target.jsonl" --ready "$STATE_DIR/target-ready.json" > "$STATE_DIR/target.out" 2>&1 &
TARGET_PID=$!
for ((i = 0; i < 150; i++)); do
  [[ -f "$STATE_DIR/target-ready.json" ]] && break
  kill -0 "$TARGET_PID" 2>/dev/null || break
  sleep 0.1
done
if [[ ! -f "$STATE_DIR/target-ready.json" ]]; then
  echo 'target helper did not become ready' >&2
  cat "$STATE_DIR/target.out" >&2 || true
  exit 1
fi

cd "$ROOT"
ip netns exec "$GW_NS" env -u LD_PRELOAD \
  TSUBASHARP_L3_E2E_TEST=1 \
  TSUBASHARP_L3_E2E_ROLE=gateway \
  TSUBASHARP_L3_E2E_FAMILIES="$FAMILIES" \
  TSUBASHARP_L3_E2E_STATE_DIR="$STATE_DIR" \
  TSUBASHARP_L3_E2E_IP="$IP_PATH" \
  TSUBASHARP_L3_E2E_NFT="$NFT_PATH" \
  DOTNET_ROOT=/opt/dotnet \
  DOTNET_CLI_TELEMETRY_OPTOUT=1 \
  DOTNET_NOLOGO=1 \
  DOTNET_CLI_USE_MSBUILD_SERVER=0 \
  MSBUILDDISABLENODEREUSE=1 \
  "$DOTNET" test "$PROJECT" -c Release --no-build --no-restore \
  --filter "FullyQualifiedName~L3LinuxEndToEndIntegrationTests.GatewayRole" \
  --logger "console;verbosity=normal" \
  -p:MsQuicNativeDll="$MSQUIC" > "$STATE_DIR/gateway-test.log" 2>&1 &
GW_PID=$!
set +e
wait "$GW_PID"
RC=$?
set -e
GW_PID=""
echo "L3_WSL_GATEWAY_EXIT rc=$RC"
if [[ "$RC" != 0 ]]; then
  echo '--- gateway-test.log (tail) ---' >&2
  tail -n 160 "$STATE_DIR/gateway-test.log" >&2 || true
  echo '--- target.jsonl (tail) ---' >&2
  tail -n 40 "$STATE_DIR/target.jsonl" >&2 || true
  echo '--- target icmp stats ---' >&2
  ip netns exec "$TARGET_NS" cat /proc/net/snmp 2>/dev/null | grep -E '^(Icmp|Udp):' >&2 || true
  echo '--- gateway nft ruleset (tail) ---' >&2
  ip netns exec "$GW_NS" nft list ruleset 2>/dev/null | tail -n 120 >&2 || true
fi
exit "$RC"
