#!/usr/bin/env bash
# Real end-to-end Linux L3 gate: real client TUN + L3TunHost -> MsQuic QUIC-L3/1 -> L3QuicServer/L3GatewayHost
# -> Linux kernel gateway (TUN + routing/nftables NAT44/NAT66 + conntrack) -> real target TCP/UDP/ICMP sockets.
#
# Must run as root on Linux with /dev/net/tun, iproute2, nftables, python3, kernel nf_conntrack/nf_nat, IPv4+IPv6,
# and a built TsubasaSharp.L3.Hosts.Tests assembly plus a staged MsQuic 2.6.5 OpenSSL library (for the QUIC host).
# Fresh network namespaces tsl3e2ecli, tsl3e2egw, tsl3e2etarget and veth names are required; existing names are refused.
#
# Build with:      TSUBASHARP_L3_E2E_MSQUIC_DLL=/path/to/libmsquic.so.2 bash scripts/v1/l3-linux-e2e-test.sh
# Already built:   TSUBASHARP_L3_E2E_SKIP_BUILD=1 TSUBASHARP_L3_E2E_MSQUIC_DLL=/path/to/libmsquic.so.2 bash ...
# On a host whose IPv6 egress hangs, prebuild under the IPv4 shim with TSUBASHARP_L3_E2E_SKIP_BUILD=1 afterwards.
# The target helper and both dotnet test roles explicitly drop LD_PRELOAD, because nft inherits it and fails
# IPv6 literal parsing when a resolver shim is active; the build step itself keeps the caller environment.
set -euo pipefail
if [[ "$(id -u)" != 0 ]]; then echo "l3-linux-e2e-test.sh must run as root" >&2; exit 2; fi
for tool in ip nft python3 sysctl; do
  if ! command -v "$tool" >/dev/null 2>&1; then echo "missing required tool: $tool" >&2; exit 2; fi
done
# New namespaces may inherit forwarding=1 from the host; pin the clean baseline the gate asserts it restores.
umask 077
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
DOTNET="${DOTNET:-dotnet}"
PROJECT="$ROOT/tests/TsubasaSharp.L3.Hosts.Tests/TsubasaSharp.L3.Hosts.Tests.csproj"
CLI_NS=tsl3e2ecli
GW_NS=tsl3e2egw
TARGET_NS=tsl3e2etarget
IP_PATH="${TSUBASHARP_L3_E2E_IP:-$(readlink -f "$(command -v ip)")}"
NFT_PATH="${TSUBASHARP_L3_E2E_NFT:-$(readlink -f "$(command -v nft)")}"
KEEP_STATE="${TSUBASHARP_L3_E2E_KEEP:-0}"
for ns in "$CLI_NS" "$GW_NS" "$TARGET_NS"; do
  if ip netns list | awk '{print $1}' | grep -qx "$ns"; then
    echo "refusing to run: namespace $ns already exists" >&2; exit 2
  fi
done
for link in e2e-cli e2e-gw e2e-egress e2e-target; do
  if ip link show dev "$link" >/dev/null 2>&1; then
    echo "refusing to run: link $link already exists in the root namespace" >&2; exit 2
  fi
done

STATE_DIR="$(mktemp -d /tmp/tsl3-e2e.XXXXXX)"
chmod 700 "$STATE_DIR"
RESULT=1
TARGET_PID=""
GW_PID=""
CLI_PID=""
cleanup() {
  set +e
  for pid in "$CLI_PID" "$GW_PID" "$TARGET_PID"; do
    if [[ -n "$pid" ]] && kill -0 "$pid" 2>/dev/null; then kill "$pid" 2>/dev/null; fi
  done
  for pid in "$CLI_PID" "$GW_PID" "$TARGET_PID"; do
    if [[ -n "$pid" ]]; then wait "$pid" 2>/dev/null; fi
  done
  for ns in "$CLI_NS" "$GW_NS" "$TARGET_NS"; do ip netns del "$ns" >/dev/null 2>&1; done
  for link in e2e-cli e2e-gw e2e-egress e2e-target; do ip link del "$link" >/dev/null 2>&1; done
  if [[ "$RESULT" == 0 && "$KEEP_STATE" != 1 ]]; then
    rm -rf "$STATE_DIR"
  else
    echo "L3 Linux E2E state retained at $STATE_DIR" >&2
  fi
}
trap cleanup EXIT

TEST_PROPS=()
if [[ -n "${TSUBASHARP_L3_E2E_MSQUIC_DLL:-}" ]]; then
  TEST_PROPS+=("-p:MsQuicNativeDll=$TSUBASHARP_L3_E2E_MSQUIC_DLL")
fi
if [[ "${TSUBASHARP_L3_E2E_SKIP_BUILD:-0}" != "1" ]]; then
  "$DOTNET" build "$PROJECT" -c Release --nologo "${TEST_PROPS[@]}"
fi
if ! find "$ROOT/tests/TsubasaSharp.L3.Hosts.Tests/bin/Release" -type f -name TsubasaSharp.L3.Hosts.Tests.dll -print -quit 2>/dev/null | grep -q .; then
  echo "test assembly is not built; run without TSUBASHARP_L3_E2E_SKIP_BUILD=1" >&2; exit 2
fi

modprobe nf_conntrack >/dev/null 2>&1 || true
modprobe nf_nat >/dev/null 2>&1 || true
for ns in "$CLI_NS" "$GW_NS" "$TARGET_NS"; do
  ip netns add "$ns"
  ip -n "$ns" link set lo up
  ip netns exec "$ns" sysctl -qw net.ipv6.conf.all.disable_ipv6=0
  ip netns exec "$ns" sysctl -qw net.ipv6.conf.default.disable_ipv6=0
done

# Underlay veth: client <-> gateway. Egress veth: gateway <-> target.
ip link add e2e-cli type veth peer name e2e-gw
ip link set e2e-cli netns "$CLI_NS"
ip link set e2e-gw netns "$GW_NS"
ip link add e2e-egress type veth peer name e2e-target
ip link set e2e-egress netns "$GW_NS"
ip link set e2e-target netns "$TARGET_NS"

# Client namespace: only the underlay on-link; all public traffic must enter the client capture table.
ip -n "$CLI_NS" addr add 198.51.100.2/24 dev e2e-cli
ip -n "$CLI_NS" link set e2e-cli up

# Gateway namespace: underlay + egress with IPv4/IPv6 addresses and default routes; forwarding starts at zero.
ip -n "$GW_NS" addr add 198.51.100.1/24 dev e2e-gw
ip -n "$GW_NS" link set e2e-gw up
ip -n "$GW_NS" addr add 203.0.113.1/24 dev e2e-egress
ip -n "$GW_NS" -6 addr add fd00:300::1/64 dev e2e-egress nodad
ip -n "$GW_NS" link set e2e-egress up
ip -n "$GW_NS" route add default via 203.0.113.2 dev e2e-egress
ip -n "$GW_NS" -6 route add default via fd00:300::2 dev e2e-egress
ip netns exec "$GW_NS" sysctl -qw net.ipv4.ip_forward=0
ip netns exec "$GW_NS" sysctl -qw net.ipv6.conf.all.forwarding=0

# Target namespace: underlay/egress addresses, allowed and denied virtual destinations on loopback.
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

rm -f "$STATE_DIR/target-ready.json" "$STATE_DIR/target.jsonl" "$STATE_DIR/ready.json"
ip netns exec "$TARGET_NS" env -u LD_PRELOAD python3 "$ROOT/scripts/v1/l3-linux-e2e-target.py" \
  --log "$STATE_DIR/target.jsonl" --ready "$STATE_DIR/target-ready.json" > "$STATE_DIR/target.out" 2>&1 &
TARGET_PID=$!
for ((i = 0; i < 150; i++)); do
  [[ -f "$STATE_DIR/target-ready.json" ]] && break
  kill -0 "$TARGET_PID" 2>/dev/null || break
  sleep 0.1
done
if [[ ! -f "$STATE_DIR/target-ready.json" ]]; then
  echo "target helper did not become ready" >&2
  cat "$STATE_DIR/target.out" >&2 || true
  exit 1
fi

dump_logs() {
  set +e
  echo "--- gateway-test.log (tail) ---"; tail -n 120 "$STATE_DIR/gateway-test.log" 2>/dev/null
  echo "--- client-test.log (tail) ---"; tail -n 120 "$STATE_DIR/client-test.log" 2>/dev/null
  echo "--- target.out (tail) ---"; tail -n 60 "$STATE_DIR/target.out" 2>/dev/null
  echo "--- client-failure.txt ---"; head -c 4000 "$STATE_DIR/client-failure.txt" 2>/dev/null; echo
  echo "--- gateway-failure.txt ---"; head -c 4000 "$STATE_DIR/gateway-failure.txt" 2>/dev/null; echo
}

ip netns exec "$GW_NS" env -u LD_PRELOAD \
  TSUBASHARP_L3_E2E_TEST=1 \
  TSUBASHARP_L3_E2E_ROLE=gateway \
  TSUBASHARP_L3_E2E_STATE_DIR="$STATE_DIR" \
  TSUBASHARP_L3_E2E_IP="$IP_PATH" \
  TSUBASHARP_L3_E2E_NFT="$NFT_PATH" \
  DOTNET_CLI_TELEMETRY_OPTOUT=1 \
  DOTNET_NOLOGO=1 \
  DOTNET_CLI_USE_MSBUILD_SERVER=0 \
  MSBUILDDISABLENODEREUSE=1 \
  "$DOTNET" test "$PROJECT" -c Release --no-build --no-restore \
  --filter "FullyQualifiedName~L3LinuxEndToEndIntegrationTests.GatewayRole" \
  --logger "console;verbosity=normal" "${TEST_PROPS[@]}" > "$STATE_DIR/gateway-test.log" 2>&1 &
GW_PID=$!

READY=0
for ((i = 0; i < 900; i++)); do
  if [[ -f "$STATE_DIR/ready.json" ]]; then READY=1; break; fi
  if [[ -f "$STATE_DIR/gateway-failure.txt" ]]; then break; fi
  if ! kill -0 "$GW_PID" 2>/dev/null; then break; fi
  sleep 0.1
done
if [[ "$READY" != 1 ]]; then
  echo "gateway role did not publish readiness" >&2
  wait "$GW_PID" || true
  dump_logs >&2
  exit 1
fi

ip netns exec "$CLI_NS" env -u LD_PRELOAD \
  TSUBASHARP_L3_E2E_TEST=1 \
  TSUBASHARP_L3_E2E_ROLE=client \
  TSUBASHARP_L3_E2E_STATE_DIR="$STATE_DIR" \
  TSUBASHARP_L3_E2E_IP="$IP_PATH" \
  TSUBASHARP_L3_E2E_NFT="$NFT_PATH" \
  DOTNET_CLI_TELEMETRY_OPTOUT=1 \
  DOTNET_NOLOGO=1 \
  DOTNET_CLI_USE_MSBUILD_SERVER=0 \
  MSBUILDDISABLENODEREUSE=1 \
  "$DOTNET" test "$PROJECT" -c Release --no-build --no-restore \
  --filter "FullyQualifiedName~L3LinuxEndToEndIntegrationTests.ClientRole" \
  --logger "console;verbosity=normal" "${TEST_PROPS[@]}" > "$STATE_DIR/client-test.log" 2>&1 &
CLI_PID=$!

set +e
wait "$GW_PID"; GW_RC=$?
wait "$CLI_PID"; CLI_RC=$?
set -e
if [[ "$GW_RC" != 0 || "$CLI_RC" != 0 ]]; then
  echo "L3 Linux E2E gate failed: gateway rc=$GW_RC client rc=$CLI_RC" >&2
  dump_logs >&2
  exit 1
fi
echo "L3 Linux E2E gate passed: real client TUN/QUIC session -> gateway TUN/NAT/allowlist -> target TCP/UDP/ICMP, cleanup and blackhole verified."
RESULT=0
