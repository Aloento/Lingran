#!/usr/bin/env bash
# Real-kernel root gate for the Linux L3 gateway backend. Creates a fresh two-namespace veth topology and runs
# LinuxGatewayIntegrationTests inside it. It refuses to reuse/delete pre-existing namespaces. Run as root on Linux:
#   DOTNET=/home/ubuntu/.dotnet-l3/dotnet bash scripts/v1/l3-linux-netns-test.sh
set -euo pipefail
if [[ "$(id -u)" != 0 ]]; then echo "l3-linux-netns-test.sh must run as root" >&2; exit 2; fi
for tool in ip nft python3; do
  if ! command -v "$tool" >/dev/null 2>&1; then echo "missing required tool: $tool" >&2; exit 2; fi
done
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
DOTNET="${DOTNET:-dotnet}"
PROJECT="$ROOT/tests/TsubasaSharp.L3.Hosts.Tests/TsubasaSharp.L3.Hosts.Tests.csproj"
GW_NS=tsl3gw
PEER_NS=tsl3peer
if ip netns list | awk '{print $1}' | grep -qx "$GW_NS" || ip netns list | awk '{print $1}' | grep -qx "$PEER_NS"; then
  echo "refusing to run: namespace $GW_NS or $PEER_NS already exists" >&2; exit 2
fi
cleanup() {
  set +e
  ip netns del "$GW_NS" >/dev/null 2>&1
  ip netns del "$PEER_NS" >/dev/null 2>&1
}
trap cleanup EXIT
if [[ "${TSUBASHARP_L3_SKIP_BUILD:-0}" != "1" ]]; then
  "$DOTNET" build "$PROJECT" -c Release --nologo
fi
if [[ ! -f "$ROOT/tests/TsubasaSharp.L3.Hosts.Tests/bin/Release/net11.0/TsubasaSharp.L3.Hosts.Tests.dll" ]]; then
  echo "test assembly is not built; run without TSUBASHARP_L3_SKIP_BUILD=1" >&2; exit 2
fi
modprobe nf_conntrack >/dev/null 2>&1 || true
modprobe nf_nat >/dev/null 2>&1 || true
ip netns add "$PEER_NS"
ip netns add "$GW_NS"
ip link add veth-gw type veth peer name veth-peer
ip link set veth-gw netns "$GW_NS"
ip link set veth-peer netns "$PEER_NS"
ip netns exec "$GW_NS" ip link set lo up
# A new namespace may inherit forwarding=1 from the host; pin the clean baseline the gate asserts it restores.
ip netns exec "$GW_NS" sysctl -qw net.ipv4.ip_forward=0
ip netns exec "$GW_NS" sysctl -qw net.ipv6.conf.all.forwarding=0
ip netns exec "$GW_NS" ip link set veth-gw up
ip netns exec "$PEER_NS" ip link set lo up
ip netns exec "$PEER_NS" ip link set veth-peer up
ip netns exec "$GW_NS" ip addr add 198.51.100.1/24 dev veth-gw
ip netns exec "$GW_NS" ip -6 addr add fd00:200::1/64 dev veth-gw nodad
ip netns exec "$GW_NS" ip route add default via 198.51.100.2
ip netns exec "$GW_NS" ip -6 route add default via fd00:200::2
ip netns exec "$PEER_NS" ip addr add 198.51.100.2/24 dev veth-peer
ip netns exec "$PEER_NS" ip -6 addr add fd00:200::2/64 dev veth-peer nodad
# Destinations that peer loopback answers for; NAT is proven because peer has no route back to the client pool.
ip netns exec "$PEER_NS" ip addr add 8.8.8.8/32 dev lo
ip netns exec "$PEER_NS" ip addr add 1.1.1.1/32 dev lo
ip netns exec "$PEER_NS" ip addr add 10.0.0.1/32 dev lo
ip netns exec "$PEER_NS" ip addr add 169.254.169.254/32 dev lo
ip netns exec "$PEER_NS" ip -6 addr add 2606:4700:4700::1111/128 dev lo nodad
ip netns exec "$PEER_NS" ip -6 addr add fc00::1/128 dev lo nodad
ip netns exec "$PEER_NS" sysctl -qw net.ipv4.ip_forward=0 || true
ip netns exec "$PEER_NS" sysctl -qw net.ipv6.conf.all.forwarding=0 || true
cd "$ROOT"
ip netns exec "$GW_NS" env \
  TSUBASHARP_L3_LINUX_GATEWAY_TEST=1 \
  TSUBASHARP_L3_GATEWAY_TEST_INSIDE=1 \
  TSUBASHARP_L3_GATEWAY_TEST_EGRESS=veth-gw \
  TSUBASHARP_L3_GATEWAY_TEST_PEER="$PEER_NS" \
  "$DOTNET" test "$PROJECT" -c Release --no-build --no-restore \
  --filter "FullyQualifiedName~LinuxGatewayIntegrationTests" --logger "console;verbosity=normal"
