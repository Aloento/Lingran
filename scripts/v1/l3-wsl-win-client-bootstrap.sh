#!/usr/bin/env bash
# privacy-scan: allow-file domain.url reason="Official .NET SDK installer URL for the WSL2 Linux test build; not a deployment endpoint"
# Bootstrap the WSL2 Ubuntu-24.04 environment for the Windows-client to Linux-gateway gate.
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive
echo "WSL_BOOTSTRAP kernel=$(uname -r)"
if ! command -v nft >/dev/null 2>&1 || ! command -v ip >/dev/null 2>&1 || [[ ! -e /dev/net/tun ]]; then
  apt-get update -qq >/tmp/l3-apt.log 2>&1
  apt-get install -y -qq nftables iproute2 python3 curl ca-certificates libssl3t64 libnuma1 kmod >>/tmp/l3-apt.log 2>&1 || { tail -40 /tmp/l3-apt.log >&2; exit 1; }
fi
if [[ ! -x /opt/dotnet/dotnet ]]; then
  curl -fsSL https://dot.net/v1/dotnet-install.sh -o /tmp/dotnet-install.sh
  bash /tmp/dotnet-install.sh --version 11.0.101 --install-dir /opt/dotnet --no-path >/tmp/dotnet-install.log 2>&1 || { tail -40 /tmp/dotnet-install.log >&2; exit 1; }
fi
/opt/dotnet/dotnet --version
echo "WSL_BOOTSTRAP_OK nft=$(command -v nft) ip=$(command -v ip)"
