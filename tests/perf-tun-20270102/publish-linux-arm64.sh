#!/usr/bin/env bash
# Publish Linux arm64 CLI + ServerHost (framework-dependent, .NET 11 runtime required on A1).
# Usage: bash tests/perf-tun-20270102/publish-linux-arm64.sh [output-dir]
#   (on Windows: DOTNET=C:/Users/Aloento/.dotnet/dotnet.exe in git-bash)
set -euo pipefail
DOTNET="${DOTNET:-dotnet}"
OUT="${1:-tmp/perf-tun-publish}"
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
mkdir -p "$OUT"
"$DOTNET" publish "$ROOT/src/Lingran.Cli/Lingran.Cli.csproj" -c Release -r linux-arm64 --self-contained false -o "$OUT/cli"
"$DOTNET" publish "$ROOT/src/Lingran.ServerHost/Lingran.ServerHost.csproj" -c Release -r linux-arm64 --self-contained false -o "$OUT/server"
tar -czf "$OUT/publish-linux-arm64.tar.gz" -C "$OUT" cli server
echo "upload $OUT/publish-linux-arm64.tar.gz to the A1 lab directory (D) and extract there (creates cli/ server/);"
echo "then run: sudo -n python3 perf_lab.py setup && sudo -n python3 perf_lab.py all --cells smoke,1/20,5/120"
