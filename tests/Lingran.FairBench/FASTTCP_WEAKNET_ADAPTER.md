# FastTCP synthetic weaknet adapter (FairBench)

`Lingran.FairBench fasttcp-weaknet` runs or normalizes the `Lingran.FastTcp.Experiment weaknet-fasttcp` arm into one explicit FairBench-shaped schema (schema `lingran.fairbench.fasttcp-weaknet.v1`). It preserves the original record under `raw` and keeps the boundary fields mandatory.

## Boundary (do not weaken)

- This is a **single-process synthetic link shim**: user-space serialization, half-RTT propagation delay, seeded random loss, queue limit, plus the in-process FastTCP appearance/TLS/TunnelCore/TcpExit stack. It performs **no raw packet I/O, no TUN/WinDivert, no WAN, no SOCKS5 proxy** path.
- It is directional evidence only. It must never be cited as a WAN, raw-packet, or hard-gate result, and it is not a FairBench SOCKS5 proxy runner (the separate `run --arm proxy --runner ...` path remains the real constrained-path runner).
- The synthetic runner is launched as a black box; its raw JSON has `valid/exactBytes/sha256Match` computed from the deterministic 64 KiB chunk stream over the real TLS1.3/TS1Q/TunnelCore stack.

## Commands

```powershell
# Normalize existing raw JSONL (no process run)
dotnet tests/Lingran.FairBench/bin/Release/net11.0/Lingran.FairBench.dll fasttcp-weaknet `
  --input <raw-jsonl> --json <normalized.json> --raw-json <raw-copy.jsonl>

# Execute one or more cells through the external weaknet runner
dotnet tests/Lingran.FairBench/bin/Release/net11.0/Lingran.FairBench.dll fasttcp-weaknet `
  --runner tests/Lingran.FastTcp.Experiment/bin/Release/net11.0/Lingran.FastTcp.Experiment.dll `
  --cells "1/20;1/120;5/20;5/120" `
  --bytes-mib 16 --warmup-mib 4 --queue-kib 1024 --seed 7 `
  --json <normalized.json> --raw-json <raw.jsonl>
```

`--runner` accepts a `.dll` (invoked via `dotnet`) or a self-contained executable for Linux. Pass-through options: `--loss-pct --rtt-ms --link-mbps --rate-mbps --bytes-mib --warmup-mib --queue-kib --flow-window-bytes --symbol-bytes --record-look --tail-skip-percent --seed --label --timeout-seconds`. `--cells` is a semicolon/comma-separated list of `lossPct/rttMs`.

## Normalized fields per cell

- `boundary`: `syntheticShim=true, rawPacketIo=false, wan=false, hardGate=false, socks5ProxyRunner=false` with notes.
- `shaping`: owner/kind, lossPct, rttMs, linkMbps, rateMbps, queueKiB, seed, flow window, symbol, recordLook.
- `transfer`: exactBytes, sha256Match, sha256Skipped, bytesRead, totalBytes, warmupBytes, windowBytes, expected/actual SHA-256.
- `windows.official`: measured bytes (total - warmup) / first measured submit → final backend read (includes warmup backlog), with CPU snapshot warmup-boundary completion → final read and CPU-s/GiB denominator measured bytes.
- `windows.postWarmup`: measured bytes / last warmup chunk completion → final read.
- `windows.tail`: trailing measured chunks after discarding floor(25%) — bytes, chunks, skipPercent, seconds, goodputMbps.
- `latency`: p50Ms, p95Ms, maxMs for measured chunks (submit tick before TunnelFlow write → backend read completion).
- `cpu`: seconds, secondsPerGiB, accounting (whole in-process client+server+shaper+harness process CPU over the official window).
- `wire`: measuredBytes/Delivered/Packets/Pps/Mbps/BytesPerGiB and totalBytes/Packets/Pps (shaper offered/delivered IP packets including handshake; measured fields use warmup-boundary → final-read window).
- `config`: original runner configuration; `raw`: complete original weaknet record.

Exit code is 0 only when every cell is valid and exact/SHA true; missing required raw fields or runner failure yields non-zero.

## Linux raw/TUN path (pending A1 root window)

The synthetic adapter is not a substitute for real raw packet I/O. The real path uses `FastTcpRawCarrier`/`FastTcpRawListener` + `NativePacketProviderFastTcpDevice`+`LinuxTunPacketProvider` in isolated network namespaces with veth and `tc netem` (no new shell/python helper files). Only after a root/A1 window validates it should results be reported as raw-packet/TUN evidence; the FairBench SOCKS5 proxy runner template for a product entry remains `NOT-YET-RUNNABLE` until that entry exists.
