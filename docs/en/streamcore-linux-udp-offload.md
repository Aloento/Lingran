# StreamCoreV1 Linux UDP batch and offload fast path

Status: implemented in pure C# with libc P/Invoke; Linux kernel execution on A1 is **not yet verified** by the author of this change (Windows-only build/test window). Windows, unsupported libc ABIs or failed probes use the existing managed paths.

## Scope and boundaries

- Unique StreamCoreV1 mainline: the shared unconnected UDP listener in `Lingran.StreamCore.Carrier` and the owned connected UDP socket in `Lingran.StreamCore` (client path). The existing connected `LinuxUdpBatchSocket` (`sendmmsg`/`recvmmsg`) is extended; the shared listener previously did one `ReceiveFromAsync` + one `SendToAsync` syscall per datagram and now has a shared `recvmmsg`/`sendmmsg` path.
- Each UDP datagram remains exactly one StreamCore wire packet. The handshake, AEAD/TLS 1.3 record layer, TS1Q admission and replay/FEC/session sequence processing sit above this I/O boundary and see the same per-datagram sequence as before.
- GSO (`UDP_SEGMENT`, cmsg 103) is only used for a run of at least two equal-length queued datagrams; the run is contiguous in the send staging buffer. Runs are split at length changes, totals are capped at 65535 bytes and runs at 64 segments to stay inside Linux UDP GSO limits, and single/variable runs continue to use `sendmmsg`. The shared listener batches at most 32 per-session queued datagrams per pump and only uses GSO when the whole batch has one length.
- GRO (`UDP_GRO` option 104) is enabled only if `setsockopt` succeeds. The shared path allocates 32 receive messages of 128 KiB stride + 64-byte control each; the connected path uses 8 receive messages of at least 128 KiB stride. A `UDP_GRO` control message yields `gso_size`; the payload is sliced into `ceil(total/gso_size)` independent spans (last segment may be shorter) and each span goes through normal demux. Nothing downstream ever receives a coalesced multi-packet buffer as one packet.
- Any message carrying `MSG_TRUNC` or `MSG_CTRUNC` is dropped and counted (`UdpTruncatedDatagrams` / receive errors) instead of being parsed, because truncation could hide `UDP_GRO` metadata and break the datagram boundary.
- Ancillary ABI: `cmsghdr` is 16 bytes, cmsg data at offset 16; `MSG_DONTWAIT = 0x40`, `MSG_TRUNC = 0x20`, `MSG_CTRUNC = 0x8`, `SOL_UDP = 17`. The probe requires 64-bit libc `msghdr` 56 / `mmsghdr` 64 / `iovec` 16 / `cmsghdr` 16. Only x86_64/arm64-like LP64 layouts satisfy this.
- `recvmmsg` uses `MSG_DONTWAIT`; the shared listener waits with managed `Socket.Poll(50ms, SelectRead)` only when idle, then drains up to 32 messages. The connected path retains its existing poll/wake mechanics.
- Backpressure on `sendmmsg`/`sendmsg(UDP_SEGMENT)` is bounded (256 retries and 50 ms); failures expose the exact acknowledged datagram prefix so the per-session queue completes only that prefix.

## Controls

| Layer | Switch | Default | Effect |
| --- | --- | --- | --- |
| Connected engine | `ProtocolConfig.EnableLinuxBatchIo` | true | existing Linux `sendmmsg`/`recvmmsg` for owned connected sockets |
| Connected engine | `ProtocolConfig.EnableLinuxUdpOffload` | false | opt in to `UDP_SEGMENT` + `UDP_GRO` on that batch path |
| Client / server CLI | `--streamcore-udp-offload` | off | sets the engine opt-in (client) or shared listener opt-in (server); streamCoreV1 profile only on client |
| Shared listener | `StreamCoreUdpServerOptions.EnableLinuxUdpFastPath` | true | automatic libc/ABI probe; false forces managed `ReceiveFromAsync` + single-send pump for comparison |
| Shared listener | `StreamCoreUdpServerOptions.EnableLinuxUdpOffload` | false | opt in to shared listener GSO/GRO; requires the fast path |
| Server embedding | `ServerHostOptions.StreamCoreUdpOffload` | false | maps to the shared listener opt-in by `StreamCoreServerHost` |

Fallback: non-Linux OS, missing libc exports, ABI-size mismatch or fast-path construction failure selects the managed path. If `setsockopt(UDP_GRO)` fails, GRO stays off and `recvmmsg` continues. The first `sendmsg(UDP_SEGMENT)` returning `EINVAL`/`EMSGSIZE`/`ENOPROTOOPT`/`EOPNOTSUPP`/`ENOSYS` permanently flips GSO off for that socket/batch object, increments `UdpOffloadFallbacks`, and resends the same unsent output through `sendmmsg`; a run that was already partially acknowledged is never replayed over a failed prefix (GSO is one datagram send call and UDP send is atomic).

## Diagnostics

`StreamCoreUdpServer.GetStats()` keeps `UdpIoMode` (`managed` or `linux-recvmmsg-sendmmsg`) and adds `UdpGsoEnabled`, `UdpGroEnabled`, `UdpRecvmmsgCalls`, `UdpSendmmsgCalls`, `UdpGsoSendmsgCalls`, `UdpGroDatagrams`, `UdpTruncatedDatagrams`, `UdpOffloadFallbacks`. Connected sessions expose `BatchGsoEnabled`, `BatchGroEnabled`, `BatchGsoSendmsgCalls`, `BatchGroDatagrams` in `StreamCoreSessionStats`.

## What is verified on Windows (2027-01-01, author)

- Release builds: `Lingran.StreamCore`, `Lingran.StreamCore.Carrier`, `Lingran.Cli`, `Lingran.ServerHost`, bench and test projects (0 warnings / 0 errors).
- Tests: `Lingran.StreamCore.Tests` 95 passed; `Lingran.StreamCore.Carrier.Tests` 52 passed (before the last demux-span test addition, rerun); StreamCore CLI tests and `Lingran.ServerHost.Tests` filtered StreamCore tests passed; all new Windows runs exercise only managed fallback, option defaults, GSO run planning, batch pump accounting and span demux accounting.
- Privacy/tree checks are run before commit and reported with the handoff.

## A1 Linux verification plan (not yet executed; requires lead window)

Prerequisite: exclusive window on A1 (never run concurrently with other agents' heavy benchmarks), branch `v1/agent/streamcore-gso` checked out, `dotnet` available, C: not applicable on A1 but free space >25 GB on the worker. Use an exact Linux x64/arm64 Kestrel-free host; no script changes.

1. Build Release and run tests:
   `dotnet build src/Lingran.StreamCore/Lingran.StreamCore.csproj -c Release`
   `dotnet build src/Lingran.StreamCore.Carrier/Lingran.StreamCore.Carrier.csproj -c Release`
   `dotnet test tests/Lingran.StreamCore.Tests/Lingran.StreamCore.Tests.csproj -c Release --no-build`
   `dotnet test tests/Lingran.StreamCore.Carrier.Tests/Lingran.StreamCore.Carrier.Tests.csproj -c Release --no-build`
   Expected: 0 failures; Carrier tests execute the Linux native path whenever a test binds the shared listener (no offload unless opt-in) and `UdpIoMode` should report `linux-recvmmsg-sendmmsg` for listener tests.
2. Capability probe with the bench (small smoke first; records `config.EnableLinuxUdpOffload`):
   `dotnet run --project tests/Lingran.StreamCore.Bench -c Release -- 32 16 800` (batch default, offload off; baseline `sendmmsg`/`recvmmsg`)
   `dotnet run --project tests/Lingran.StreamCore.Bench -c Release -- 32 16 800 offload` (opt-in GSO/GRO; bench config JSON should show `EnableLinuxUdpOffload: true`)
   Note the bench's `StreamCoreSessionStats` (`BatchGsoEnabled`, `BatchGroEnabled`, `BatchGsoSendmsgCalls`, `BatchGroDatagrams`, `IoMode`) and complete-length equality. On loopback, throughput numbers are not a hard gate; check counters and no fatal errors first. If `uname -r` is below 4.18, GSO/GRO probes are expected to fail and fall back without failing the run.
3. Full quiet-window matrix (only after lead coordinates quiet A1): one-way 384 MB, duplex 256 MB each direction, initial rates 800/1200/2000 Mbps, each with `managed`, batch default, and batch-offload (`offload` as arg 4), multiple repetitions interleaved. Record Mbps, CPU-s/GiB (of GiB), p95 latency, throughput/J, and allocations. Compare `UdpGsoSendmsgCalls`/`UdpGroDatagrams` to prove the offload actually engaged; if zero, report negative evidence rather than claiming a win.
4. Shared-listener end-to-end Linux test (if a test-only loopback harness is added/available): construct `StreamCoreUdpServerOptions { EnableLinuxUdpFastPath = true, EnableLinuxUdpOffload = true }` and verify `GetStats().UdpIoMode == "linux-recvmmsg-sendmmsg"`; send a burst of same-size StreamCore DATA packets from an established session and assert `UdpGsoSendmsgCalls > 0`, `TxDatagrams` equals the burst, and receiver reassembly exact. Also run with a non-GRO kernel / `EnableLinuxUdpOffload = false` to verify fallback.
5. Kernel version/messages: `uname -r`; `strace -f -e trace=sendmsg,sendmmsg,recvmmsg,setsockopt` (if available) should show `sendmsg` with cmsg `SOL_UDP/UDP_SEGMENT` and `recvmmsg` with `UDP_GRO` control only under the opt-in run; default run should show `sendmmsg`/`recvmmsg` only.

## Known unverified boundaries

- No Linux kernel execution was possible in this session (A1 not authorized; no WSL distribution). The syscall ABI layout, cmsg parsing, GRO slicing, GSO fallback and `Socket.Poll` interaction are reviewed against Linux LP64 semantics but not run on a Linux host.
- `UDP_GRO`/`UDP_SEGMENT` availability and behavior depend on kernel version, NIC/driver and loopback GSO support; fallback paths are implemented and unit-tested only on Windows for non-Linux probing.
- Performance claims (throughput, CPU-s/GiB, p95, throughput/J, allocations) are not made until the quiet-window A1 matrix is run. Loopback is not a hard gate.
- The bench harness measures connected engine sessions; the shared Carrier listener path currently has unit/fallback coverage and requires an A1 end-to-end harness for native-counter verification.
- `Socket.Poll(50ms)` is a managed wait around the raw libc receive path; on Linux this means one poll syscall per idle wait and no busy-spin when idle, but wake latency under load is not yet measured on A1.
