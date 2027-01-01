# StreamCoreV1 Linux UDP batch and offload fast path

Status: implemented in pure C# with libc P/Invoke; the connected-engine `sendmmsg`/`recvmmsg` + opt-in `UDP_SEGMENT`/`UDP_GRO` path was executed on A1 on 2027-01-01 (see below). The shared-listener Linux offload end-to-end harness and the full quiet-window matrix remain unverified. Windows, unsupported libc ABIs or failed probes use the existing managed paths.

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
- Tests (recorded delivery handoff): `Lingran.StreamCore.Tests` 95 passed; `Lingran.StreamCore.Carrier.Tests` 53 passed; StreamCore CLI tests 8 passed; `Lingran.ServerHost.Tests` 206 passed. All new Windows runs exercise only managed fallback, option defaults, GSO run planning, batch pump accounting and span demux accounting.
- Privacy/tree checks are run before commit and reported with the handoff.

## A1 Linux connected-engine verification (2027-01-01)

- **Host and tree:** the dedicated A1 Linux test VM (hostname `test`), Ubuntu 24.04.5 LTS, kernel `6.8.0-155-generic` x86_64, 4 vCPU, .NET SDK 11.0.101; the tested source tree was archived from branch `v1/agent/streamcore-gso` at `0aa781b1`. The operator window was exclusive; the host has no external NuGet access.
- **Build and tests:** `Lingran.StreamCore` and `Lingran.StreamCore.Carrier` Release builds succeeded with 0 warnings / 0 errors on A1. `dotnet test tests/Lingran.StreamCore.Tests/... -c Release` stalled during offline NuGet restore of test-only dependencies and was stopped as directed; Linux test execution is therefore **not completed** (the executed test evidence remains the Windows suite above).
- **Actual runs:** the operator accidentally included `--nologo` after `-c Release`, so the literal `--` was forwarded as app argument 0 to the bench. The resulting runs were effectively `384 256 16` and `384 256 64` (not `32 16 800`); the JSON `config.InitialRateMbps` confirms initial rates 16 and 64 Mbps, one-way 384 MB with a 256 MB measured window and duplex 256 MB each direction. The `offload` fifth argument was still recognized. All four runs exited 0 with exact byte checks (`exactLength`/`exactLengths=true`, `IsFullyDelivered=true`, zero send/receive errors).

| Run (384 MB one-way / 256 MB each duplex) | One-way Mbps | One-way CPU-s / CPU-s per GB | Duplex aggregate Mbps | Duplex CPU-s / CPU-s per GB | GSO/GRO enabled | Offload counters actually observed |
| :--- | ---: | ---: | ---: | ---: | :--- | :--- |
| 16 Mbps default | 348.82 | 1.526 / 6.10 | 206.66 | 0.458 / 9.78 | false / false | GSO calls 0, GRO datagrams 0 |
| 16 Mbps offload | 351.25 | 1.163 / 4.65 | 206.48 | 0.393 / 8.42 | true / true | one-way client `BatchGsoSendmsgCalls=13938`, one-way server `BatchGroDatagrams=268720`; duplex client/server GSO calls 2691/2780, GRO datagrams 22772/23113 |
| 64 Mbps default | 485.66 | 1.409 / 5.63 | 279.55 | 1.295 / 6.91 | false / false | GSO calls 0, GRO datagrams 0 |
| 64 Mbps offload | 352.55 | 1.187 / 4.75 | 351.84 | 0.988 / 5.27 | true / true | one-way client GSO calls 14204, one-way server GRO datagrams 268996; duplex client/server GSO calls 8134/8016, GRO datagrams 88859/89147 |

- **Interpretation:** both `BatchGsoEnabled` and `BatchGroEnabled` became true only under the opt-in, and the native GSO-sendmsg / GRO-datagram counters are non-zero, proving the kernel accepted and used `UDP_SEGMENT` and `UDP_GRO` for the connected engine; `IoMode` was `linux-sendmmsg-recvmmsg` in every run and data was exact. These are single short loopback samples at initial rates 16/64 Mbps, not a quiet-window matrix or a performance gate; this bench JSON emits no p95, throughput/J or allocation fields. The shared Carrier listener's native offload counters were not exercised end-to-end in this window. Full raw JSON/logs are kept in the ignored operator reports directory `C:/Codes/Lingran/tmp/v1.0.0-run/reports/streamcore-gso-a1-20270101/` on the build host.
- **Latest A1 product-stack comparison (separate from this offload smoke):** reported results trail Hysteria2 across all lines — Brutal A 64.86 vs 87.48, wire/app 1.166, endpoint CPU 173 vs 97. No performance gate is met.

## A1 Linux verification commands and remaining matrix

Prerequisite: exclusive window on A1 (never run concurrently with other agents' heavy benchmarks), branch `v1/agent/streamcore-gso` checked out, `dotnet` available, and the test project's NuGet packages already restored/cached if the host has no external network. Pass bench arguments after a plain `--` and do not add `--nologo` to the `dotnet run` option list. No script changes.

1. Build Release and run tests:
   `dotnet build src/Lingran.StreamCore/Lingran.StreamCore.csproj -c Release`
   `dotnet build src/Lingran.StreamCore.Carrier/Lingran.StreamCore.Carrier.csproj -c Release`
   `dotnet test tests/Lingran.StreamCore.Tests/Lingran.StreamCore.Tests.csproj -c Release`
   `dotnet test tests/Lingran.StreamCore.Carrier.Tests/Lingran.StreamCore.Carrier.Tests.csproj -c Release`
   Expected: 0 failures; Carrier tests execute the Linux native path whenever a test binds the shared listener (no offload unless opt-in) and `UdpIoMode` should report `linux-recvmmsg-sendmmsg` for listener tests.
2. Capability probe with the bench (small smoke first; records `config.EnableLinuxUdpOffload`):
   `dotnet run --project tests/Lingran.StreamCore.Bench -c Release -- 32 16 800` (batch default, offload off; baseline `sendmmsg`/`recvmmsg`)
   `dotnet run --project tests/Lingran.StreamCore.Bench -c Release -- 32 16 800 offload` (opt-in GSO/GRO; bench config JSON should show `EnableLinuxUdpOffload: true`)
   Note the bench's `StreamCoreSessionStats` (`BatchGsoEnabled`, `BatchGroEnabled`, `BatchGsoSendmsgCalls`, `BatchGroDatagrams`, `IoMode`) and complete-length equality. On loopback, throughput numbers are not a hard gate; check counters and no fatal errors first. If `uname -r` is below 4.18, GSO/GRO probes are expected to fail and fall back without failing the run.
3. Full quiet-window matrix (only after lead coordinates quiet A1): one-way 384 MB, duplex 256 MB each direction, initial rates 800/1200/2000 Mbps, each with `managed`, batch default, and batch-offload (fifth argument `args[4]` = `offload`; `managed` is fourth argument `args[3]`), with interleaved repetitions. Record Mbps, CPU-s/GiB, p95, throughput/J and allocations as available from the harness. Compare `UdpGsoSendmsgCalls`/`UdpGroDatagrams` to prove the offload actually engaged; if zero, report negative evidence rather than claiming a win.
4. Shared-listener end-to-end Linux test (if a test-only loopback harness is added/available): construct `StreamCoreUdpServerOptions { EnableLinuxUdpFastPath = true, EnableLinuxUdpOffload = true }` and verify `GetStats().UdpIoMode == "linux-recvmmsg-sendmmsg"`; send a burst of same-size StreamCore DATA packets from an established session and assert `UdpGsoSendmsgCalls > 0`, `TxDatagrams` equals the burst, and receiver reassembly exact. Also run with a non-GRO kernel / `EnableLinuxUdpOffload = false` to verify fallback.
5. Kernel version/messages: `uname -r`; `strace -f -e trace=sendmsg,sendmmsg,recvmmsg,setsockopt` (if available) should show `sendmsg` with cmsg `SOL_UDP/UDP_SEGMENT` and `recvmmsg` with `UDP_GRO` control only under the opt-in run; default run should show `sendmmsg`/`recvmmsg` only.

## Known unverified boundaries

- A1 connected-engine execution proved the basic LP64 syscall ABI, `sendmmsg`/`recvmmsg`, GSO sendmsg and GRO receive split work on kernel 6.8 x86_64 with exact data. ABI/behavior on other architectures (for example arm64) and kernels, forced GSO fallback paths, and `Socket.Poll` latency under load have not been executed.
- `UDP_GRO`/`UDP_SEGMENT` availability and behavior still depend on kernel version, NIC/driver and loopback GSO support; fallback paths are implemented and unit-tested, but failed-probe/fallback syscall behavior has not been exercised on a Linux host. Linux test suites were not completed on A1 because offline NuGet restore stalled; Windows tests remain the executed suite evidence.
- No throughput/CPU/p95/throughput-per-J/allocation performance claim is made from the short initial-rate 16/64 Mbps loopback samples above; a quiet-window matrix is still required, and loopback is not a hard gate.
- The bench only measures connected-engine sessions; the shared Carrier listener has unit/fallback coverage, and its native GSO/GRO counters still need an A1 end-to-end harness.
- `Socket.Poll(50ms)` is a managed wait outside the raw libc receive path; on Linux each idle wait is one poll syscall and it does not busy-spin, but wake latency under load and shared-listener backpressure were not measured on A1.
