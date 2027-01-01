# FastTcp v2: unreliable appearance carrier over shared StreamCore

**English** | [简体中文](../zh-CN/fasttcp-streamcore-v2.md) · [FastTCP experiment](fasttcp-experiment.md) · [Documentation index](index.md)

> [!WARNING]
> Status: mechanism work only. There is **no gate-eligible result** and no A1 host run. Unit tests and in-process loopback transports prove correctness of the shared-core policy and lifecycle fixes, not throughput, fairness or anti-detection against Hysteria2, upstream Tsubasa or VLESS/REALITY. The FastTcp v2 appearance carrier is not wired into product hosts or profiles by this change; the carrier prototype and its limited private-lab evidence live on the separate `t2-fasttcp` experiment branch (see the M1/M2 evidence section below).

## Architecture boundary

- **FastTcp v2 is an unreliable appearance carrier.** Each pseudo-TCP packet carries one StreamCore wire datagram. The carrier owns raw-IP/TUN/WinDivert capture and injection, TCP-looking packet framing, port filtering, SYN admission/cover and bounded handoff queues. It has no TCP retransmission, reassembly, pacing, congestion control, RACK or tail-loss probe.
- **StreamCore is the only reliable delivery and capacity authority.** Shared `StreamCoreDuplexSession`, `StreamSender`, `StreamReceiver`, adaptive parity/FEC, HARQ, repair scheduling, pacing and the fair rate controller run above the carrier and use the same wire v2 session as StreamCoreV1 over UDP.
- **TunnelCore remains T1-only.** It is the reliable byte-stream shell for TLS-over-kernel-TCP; T2 FastTcp v2 does not call TunnelCore reliable streams.
- **Shared-core audit.** `StreamCoreDuplexSession` already accepts any `IStreamCoreDatagramTransport`; FEC/HARQ/repair work from wire sequence numbers and REPORT feedback rather than UDP socket state. A transport that also implements `IStreamCoreSyncSendTransport` uses the synchronous `Send` fast path; otherwise the session uses `SendAsync` with pooled buffers. The Linux sendmmsg/recvmmsg batch path is enabled only for `SocketDatagramTransport`, so an appearance carrier uses the managed send/receive loops.

## Fair capacity policy and enforcement

| Controller | Driven by delivery feedback | Allowed on fair-marked FastTcp v2 transports | Notes |
| :--- | :--- | :--- | :--- |
| `Fate` (default) | Yes | Yes | Delivered-rate and loss-regime feedback; random loss is compensated only within a bounded factor, congestion loss is not. |
| `Bbr` | Yes | Yes | Delay/loss-aware max-delivery probing with a bounded startup overshoot, drain and short probe cycles. |
| `Brutal` | No | No | Operator-fixed pacing rate ignores capacity feedback; kept only for legacy non-marked transports (socket/UDP compatibility) and old tests. |
| `Cubic` / `Reno` | N/A | No | Not present in the shared StreamCore controller set; they exist only in the retired FastTcp v1 prototype described below. |

- `src/Lingran.StreamCore/FairRatePolicy.cs` adds `IStreamCoreFairRateRequiredTransport` (empty capability marker), `IStreamCoreClosedAwareTransport` (`bool IsClosed`) and `StreamCoreFairRatePolicy` (`IsFairRateControlMode`, `EnsureFairCapacity`). `EnsureFairCapacity` validates the configuration and rejects `RateControlMode.Brutal` with `ArgumentException`.
- `StreamCoreDuplexSession` calls `EnsureFairCapacity` in its constructor when the transport implements the fair-rate marker. FastTcp v2 must mark its appearance transport and call the same helper at its configuration boundary; transports without the marker retain the pre-v2 contract, so existing UDP/`Brutal` tests and sockets are unchanged.
- Channel contract: a full synchronous send queue may throw `InvalidOperationException`. `SendLoop` now counts that exception in `SendErrors`, drops the already-collected batch and continues; the send thread is no longer killed. Recovery of dropped packets belongs to StreamCore REPORT/repair/FEC/HARQ.
- Transport liveness: a closed-aware transport whose `IsClosed` becomes true after a receive or send failure causes `StreamCoreDuplexSession` to stop both loops and abort stream rings with `IOException`, so a FastTcp peer reset fails pending reads and later writes promptly. Transports without the marker, including connected UDP with transient `SocketException`/`IOException`, keep the legacy retry path. A terminal failure increments `ReceiveErrors` once for the failed receive and does not busy-loop.
- Focused verification on this branch (net11.0, Windows, Release, 2027-01-01): 4/4 new `TransportLifecyclePolicyTests`; full `Lingran.StreamCore.Tests` 119/119; `Lingran.StreamCore.Security.Tests` 90/90; `Lingran.StreamCore.Carrier.Tests` 53/53. These are loopback/unit results only.

```powershell
dotnet test tests/Lingran.StreamCore.Tests/Lingran.StreamCore.Tests.csproj -c Release --filter "FullyQualifiedName~TransportLifecyclePolicyTests"
# 4 passed
dotnet test tests/Lingran.StreamCore.Tests/Lingran.StreamCore.Tests.csproj -c Release --no-restore
# 119 passed; Security 90 passed; Carrier 53 passed
```

## M1/M2 lab prototype evidence (experiment branch)

The `t2-fasttcp` experiment branch carries a prototype on top of the shared core described above; none of it is product-wired and none of it changes the promotion gates below.

- **Prototype path.** `tests/Lingran.FastTcp.Experiment` exposes `appearance-server` and `appearance-transparent-client`. The HTTP surface is a minimal lab handler over TLS 1.3 (`/health`, `/bytes/<n>`, 404) in a standard curl client; it is not a production HTTP server or a general web cover. The server uses an ephemeral lab PKI, so public certificate validation is not established.
- **Real-socket lab check (private Linux netns host 172.16.0.137).** With `ftc`/`fts` TUN devices in two namespaces, three curl sessions reached the exit over the appearance carrier with TLS 1.3 and ALPN `ts1-streamcore/1`; `/health` returned 200 (3 bytes), `/bytes/131072` returned 200 with the exact body SHA-256 `2e6a4c5b7154ce3ac8705090aa774e29518f970764489a401792c400283fc7`, and `/missing` returned 404 (10 bytes). The server counted 4 invalid packets during the curl run (recorded, not investigated; no session failed). The default cover mode answered non-admitted SYNs with a lab cover page (HTTP 200, 146 bytes) while carrying admitted sessions; with `--no-cover`, four SYN probes were rejected and curl timed out with no covered response. These are private-lab reachability/cover controls only, not evidence of active-probe or DPI resistance.
- **Weak-loss matrix (same private lab, before the local drain fix).** Two concurrent curl downloads through the transparent client with `netem` loss and per-veth delay: at 1% loss / 20 ms, 3/3 runs timed out at the client (about 0.86–1.03 MiB per 1 MiB flow); at 5% / 20 ms, 1/3 completed; at 1% / 120 ms and 5% / 120 ms, 3/3 completed (median about 1.6 s per flow, roughly 5.2 Mbit/s per flow). The 20 ms failure was traced to the local relay disposing the TUN terminator before its queued bytes/FIN drained, not to stream-core delivery; the fix (`cfab7ff2`) waits for the local stream half-close and `Closed` state. The weak-loss matrix has **not** been re-run after that fix and the local Windows host cannot run TUN without elevation, so these numbers are incomplete prototype observations, not a performance or fairness result.
- **Fair-capacity guard.** `FakeTcpAppearanceSessionTransport` implements both fairness markers and `V2AppearanceExperiment.Protocol` calls `StreamCoreFairRatePolicy.EnsureFairCapacity`; the experiment always selects `Bbr`, and `RateControlMode.Brutal` is rejected. The M2 evidence archive is retained outside the repository as `t2-faketcp-v2-m2-evidence.tar` (SHA-256 `4C91CDB9E4F1A00B94CDB3993F4434AF2A50437699C1101C8506C7BB73241F00`).

## Retiring the old reliable TCP stack

- The old v1 prototype under `src/Lingran.FastTcp` (`FastTcpConnection.cs`, `FastTcpStack.cs`, `FastTcpCongestionControl.cs`, `ByteQueue.cs`) is a separate reliable TCP-like stack with its own reassembly, retransmission/RTO and Reno, CUBIC and gated-Unbounded congestion control. The separate `t2-fasttcp` experimental branch also added RACK-style loss detection and tail-loss probes to that legacy connection. None of it is the T2 v2 design.
- **v2 product path rule:** only `FakeTcpAppearance*`/`FakeTcpStreamCoreServer` carrier code may feed `StreamCoreTlsSecurity` and `StreamCoreDuplexSession`; v2 code must not construct `FakeTcpConnection`, `FastTcpStack`, `FastTcpCongestionControl` or their RACK/TLP timers. The carrier does not perform TCP retransmission, pacing, CC or reassembly, and fixed-rate `Brutal` is rejected by the fair-rate marker.
- The legacy reliable stack remains only as experimental code and negative-control material until its experiment commands/tests are migrated or retired; it is not product-wired on this branch. A future cleanup can delete the legacy stack and its simulation/transparent wrappers once the v2 lab no longer needs the comparison baseline. `TunnelCore` is untouched and stays the T1 reliable byte-stream shell.

## Fair weak-network validation plan against upstream Tsubasa and VLESS

- **Current conclusion: not gate-eligible.** No comparison against upstream Tsubasa, VLESS/REALITY or Hysteria2 has been run on a controlled weak network in this branch. The plan below is a protocol for future evidence, not a result.
- **References and fairness controls.** Use unmodified official upstream Tsubasa binaries and a standard VLESS/REALITY implementation (record exact versions, checksums and public configuration) as TCP baselines; use the same hosts, kernel, MTU/MSS, TLS termination point for FastTcp, flow count and CPU quota. Do not copy or translate upstream source; use public mechanisms/configuration only. Kernel TCP baselines keep their standard GSO/GRO/TSO; record each setting and do not disable them for the baseline or silently enable equivalent offload for FastTcp.
- **Path and workload.** In an isolated Linux two-host or network-namespace lab, shape a shared drop-tail FIFO bottleneck with `tc netem`/qdisc and run rounds at 0%, 1% and 5% loss, RTT 20/50/100/200 ms, light jitter/reordering, and both upload and download directions. Use the same long-lived bulk stream, request/response mix and 3-flow sharing scenario for every implementation; include a concurrent kernel-TCP CUBIC/BBR flow in the bottleneck to measure fairness, not only solo throughput.
- **Metrics and repetitions.** Record application goodput, p50/p95/p99 completion latency, CPU-seconds per GiB and per direction, packet/repair/parity overhead, loss-recovery time, memory, and Jain fairness index across flows. Warm up before each run, interleave the implementations, run at least five repetitions, and preserve raw JSON plus exact commands and commit SHAs outside version control. Report medians and dispersion, not a single best run.
- **Promotion gates (not yet met).** A FastTcp v2 claim requires a reproducible, statistically credible improvement over both the upstream Tsubasa TCP baseline and the standard VLESS/REALITY TCP baseline under the declared 1%/5% weak-network matrix, no material 0%-loss regression, bounded CPU/memory and a passing fairness check against concurrent TCP flows. Until those runs exist and are reviewed, all FastTcp v2 statements remain mechanism/correctness evidence only.
