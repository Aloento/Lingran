# FastTCP experimental carrier (T2): feasibility and prototype

**English** | [简体中文](../zh-CN/fasttcp-experiment.md) · [Documentation index](index.md)

> [!WARNING]
> Research prototype only. `Lingran.FastTcp` is not referenced by the product hosts, is not a product profile and has no UDP-to-TCP auto-fallback wiring. Nothing on this page demonstrates a speed win. The v1 hard gate (same-environment, reproducible, strictly faster than Hysteria2 and VLESS/REALITY using real standard stacks) has not been run and is not met here. The loopback shim and simulator are local correctness/risk evidence, not a real-network, production-security or anti-detection qualification.

## Scope and feasibility verdict

T1 (kernel TCP + platform `SslStream` TLS 1.3 + an in-TLS multiplexer) remains the current preferred candidate to present genuine TCP/TLS/HTTP to standard clients. T2 remains an experimental C# user-space TCP-like prototype and evaluation candidate: it may run with administrator/system-service privileges and use existing license-compatible drivers and kernel interfaces via C# P/Invoke (for example Windows WinDivert/Wintun/WFP, Linux TUN/tproxy/nftables, macOS Network Extension), with WSL only as a test environment and never as a product prerequisite. The investigation so far delivered a standalone prototype, a deterministic packet-level simulator and reproducible negative controls; the transparent OS TCP interception path has not yet been wired or measured.

- **What is implemented:** a C# user-space TCP-like engine (`src/Lingran.FastTcp`) with IPv4/IPv6 headers and checksums, passive open, MSS/window-scale/SACK negotiation, bounded out-of-order reassembly, RTO backoff, fast retransmit/NewReno-style recovery, and pluggable Reno, CUBIC and explicitly gated `Unbounded` negative-control congestion control.
- **What is demonstrated:** the engine can carry a real TLS/HTTP exchange between a standard `SslStream` server and `curl.exe` while bytes are converted to TCP segments over an in-process lossy link. The certificate, TLS handshake, HTTP response, half-close and no-plaintext behavior are exercised through the engine's stream semantics.
- **What is not demonstrated:** transparent interception of arbitrary OS TCP flows, raw-packet/TUN operation, full RFC 9293 conformance (no timestamps, SYN cookies, pacing, PRR/RACK or simultaneous open), TLS 1.3-only negotiation in the recorded run (Schannel selected TLS 1.2), authentication, cover traffic/probe resistance, public-Internet performance, or fairness against a kernel TCP stack. Transparent interception under real elevated/system-service privileges, fairness, throughput, tail latency and stability remain unmeasured. Existing drivers require license and supply-chain review, and writing new C/kernel drivers (or eBPF/XDP programs) is not authorized unless separately approved. These are evaluation gaps to close, not a veto of T2.

## Prototype architecture

| Layer | What this prototype does | Missing for a product T2 |
| :--- | :--- | :--- |
| Client-facing socket | A normal kernel TCP listener on `127.0.0.1` accepts `curl.exe`; `ShimPeer` turns the ordered byte stream into synthetic TCP segments over an in-process link. | A real OS interception path (TUN/WinDivert/WFP or server ingress) is not implemented; `curl` talks TCP to the kernel, not to FastTCP on the wire. |
| FastTCP engine | `FastTcpStack` consumes/sends segment buffers, negotiates window scale and SACK, reassembles out-of-order data, and applies RTO/fast retransmit with Reno or CUBIC. | Wire-rate pacing, timestamps, robust RFC corner cases, SYN-flood protection, kernel-grade buffers/offloads and production telemetry. |
| Security and application | Standard .NET `SslStream` with a locally generated RSA-2048 test CA/leaf (`localhost`, `127.0.0.1`) and ALPN `http/1.1`; minimal HTTP/1.1 GET/HEAD responses. | Real certificate lifecycle, mutual authentication/admission, cover site and active-probe hardening; the experimental CA must never be trusted outside tests. |
| Link and counters | In-process channels apply seeded loss, one-way delay and jitter while preserving order; packets are parsed/built as IPv4 TCP segments with checksums. | A real carrier between machines and any client-side FastTCP sender; this is a test harness, not a deployed transport. |

Build and reproduce locally (Windows PowerShell; the experiment and tests target `net11.0`):

```powershell
dotnet build tests/Lingran.FastTcp.Tests/Lingran.FastTcp.Tests.csproj -c Release
dotnet test tests/Lingran.FastTcp.Tests/Lingran.FastTcp.Tests.csproj -c Release --blame-hang-timeout 90s
dotnet run --project tests/Lingran.FastTcp.Experiment/Lingran.FastTcp.Experiment.csproj -c Release -- sim --scenario all --warmup 750 --measure 2500
dotnet run --project tests/Lingran.FastTcp.Experiment/Lingran.FastTcp.Experiment.csproj -c Release -- loopback --body 262144 --loss 10 --delay 20 --jitter 5 --algo cubic --seed 7 --cert-dir tmp/fasttcp-certs
```

## Deterministic packet-level simulation

`FastTcpBottleneckSimulator` reuses the real engine sender against a minimal simulated receiver on a single drop-tail FIFO bottleneck: 500 packets/s (about 5.6 Mbps at the 1400-byte simulation MSS), 20 ms one-way propagation, a 40-packet queue, 750 ms warm-up and 2500 ms measurement window, unlimited data source, no reverse-path loss. Identical options produce identical results (covered by a unit test).

| Scenario (3 flows unless noted) | Jain fairness | Total goodput (Mbps) | Link utilization | Queue drop rate | Retransmissions (fast/timeout) | Observed sharing |
| :--- | ---: | ---: | ---: | ---: | ---: | :--- |
| Cubic ×3 | 0.990 | 2.148 | 0.384 | 11.54% | 656 (28/0) | 0.801 / 0.625 / 0.722 Mbps per flow |
| Reno ×3 | 0.993 | 2.014 | 0.360 | 8.79% | 515 (26/0) | 0.702 / 0.717 / 0.594 Mbps per flow |
| Unbounded ×3 (negative control) | 0.335 | 4.507 | 0.805 | 63.87% | 1093 (2/4) | 4.498 / 0.004 / 0.004 Mbps; queue collapse |
| 2 Cubic + 2 Unbounded | 0.566 | 2.949 | 0.527 | 50.45% | 823 (15/2) | Cubic 0.472 / 0.706; Unbounded 1.766 / 0.004 Mbps |

The congestion-controlled flows share the bottleneck with high Jain fairness, but this prototype leaves 62–64% of the modelled link idle; that is a limitation of the simplified recovery/ACK path, not a performance advantage. `Unbounded` exists only as an explicit negative control: it never reduces its flight (final cwnd 2,097,152 bytes), fills the queue, starves competing flows and incurs timeouts. It is disabled unless `AllowUnboundedNegativeControl` is set and must not be treated as a usable transport. These numbers are model outputs in Mbps of application payload, not measured throughput on this host or on any real network.

## Existing VpnHood adapter negative control

`Lingran.TcpStack` adapts `VpnHood.Net.TcpStack`; its own README documents no congestion control, no receive-window scaling (window capped at 64 KiB), no out-of-order reassembly/SACK and no `TIME_WAIT`. The test `VpnHoodNoCongestionNegativeControlTests` completes a three-way handshake with window scale `-1`, writes 512 KiB from the upstream handler and deliberately sends no further ACKs for 600 ms. The real adapter emitted **65,535 payload bytes** (the full unscaled 16-bit window) in that window with no congestion response, whereas the FastTcp prototype emitted **14,600 bytes** (10 × MSS initial cwnd). This is why that adapter cannot simply be reused as a fair FastTCP front end; no VpnHood source was copied or modified.

## Standard curl/SslStream loopback checks

`loopback` starts a kernel `127.0.0.1` listener, terminates each TLS connection with standard .NET `SslStream` (server certificates issued by an ephemeral test CA, TLS 1.2 or 1.3 enabled, ALPN `http/1.1`), serves minimal HTTP/1.1, and carries the socket bytes through the FastTcp engine via `ShimPeer` and the in-process lossy link. The default self-test uses `curl.exe` (8.13.0, Schannel) with `--cacert` and `--ssl-no-revoke` (the throwaway test CA publishes no revocation data).

| Run (download body) | curl/TLS result | Server packets sent / received | Simulated link drops | Server retransmissions (fast/timeout) | Self-test |
| :--- | :--- | ---: | ---: | ---: | :--- |
| Cubic, 65,536 bytes, no impairment | Exit 0; HTTP/1.1 200; `ssl_verify_result=0`; exact body pattern | 84 / 89 | 0 | 0 (0/0) | PASS |
| Cubic, 262,144 bytes, 10% loss, 20 ms delay, 0–5 ms jitter | Exit 0; HTTP/1.1 200; exact body pattern | 409 / 348 | 66 | 108 (13/9) | PASS |
| Reno, 65,536 bytes, 2% loss, no added delay/jitter | Exit 0; HTTP/1.1 200; exact body pattern | 143 / 143 | 7 | 33 (6/0) | PASS |

In every run the additional probes behaved as intended: trusted `/health` returned 200 with body `ok`; the same URL without `--cacert` failed with curl exit 60 (`SEC_E_UNTRUSTED_ROOT`); plain `http://` against the TLS port failed with exit 52 (`Empty reply from server`); a raw TCP `PROBE / HTTP/1.0` request was closed without plaintext HTTP. The negotiated protocol was `Tls12` in these Schannel runs even though TLS 1.3 is enabled on the server; no TLS 1.3-only claim is made. The command elapsed times were about 1.4 s, 7.7 s and 21.4 s respectively; the Reno run's idle wait was extended by a probe connection, so these are self-test timings, not transport benchmarks. The 29-test Release suite passed (codec, handshake/data, reliability, congestion-control, simulation and negative-control tests).

## Windows and Linux boundary

| Platform | Mechanism needed to intercept real TCP transparently | Availability on the recorded host |
| :--- | :--- | :--- |
| Windows | A packet-redirection mechanism built on existing license-compatible WFP or WinDivert (with elevation/system-service privileges), or a Wintun/TUN adapter with routes; a user-space TCP terminator then receives/sends raw IP packets via C# P/Invoke. | Not yet tested in FastTCP: recorded runs are non-elevated loopback and no WFP/WinDivert/Wintun interception path is wired yet. Existing drivers need license/supply-chain review; no new C/kernel driver is to be written. The missing elevated/driver testbed is an unverified boundary, not a design veto. |
| Linux | TUN with policy routing and nftables/tproxy (using existing kernel interfaces with `CAP_NET_RAW`/`CAP_NET_ADMIN`) and suppression of kernel TCP RST/SYN-ACK on captured flows; C# P/Invoke to existing compatible interfaces is allowed, while new C/kernel drivers or eBPF/XDP programs are not authorized. | Not yet tested: recorded runs had no elevated Linux lab and no WSL distribution; WSL is only a test environment, not a product prerequisite. The elevated/driver interception path is unmeasured rather than ruled out. |
| Any production carrier | Once packets are captured, FastTCP still needs a real OWN stream carrier, client-side sender, pacing/offload-equivalent batching and an on-path fallback design. | Not implemented yet; no UDP/TCP auto-fallback or product default was changed. This is required T2 engineering, not a reason to reject the direction. |

Existing components were reviewed as possible building blocks: `Lingran.TcpStack` / `VpnHood.Net.TcpStack` (pure C#, LGPL-2.1-only, passive open, no congestion control, window scaling or SACK — see the negative control above); `Lingran.Tun.Host` with Wintun (Windows L3 adapter and route pipeline, requires elevation, delivers IP packets only and is not wired to FastTCP; not tested here); the `Lingran.L3.Hosts` WinDivert backend (operator-supplied WinDivert 2.2.2 driver, model R2 gateway, requires elevation and license review; not wired to FastTCP); and MsQuic (native QUIC/TLS library, provides no TCP stack or TCP presentation capability). `Lingran.FastTcp` itself adds no P/Invoke or native dependency.

T2 may use administrator/system-service privileges and existing license-compatible drivers/kernel interfaces through C# P/Invoke; writing a new C/kernel driver or eBPF/XDP program is not authorized unless the user separately approves it. Existing drivers need license and supply-chain review, and WSL is only a test environment rather than a product prerequisite. The current prototype adds no P/Invoke or native dependency and has no wired transparent TCP front end; closing that gap is the next T2 evaluation step, while T1 remains the current preferred candidate.

## What feeds back to T1

- Keep T1's kernel TCP + platform `SslStream` TLS 1.3 as the standard-presentation baseline; do not replace it with a user-space TCP path without measured evidence.
- Do not reuse `Lingran.TcpStack` as-is for a TCP ingress data path: the negative control shows no congestion response and a 64 KiB window ceiling.
- Useful checks for T1: negotiate large windows, use congestion control that backs off (CUBIC or Reno, never an unbounded/Brutal mode), bound buffering, and batch TLS records without hiding head-of-line blocking; measure goodput, CPU, tail latency and fairness on a controlled lossy path.
- Next T2 evaluation uses an elevated/system-service testbed with an existing license-compatible interception path (Windows WinDivert/WFP or Wintun/TUN; Linux TUN/tproxy/nftables; macOS Network Extension where applicable; WSL only as a test environment, not a product prerequisite) via C# P/Invoke, with no new C/kernel drivers unless separately authorized. Measure transparent OS TCP interception, fair congestion control, throughput, tail latency and stability against kernel T1 and Hysteria2/VLESS/REALITY under a same-environment harness, with full RFC 9293 hardening as needed. Until measured, the honest status is: **experimental C# prototype and negative evidence; T1 is the current preferred candidate and T2 is not yet qualified**.

## Related pages

[Documentation index](index.md) · [Development and testing](development.md) · [Status and limits](status.md) · [Protocols and modes](protocols.md)

---

**English** | [简体中文](../zh-CN/fasttcp-experiment.md)
