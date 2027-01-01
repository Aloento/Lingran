# FastTCP experimental carrier (T2): feasibility and prototype

**English** | [简体中文](../zh-CN/fasttcp-experiment.md) · [Documentation index](index.md)

> [!WARNING]
> Research prototype only. `Lingran.FastTcp` is not referenced by the product hosts, is not a product profile and has no UDP-to-TCP auto-fallback wiring. Nothing on this page demonstrates a speed win. The v1 hard gate (same-environment, reproducible, strictly faster than Hysteria2 and VLESS/REALITY using real standard stacks) has not been run and is not met here. The loopback shim and simulator are local correctness/risk evidence, not a real-network, production-security or anti-detection qualification.

## Scope and feasibility verdict

T1 (kernel TCP + platform `SslStream` TLS 1.3 + an in-TLS multiplexer) remains the realistic product path to present genuine TCP/TLS/HTTP to standard clients. T2 explored whether a pure C# user-space TCP terminator can do better. The investigation delivered a standalone prototype, a deterministic packet-level simulator and reproducible negative controls; it did not produce a deployable transparent TCP front end.

- **What is implemented:** a C# user-space TCP-like engine (`src/Lingran.FastTcp`) with IPv4/IPv6 headers and checksums, passive open, MSS/window-scale/SACK negotiation, bounded out-of-order reassembly, RTO backoff, fast retransmit/NewReno-style recovery, and pluggable Reno, CUBIC and explicitly gated `Unbounded` negative-control congestion control.
- **What is demonstrated:** the engine can carry a real TLS/HTTP exchange between a standard `SslStream` server and `curl.exe` while bytes are converted to TCP segments over an in-process lossy link. The certificate, TLS handshake, HTTP response, half-close and no-plaintext behavior are exercised through the engine's stream semantics.
- **What is not demonstrated:** transparent interception of arbitrary OS TCP flows, raw-packet/TUN operation, full RFC 9293 conformance (no timestamps, SYN cookies, pacing, PRR/RACK or simultaneous open), TLS 1.3-only negotiation in the recorded run (Schannel selected TLS 1.2), authentication, cover traffic/probe resistance, public-Internet performance, or fairness against a kernel TCP stack. A pure user-space stack in C# is very unlikely to beat the kernel's mature TCP/TLS path without kernel-side help that the C#-only rule forbids adding here.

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
| Windows | A kernel packet-redirection component such as a WFP callout or WinDivert (operator-supplied driver plus elevation), or a Wintun/TUN adapter with routes; then a user-space TCP terminator can receive/send raw IP packets. | Non-administrator host; no WinDivert driver installed; Wintun/TUN and WinDivert are not wired to FastTcp. Nothing kernel-side was added, so only the loopback adapter exists here. |
| Linux | TUN with policy routing and nftables/NFQUEUE, or AF_PACKET/eBPF/XDP with `CAP_NET_RAW`/`CAP_NET_ADMIN`; a production version would also need to suppress kernel TCP RST/SYN-ACK behavior on captured flows. | Not tested: no root, no WSL distribution and no Linux kernel lab on this host; implementing kernel/eBPF helpers would violate the C#-only constraint. |
| Any production carrier | Once packets are captured, FastTCP still needs a real OWN stream carrier, client-side sender, pacing/offload-equivalent batching and an on-path fallback design. | Not implemented; no UDP/TCP auto-fallback or product default was changed. |

Existing components were reviewed as possible building blocks: `Lingran.TcpStack` / `VpnHood.Net.TcpStack` (pure C#, LGPL-2.1-only, passive open, no congestion control, window scaling or SACK — see the negative control above); `Lingran.Tun.Host` with Wintun (Windows L3 adapter and route pipeline, requires elevation, delivers IP packets only and is not wired to FastTCP; not tested here); the `Lingran.L3.Hosts` WinDivert backend (operator-supplied WinDivert 2.2.2 driver, model R2 gateway, requires elevation and license review; not wired to FastTCP); and MsQuic (native QUIC/TLS library, provides no TCP stack or TCP presentation capability). `Lingran.FastTcp` itself adds no P/Invoke or native dependency.

Without one of these OS mechanisms, a C# process cannot observe or inject arbitrary TCP traffic, so T2 cannot be product-qualified on this host. Adding a driver, WinDivert binary, eBPF/XDP program or other-language helper is out of scope under the assignment; the reusable pieces found here are C# only and P/Invoke-free.

## What feeds back to T1

- Keep T1's kernel TCP + platform `SslStream` TLS 1.3 as the standard-presentation baseline; do not replace it with a user-space TCP path without measured evidence.
- Do not reuse `Lingran.TcpStack` as-is for a TCP ingress data path: the negative control shows no congestion response and a 64 KiB window ceiling.
- Useful checks for T1: negotiate large windows, use congestion control that backs off (CUBIC or Reno, never an unbounded/Brutal mode), bound buffering, and batch TLS records without hiding head-of-line blocking; measure goodput, CPU, tail latency and fairness on a controlled lossy path.
- Next T2 work, if authorized, needs a root Linux testbed with TUN/nftables or eBPF (non-C# kernel-side code requires explicit scope approval), full RFC 9293 hardening, and a same-environment harness against Hysteria2 and VLESS/REALITY as well as kernel T1. Until then the honest status is: **experimental C# prototype and negative evidence, not a qualifying FastTCP implementation**.

## Related pages

[Documentation index](index.md) · [Development and testing](development.md) · [Status and limits](status.md) · [Protocols and modes](protocols.md)

---

**English** | [简体中文](../zh-CN/fasttcp-experiment.md)
