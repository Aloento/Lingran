# FastTCP experimental carrier (T2): feasibility and prototype

**English** | [简体中文](../zh-CN/fasttcp-experiment.md) · [Documentation index](index.md)

> [!WARNING]
> Research prototype only. `Lingran.FastTcp` is not referenced by the product hosts, is not a product profile and has no UDP-to-TCP auto-fallback wiring. Nothing here is a speed win: the v1 hard gate (same-environment, reproducible, strictly faster than Hysteria2 and VLESS/REALITY with real standard stacks) has not been run. The simulator, loopback shim, WinDivert preflight, unit tests and isolated Linux TUN lab are correctness/risk evidence, not a production transport, TLS/cover, anti-detection or public-Internet qualification.
>
> T2 v2 changes the design boundary: the carrier is unreliable and delegates recovery and congestion control to shared StreamCore with Fate/Bbr only. See [FastTcp v2: unreliable appearance carrier over shared StreamCore](fasttcp-streamcore-v2.md) for the audit, retirement path and fair weak-network validation plan. This page documents the retired v1 prototype.

## Scope and feasibility verdict

T1 (kernel TCP + platform `SslStream` TLS 1.3 + an in-TLS multiplexer) remains the preferred path to present genuine TCP/TLS/HTTP to standard clients. T2 is now proven to terminate real kernel TCP flows on Linux through a TUN device: two test hosts ran standard `curl` and real .NET `TcpClient` HTTP/1.1 exchanges through the user-space FastTCP engine with no kernel TCP listener on the target port. That validates the C# transparent takeover mechanism, not FastTCP as a qualifying product transport. That TUN lab is raw TCP with a loopback HTTP/1.1 backend relay: it does not present TLS, certificates, authentication or cover traffic, and that lab itself was not wired into a product host or fallback. Current main now carries a separate explicit opt-in raw FastTCP carrier and three-tier path (off by default, unqualified), documented in [FastTCP bootstrap wiring](fasttcp-bootstrap-wiring.md).

- **Implemented in C#:** the user-space TCP-like engine (`src/Lingran.FastTcp`); hardened WinDivert front end and supply gate; `WindowsTokenInfo` token/elevation probe; elevated Windows curl/benchmark command; Linux TUN channel and `tun` experiment command; `TcpDestinationPortPacketChannel` port filter; `LinuxTunPreflight` configuration validation. No new driver, kernel module, eBPF/XDP program or other-language helper was added, and no upstream binaries are committed.
- **Demonstrated:** (a) the loopback shim carried a real `SslStream`/`curl` TLS+HTTP exchange with certificate and negative-probe checks (TLS 1.2 negotiated; recorded in an earlier milestone); (b) on two x86_64 Linux hosts the `tun` command captured real kernel TCP traffic for the prototype port inside a dedicated TUN/network namespace, served `curl` `/health` and `/bytes/N` probes with exact body patterns, and completed concurrent HTTP/1.1 benchmarks through a loopback backend; (c) an other-port curl probe on the same TUN timed out while the engine counted and dropped its packets; (d) the FastTcp Release suite passes 66/66 with 0 warnings.
- **Not demonstrated:** real Windows capture (this workstation is non-elevated, so WinDivertOpen still fails with Win32 error 5); LAN/public-Internet or impaired-network capture; an own stream carrier between machines or client-side FastTCP sender; TLS 1.3-only negotiation; certificates/admission/cover/active-probe resistance on the TUN path; T2 versus T1/VLESS/REALITY/Hysteria2 side-by-side speed; bottleneck fairness (the TUN lab injected no loss or queue delay). Loopback TUN goodput was roughly 1.5% of the same-host kernel loopback baseline, not a speed advantage.

## Prototype architecture

| Layer | What this prototype does | Missing for a product T2 |
| :--- | :--- | :--- |
| Client-facing socket | Three experimental paths: (a) a kernel TCP listener on `127.0.0.1` plus `ShimPeer` over an in-process link; (b) `FastTcpTransparentTerminator` + `TransparentTcpFrontEnd` over WinDivert 2.2.2 (filter `tcp and tcp.DstPort == <port>`); (c) the same front end over Linux `/dev/net/tun` with `TcpDestinationPortPacketChannel` filtering the target TCP destination port. | Windows real capture awaits an elevated host or approved lab. The Linux lab relies on an isolated network namespace and operator routing; shared-host policy routing and suppression of kernel RST/SYN-ACK for non-isolated deployments are not implemented. The accepted streams are relayed to a kernel-TCP loopback backend, not an own stream carrier. |
| FastTCP engine | `FastTcpStack` consumes/sends segment buffers, negotiates MSS/window scale/SACK, reassembles bounded out-of-order data, and applies RTO backoff/fast retransmit with Reno, CUBIC or gated Unbounded negative control. | Pacing, timestamps, SYN cookies, PRR/RACK and other RFC corner cases, kernel-grade buffering/offloads, production telemetry. |
| Security and application | Standard .NET `SslStream` with a locally generated RSA-2048 test CA/leaf in the loopback shim; the transparent `elevated` and `tun` commands relay to a plain HTTP/1.1 loopback backend so transport behavior can be probed first. | TLS presentation/termination on the captured socket, real certificate lifecycle, mutual authentication/admission, cover site and active-probe hardening. The test CA must never be trusted outside tests. |
| Link and counters | In-process channels apply seeded loss/delay/jitter; WinDivert and TUN channels move real raw IP packets; front-end capture/injection/failure/port-drop counters, terminator statistics and per-flow benchmark results are emitted as JSON evidence outside version control. | A real inter-machine FastTCP carrier and client sender; isolated measurements on controlled lossy/queued paths; product wiring and auto-fallback design. |

Build and reproduce locally (Windows PowerShell; projects target `net11.0`). The `elevated` command needs an elevated Administrator token and an operator-supplied official WinDivert 2.2.2 x64 directory outside version control. The `tun` command is Linux-only; publish the experiment self-contained or use a Linux .NET SDK:

```powershell
dotnet build tests/Lingran.FastTcp.Tests/Lingran.FastTcp.Tests.csproj -c Release
dotnet test tests/Lingran.FastTcp.Tests/Lingran.FastTcp.Tests.csproj -c Release --blame-hang-timeout 90s
dotnet run --project tests/Lingran.FastTcp.Experiment/Lingran.FastTcp.Experiment.csproj -c Release -- sim --scenario all --warmup 750 --measure 2500
dotnet run --project tests/Lingran.FastTcp.Experiment/Lingran.FastTcp.Experiment.csproj -c Release -- loopback --body 262144 --loss 10 --delay 20 --jitter 5 --algo cubic --seed 7 --cert-dir tmp/fasttcp-certs
dotnet publish tests/Lingran.FastTcp.Experiment/Lingran.FastTcp.Experiment.csproj -c Release -r linux-x64 --self-contained true -p:PublishSingleFile=true -o tmp/t2-publish/linux-x64
```

## Deterministic packet-level simulation

`FastTcpBottleneckSimulator` reuses the real engine sender against a minimal simulated receiver on a single drop-tail FIFO bottleneck: 500 packets/s (about 5.6 Mbps at the 1400-byte simulation MSS), 20 ms one-way propagation, a 40-packet queue, 750 ms warm-up and 2500 ms measurement window, unlimited data source, no reverse-path loss. Identical options produce identical results (covered by a unit test). These are model outputs, not host measurements.

| Scenario (3 flows unless noted) | Jain fairness | Total goodput (Mbps) | Link utilization | Queue drop rate | Retransmissions (fast/timeout) | Observed sharing |
| :--- | ---: | ---: | ---: | ---: | ---: | :--- |
| Cubic ×3 | 0.990 | 2.148 | 0.384 | 11.54% | 656 (28/0) | 0.801 / 0.625 / 0.722 Mbps per flow |
| Reno ×3 | 0.993 | 2.014 | 0.360 | 8.79% | 515 (26/0) | 0.702 / 0.717 / 0.594 Mbps per flow |
| Unbounded ×3 (negative control) | 0.335 | 4.507 | 0.805 | 63.87% | 1093 (2/4) | 4.498 / 0.004 / 0.004 Mbps; queue collapse |
| 2 Cubic + 2 Unbounded | 0.566 | 2.949 | 0.527 | 50.45% | 823 (15/2) | Cubic 0.472 / 0.706; Unbounded 1.766 / 0.004 Mbps |

The congestion-controlled flows share the modelled bottleneck fairly but leave 62–64% of the link idle; that is a limitation of the simplified recovery/ACK path, not a performance advantage. `Unbounded` exists only as an explicit negative control: it never reduces its flight (final cwnd 2,097,152 bytes), fills the queue, starves competing flows and incurs timeouts. It is disabled unless `AllowUnboundedNegativeControl` is set and must not be treated as a usable transport.

## Existing VpnHood adapter negative control

`Lingran.TcpStack` adapts `VpnHood.Net.TcpStack`; its own README documents no congestion control, no receive-window scaling (window capped at 64 KiB), no out-of-order reassembly/SACK and no `TIME_WAIT`. The test `VpnHoodNoCongestionNegativeControlTests` completes a three-way handshake with window scale `-1`, writes 512 KiB from the upstream handler and deliberately sends no further ACKs for 600 ms. The real adapter emitted **65,535 payload bytes** (the full unscaled 16-bit window) in that window with no congestion response, whereas the FastTcp prototype emitted **14,600 bytes** (10 × MSS initial cwnd). This is why that adapter cannot simply be reused as a fair FastTCP front end; no VpnHood source was copied or modified.

## Standard curl/SslStream loopback checks

`loopback` starts a kernel `127.0.0.1` listener, terminates each TLS connection with standard .NET `SslStream` (server certificates issued by an ephemeral test CA, TLS 1.2 or 1.3 enabled, ALPN `http/1.1`), serves minimal HTTP/1.1, and carries the socket bytes through the FastTcp engine via `ShimPeer` and the in-process lossy link. The table below is the recorded earlier loopback milestone (not rerun on the lab hosts); the current transparent commands use plain HTTP/1.1 so the raw TCP takeover can be probed separately from TLS.

| Run (download body) | curl/TLS result | Server packets sent / received | Simulated link drops | Server retransmissions (fast/timeout) | Self-test |
| :--- | :--- | ---: | ---: | ---: | :--- |
| Cubic, 65,536 bytes, no impairment | Exit 0; HTTP/1.1 200; `ssl_verify_result=0`; exact body pattern | 84 / 89 | 0 | 0 (0/0) | PASS |
| Cubic, 262,144 bytes, 10% loss, 20 ms delay, 0–5 ms jitter | Exit 0; HTTP/1.1 200; exact body pattern | 409 / 348 | 66 | 108 (13/9) | PASS |
| Reno, 65,536 bytes, 2% loss, no added delay/jitter | Exit 0; HTTP/1.1 200; exact body pattern | 143 / 143 | 7 | 33 (6/0) | PASS |

In those recorded runs the trusted `/health` returned 200 with body `ok`; the same URL without `--cacert` failed with curl exit 60 (`SEC_E_UNTRUSTED_ROOT`); plain `http://` against the TLS port failed with exit 52 (`Empty reply from server`); a raw TCP `PROBE / HTTP/1.0` request was closed without plaintext HTTP. Schannel negotiated `Tls12` even though TLS 1.3 is enabled on the server, so no TLS 1.3-only claim is made.

## Privileged transparent takeover: WinDivert prototype and Windows evidence

- **C# adapter and hardening:** `WinDivertDivertChannel` opens an operator-supplied `WinDivert.dll` and uses `tcp and tcp.DstPort == <port>`; it refuses to start if a kernel TCP listener already owns that port. `WinDivertHandle` tracks active calls, serializes send/shutdown/dispose, waits for callers to drain before freeing the DLL and leaks rather than unloading under a live call after a 5 s timeout. Injected replies leave checksum flags clear so the driver computes checksums (verified by unit tests); `Sniffed` is exposed separately from loopback/outbound hints. `TransparentTcpFrontEnd` enforces one `RunAsync`, rejects use after disposal and drains the outbound pump before closing the channel. `TcpDestinationPortPacketChannel` is the Linux-port counterpart of the WinDivert filter.
- **Token probe and commands:** `WindowsTokenInfo.Probe()` reads the real process token (elevation type, integrity level, Administrators group membership with deny-only handling). On this host it reports `user=SOAR-ECS\Aloento x64=True admin_member=False elevated=False elevation_type=Limited integrity=Medium(0x2000)`. `elevated --dll-dir <dir>` prints this probe, verifies the supply, opens the filter, and, only if open succeeds, runs curl `/health` + `/bytes/N` and concurrent real-TCP HTTP benchmarks with JSON evidence. Exit codes: 3 invalid supply/host, 4 preflight blocked (no evidence written), 1 selftest/benchmark failure. `--algo unbounded` throws unless `--allow-unbounded-negative-control` is explicitly passed.
- **Actual host result and known limitation (Windows no-admin):** the supply gate passes and `WinDivertOpen(filter='tcp and tcp.DstPort == 18080', layer=0)` fails with Win32 error 5 (`拒绝访问。`), exit code 4, with no packets captured, no evidence file and no PASS. This is a recorded host-privilege limitation, not a transport pass. Per the updated plan, no further UAC elevation attempts are made here; the Windows runtime path remains unexecuted on this workstation. The operator can run it on an elevated Administrator host using the runbook below.
- **Official supply and license:** operator-supplied `WinDivert-2.2.2-A.zip` (405,137 bytes, SHA-256 `63CB41763BB4B20F600B6DE04E991A9C2BE73279E317D4D82F237B150C5F3F15`), x64 `WinDivert.dll` SHA-256 `C1E060EE19444A259B2162F8AF0F3FE8C4428A1C6F694DCE20DE194AC8D7D9A2`, `WinDivert64.sys` SHA-256 `8DA085332782708D8767BCACE5327A6EC7283C17CFB85E40B03CD2323A90DDC2`; signed by `CN=成都密思听科技有限公司`; dual LGPLv3/GPLv2, LGPLv3 selected, loaded dynamically only, never vendored/committed/packaged, `releaseApproved=false` in `WinDivertNativeSupply.json`. No official NuGet package was found; third-party `Native.WinDivert` was not used.
- **Elevated runbook (not executed on this host):** in an elevated Administrator PowerShell, from the repository root, run the command below (keep the official x64 directory outside version control). Expected on success: `admin_member=True`, `elevated=True`, `WinDivert supply verified`, `capture filter: tcp and tcp.DstPort == 18080`, curl `/health` HTTP 200 `ok`, curl `/bytes/N` pattern PASS, benchmark reports, `evidence written: tmp/t2-elevated-evidence.json`, and `ELEVATED SELFTEST+BENCHMARK PASS` (exit 0). Repeat with `--algo reno`; Unbounded only as a negative control with `--allow-unbounded-negative-control`. Cleanup: stop the process, inspect `tmp/t2-elevated-evidence.json`, and remove only operator-created test files/ports per policy; no binary or evidence is committed.

```powershell
dotnet run --project tests/Lingran.FastTcp.Experiment/Lingran.FastTcp.Experiment.csproj -c Release -- elevated --dll-dir tmp/windivert-2.2.2/x64/WinDivert-2.2.2-A/x64 --port 18080 --body 65536 --bench-body 262144 --flows 3 --requests 10 --algo cubic --baseline --evidence tmp/t2-elevated-evidence.json
```

## Linux TUN transparent takeover: real lab evidence

- **Mechanism:** `LinuxTunDevice`/`LinuxTunPacketChannel` use C# libc P/Invoke only (`open("/dev/net/tun")`, `ioctl(TUNSETIFF)` with `IFF_TUN | IFF_NO_PI`, `poll`, `read`, `write`). The `tun` command (alias `linux-tun`) never creates interfaces or routes: it checks that the named interface exists and owns the local address, then attaches to it. `TcpDestinationPortPacketChannel` parses packets and delivers only TCP segments whose destination port equals the target port; other/malformed packets are counted and dropped before the engine. `LinuxTunPreflight` validates interface-name bytes and IPv4 unicast addressing.
- **Isolated lab setup:** the operator creates a fresh network namespace and dedicated TUN (`ip netns add <ns>`, `ip netns exec <ns> ip link set lo up`, `ip tuntap add dev <if> mode tun`, `ip link set <if> up`, `ip addr add 198.18.0.1/30 dev <if>`). A kernel TCP client inside the namespace connects to `198.18.0.2:<port>`; its SYN and data exit via the TUN, the FastTcp engine answers and injects raw replies through the TUN as inbound packets to the local kernel socket, and accepted streams are relayed to a loopback HTTP/1.1 backend. No host `wg0`/`CloudflareWARP`/other existing interface or route was touched. Cleanup removes only the dedicated namespace, which deletes its TUN and route: `ip netns del <ns>`.
- **E2 run (2027-01-01, Ubuntu 26.04 x86_64, 2 vCPU, 951 MiB RAM + 2 GiB swap):** self-contained linux-x64 binary; isolated netns `t2eval01`, TUN `lingran-t2`, addresses `198.18.0.1/30` → virtual target `198.18.0.2`. The E2 binary predates the destination-port filter (scope was limited by the dedicated netns and route only); the filter was added and verified on the generic server below. Every curl probe passed: `/health` HTTP 200 body `ok` (3 bytes) and `/bytes/65536` HTTP 200 exact pattern. Concurrent benchmark used 3 flows × 6 requests × 262,144-byte bodies. Baseline kernel loopback for the same benchmark ranged 365.6–1,379.8 Mbps across runs; these short runs are not a speed comparison.

| E2 run (3 flows × 6 × 262,144 B) | Completed | Goodput (Mbps) | Jain | Latency p50/p95/p99 (ms) | Retransmissions (fast/timeout) | Captured / injected | Relay started/completed; backend requests |
| :--- | ---: | ---: | ---: | :--- | :--- | ---: | :--- |
| Cubic | 18/18 | 4.501 | 1.000 | 1182.43 / 2884.94 / 2884.94 | 4 (0/4) | 4004 / 4143 | 20/20; 38 |
| Reno | 18/18 | 4.019 | 0.992 | 1203.15 / 2802.39 / 2802.39 | 6 (0/6) | 4198 / 4309 | 20/20; 38 |
| Unbounded (negative control) | 18/18 | 4.347 | 1.000 | 1395.35 / 1806.16 / 1806.16 | 7 (0/7) | 3860 / 3982 | 20/20; 38 |

- **Generic test server run (2027-01-01, Ubuntu 24.04.5 x86_64, kernel 6.8.0-155-generic, 4 vCPU, 3.78 GiB RAM, no swap):** filtered binary; isolated netns `t2new01`, TUN `lingran-t2`, same `/30` addresses; curl probes `/health` and `/bytes/131072` passed with exact patterns. Benchmark used 4 flows × 8 requests × 1,048,576-byte bodies (32 MiB per run), plus an 8-flow Cubic run with 4 requests/flow. CPU/RSS were measured with `/usr/bin/time -v` over the whole process (including curl selftests); percent CPU is relative to one core. Kernel loopback baseline for the same 4-flow benchmark was 5,150.5–5,267.2 Mbps (32/32 completed; 51–52 ms wall); the 8-flow baseline was 4,685.4 Mbps. Thus the user-space TUN relay reached about 1.5% of the kernel loopback baseline here and is not a speed win.

| Generic server run (1 MiB bodies) | Completed | Goodput (Mbps) | Jain | Latency p50/p95/p99 (ms) | Retransmissions (fast/timeout) | Captured / injected | CPU user/sys; wall; max RSS |
| :--- | ---: | ---: | ---: | :--- | :--- | ---: | :--- |
| Cubic, 4 flows × 8 | 32/32 | 76.965 | 0.999 | 436.18 / 469.78 / 472.02 | 0 (0/0) | 23004 / 23599 | 6.17 s / 2.40 s; 4.04 s; 151,480 KiB |
| Reno, 4 flows × 8 | 32/32 | 77.635 | 1.000 | 426.59 / 462.83 / 462.98 | 0 (0/0) | 23005 / 23616 | 6.04 s / 2.40 s; 4.01 s; 176,340 KiB |
| Unbounded (negative control), 4 flows × 8 | 32/32 | 69.041 | 0.999 | 473.20 / 558.82 / 561.21 | 1 (0/1) | 27315 / 28354 | 6.96 s / 2.84 s; 4.44 s; 156,880 KiB |
| Cubic, 8 flows × 4 | 32/32 | 65.955 | 0.992 | 859.58 / 1322.70 / 1954.12 | 9 (0/9) | 27962 / 29019 | 7.17 s / 2.91 s; 4.62 s; 175,796 KiB |

- **Port-scope negative control:** during the 4-flow Cubic run, a concurrent `curl --noproxy '*'` to `http://198.18.0.2:18081/health` (same TUN target IP, other port) failed with curl exit 28 after 4,002 ms and `http_code=000`; the engine's filter counted and dropped 3 packets (`droppedByPortFilter=3`) while port 18080 continued serving 34/34 relayed connections (32 benchmark + 2 selftest) and 66 backend requests. No packet for another destination port reached the FastTcp engine.
- **Interpretation and limits:** Jain values near 1.0 here reflect equal sharing of a CPU-bound, loss-free, unqueued loopback TUN relay with identical RTT; they are not congestion fairness at a bottleneck. Unbounded (negative control) did not collapse this no-loss loopback and was actually slower than Cubic/Reno; it is never a product mode. CPU use was 211–220% of one core on a 4-vCPU host (2.1–2.2 cores), and max RSS 151–176 MiB; E2 completed the same 32-connection runs but at roughly 5.6× lower goodput, consistent with its constrained 2-vCPU/951-MiB environment. No loss, delay, jitter, queue limitation or cross-machine carrier was injected, so these points do not establish throughput under impairment, long-run stability or fairness against kernel TCP/T1/VLESS. No T1/VLESS side-by-side measurement was run in this milestone. Raw JSON/logs and pre/post-state records were retrieved to the ignored operator reports directory (`C:/Codes/Lingran/tmp/v1.0.0-run/reports/` on the build host) and are not committed.

## Windows and Linux boundary

| Platform | Mechanism needed to intercept real TCP transparently | Availability and evidence on the recorded hosts |
| :--- | :--- | :--- |
| Windows | A kernel packet-redirection component such as WinDivert (operator-supplied driver plus an elevated Administrator token), a WFP callout, or a Wintun/TUN adapter with routes; then a user-space TCP terminator receives/sends raw IP packets. | C# WinDivert 2.2.2 front end, supply gate and elevated benchmark command are implemented and tested. On this non-elevated host, supply verification passes but `WinDivertOpen` fails with Win32 error 5; no real capture/HTTP takeover ran. Documented as a known host-privilege limitation; UAC elevation is not retried. Wintun/TUN and WFP are not wired to FastTcp. |
| Linux | Dedicated TUN with operator routing inside an isolated namespace (validated here), or policy routing/nftables/TPROXY/NFQUEUE/eBPF/XDP for shared-host interception. | Executed on two test hosts: dedicated TUN inside isolated netns, raw TCP takeover, standard curl and .NET kernel TCP benchmarks, port filter negative control. Shared-host steering and suppression of kernel RST/SYN-ACK for non-isolated deployments are not implemented; no eBPF/XDP/other-language helper or driver was added. |
| Any production carrier | Once packets are captured, FastTCP still needs a real own stream carrier, a client-side sender, pacing/offload-equivalent batching, TLS/certificate/auth/cover behavior, congestion-control evidence against kernel TCP/T1 and an on-path fallback design. | The `elevated`/`windivert`/`tun` experiments relay accepted FastTCP streams to a loopback kernel-TCP HTTP/1.1 backend as an explicit stand-in boundary. No own carrier, client sender, product wiring, fallback or security cover was changed or claimed. |

Existing components reviewed as possible building blocks: `Lingran.TcpStack` / `VpnHood.Net.TcpStack` (pure C#, LGPL-2.1-only, passive open, no congestion control, window scaling or SACK — see the negative control above); `Lingran.Tun.Host` with Wintun (Windows L3 adapter and route pipeline, requires elevation, delivers IP packets only and is not wired to FastTCP); the `Lingran.L3.Hosts` WinDivert backend (operator-supplied WinDivert 2.2.2 driver, model R2 gateway, requires elevation and license review; not wired to FastTCP); and MsQuic (native QUIC/TLS library, provides no TCP stack or TCP presentation capability). `Lingran.FastTcp` uses C# P/Invoke only for existing OS interfaces: the operator-supplied WinDivert DLL via `NativeLibrary.Load`, libc TUN calls on Linux, and Windows token APIs for the probe. It vendors no native code, adds no driver and adds no other-language helper.

## What feeds back to T1

- Keep T1's kernel TCP + platform `SslStream` TLS 1.3 as the standard-presentation baseline; the C# TUN path reached about 1.5% of kernel loopback goodput, so it must not replace T1 without strong measured evidence.
- Do not reuse `Lingran.TcpStack` as-is for a TCP ingress data path: the negative control shows no congestion response and a 64 KiB window ceiling.
- Useful checks for T1: negotiate large windows, use congestion control that backs off (CUBIC or Reno, never an unbounded/Brutal mode), bound buffering, batch TLS records without hiding head-of-line blocking, and measure goodput, CPU, tail latency and fairness on a controlled lossy path.
- Remaining T2 work: run `elevated` on an Administrator Windows host and preserve real capture evidence; add controlled loss/delay/queue or cross-machine tests for CUBIC/Reno fairness and tail latency; complete real TLS 1.3+TS1Q/cover and impairment qualification; compare against kernel TCP/T1 and Hysteria2/VLESS/REALITY in the same environment; complete LGPL license review before any distribution. The honest status is: **the isolated lab proves C# Linux TUN transparent TCP takeover, port-scoped filtering and standard-client HTTP/1.1 exchanges; current main wires the raw FastTCP carrier and optional three-tier fallback only as explicit opt-ins, off by default, and T2 is still not a gate-qualified FastTCP transport or product default**.

## Related pages

[Documentation index](index.md) · [Development and testing](development.md) · [Status and limits](status.md) · [Protocols and modes](protocols.md)

---

**English** | [简体中文](../zh-CN/fasttcp-experiment.md)
