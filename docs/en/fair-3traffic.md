# fair-3traffic: UDP and ICMP benchmark semantics (local socket entry)

This page documents the pure-C# `fair-3traffic` measurement commands added to `tests/Lingran.FairBench`, their metric semantics, the blocked product/TLS-TCP runner templates, and the local Windows self-test results measured on 2027-01-02. It is a **local socket-entry self-test**: it is not a product three-carrier measurement, a WAN/weak-network measurement, or an upstream comparison.

## Status and non-claims on base f45ee3dd

- Base commit: `f45ee3ddb03806dd71dbd68e8ca6edd38de86145`. Existing FairBench TCP measurements and JSON fields remain unchanged; `udp-bench`, `udp-peer` and `icmp-echo` are additive commands.
- The product CLI/ServerHost three-carrier contract (StreamCoreV1 / FastTCP raw / TLS-TCP) has no unified global TUN entry for UDP/ICMP on this base. StreamCoreV1 and TLS-TCP `quicStream` profiles are TCP-only; the explicit `--l3` / `l3` QUIC-L3/1 raw-IP opt-in is a separate carrier and is **not** accepted as this three-carrier entry. Product `udp-echo`, `udp-stream`, `icmp4` and `icmp6` capabilities are `blocked`.
- The T1/TLS-TCP template is TCP-only and fails closed for UDP ASSOCIATE; it carries neither UDP echo/stream nor ICMPv4/ICMPv6. Its four fair-3traffic capabilities are `blocked`.
- `blocked` means the base lacks the capability/entry and the report includes the reason and base commit; `not_run` means a capability exists but the host/window was not executed; `ready` means the entry is wired and may be launched. A blocked/not_run template is never launched and exits with code 3.
- No shaped UDP/ICMP run, RTT/loss/bandwidth weak-network matrix, upstream protocol run, Linux run or A1 run was performed for this page. The benchmark commands reject `--transport-shape udp` because no FairBench UDP shaper is attached; they never label an unshaped local run as shaped.
- FairBench's existing TCP shaper, netem, goodput-window and upstream runners are unchanged. This traffic benchmark reports `wire.available=false` for local sockets and OS Ping; no wire/app ratio is claimed.

## Entry capability matrix

| Entry | udp-echo | udp-stream | icmp4 | icmp6 | Evidence meaning |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `udp-bench --local-loopback`, `udp-bench --target` + `udp-peer` | ready (benchmark socket) | ready (local loopback stream only) | n/a | n/a | Host UDP socket-entry self-test; not a proxy/product carrier. |
| `icmp-echo` (local socket/OS entry) | n/a | n/a | ready or explicit blocked | ready or explicit blocked | OS ICMP via `System.Net.NetworkInformation.Ping`; permission/protocol limitation reported as blocked, never bypassed. |
| `fair3.product-cli-serverhost.global-tun.template.runner.json` | blocked | blocked | blocked | blocked | Product entry not wired on base f45ee3dd; exit 3 without launching processes. |
| `fair3.tls-tcp.linux-arm64.template.runner.json` | blocked | blocked | blocked | blocked | T1/TLS-TCP is TCP-only; exit 3 without launching processes. |
| Explicit `--l3` QUIC-L3/1 | not this contract | not this contract | not this contract | not this contract | Separate raw-IP opt-in; never counted as the new three-carrier entry. |

## Measurement model and metrics

### UDP packet format and deterministic payload

- Every benchmark datagram carries a little-endian 32-byte header before application bytes: magic `0x314E5254`, version `1`, kind (`1` echo request, `2` echo reply, `3` stream), direction (`1` client, `2` peer), reserved zero byte, sequence u32, payload length u16 (maximum 65000), reserved u16, send Stopwatch ticks i64, flow tag u64.
- Canonical payload for each direction is `PayloadGenerator(seed)` filled over `datagrams * datagram-bytes` bytes (a trailing partial datagram is supported by the payload plan). The reverse direction of a bidirectional stream uses `seed ^ 0xD1B54A32D192ED03`. The expected SHA-256 is over the canonical application payload only; the 32-byte bench header is never application bytes and is counted separately as `benchHeaderBytesSent`.
- A received datagram is valid only when the header parses, its total length matches the header, the kind/direction are correct, and its payload equals the canonical bytes for that sequence. Sequence out of range is `unknown`; wrong bytes or malformed input is `corrupt`; a repeated valid sequence is `duplicate`; a valid packet below the highest sequence seen is `outOfOrder`.
- `exactPayloadSha256=true` requires: every expected datagram was sent once, every one was received uniquely with exact payload bytes, zero corrupt and zero unknown datagrams. `receivedPayloadSha256` is **null** unless exact; incomplete or lossy runs never receive a hash that looks successful. Duplicates are reported separately and do not by themselves hide a complete exact delivery; missing data always gives `exact=false` and `receivedPayloadSha256=null`. The zero-datagram boundary uses the SHA-256 of the empty string and is exact when nothing is corrupt.

### UDP echo, stream and latency

- `udp-bench --mode echo --local-loopback` opens two real loopback UDP sockets in one process; the peer echoes requests by changing only the kind byte. `--mode echo --target <IP>:port` sends echo requests to a standalone `udp-peer --listen <IP>:port --mode echo` process. Echo latency is RTT measured from header `SendTicks` to reply receive tick; it needs no cross-host clock synchronization. Local loopback marks `crossHostLatencyValid=false`; external target echo marks it `true` (still same-host in these local tests).
- `udp-bench --mode stream --local-loopback` measures a continuous one-way datagram stream; `--bidirectional` adds an independent reverse stream with its own seed and direction. Stream latency is one-way `Stopwatch` delta and is labeled `one-way`, `same-host-stopwatch-monotonic`, `crossHostLatencyValid=false`; it is only meaningful on one host. `--target` stream mode is not supported because an external sink has no peer report channel in this tool; a ready runner is currently accepted for echo only.
- Goodput is measured delivered application bytes over the interval from the first measured send to the last measured receive (warmup datagrams are excluded from both delivered bytes and latency samples; the measured window begins at the first measured send). p50/p95/p99 are nearest-rank over latency samples; `ppsSent` and `ppsDelivered` use elapsed run time. Reported delivery rate and exact hash cover all expected datagrams including warmup, while `measured*` fields cover post-warmup datagrams.

### ICMP echo semantics

- `icmp-echo --family ipv4|ipv6 --target <literal>` uses `System.Net.NetworkInformation.Ping.SendPingAsync` with a deterministic `PayloadGenerator(seed)` payload of `size` bytes per reply and TTL 64; no raw socket or permission bypass is used. `--interval-ms` spaces requests; `--timeout-ms` is the OS Ping timeout per request.
- A reply is `matched` only when status is `Success` and the returned buffer is byte-for-byte equal to the sent payload. Mismatched payloads, timeouts and Ping errors are counted separately. `exactPayloadSha256=true` requires every requested echo sent and matched, with zero mismatches, zero Ping errors and zero timeouts; otherwise `receivedPayloadSha256=null` and `exact=false`. The expected SHA-256 is over `count` copies of the canonical payload per-packet bytes (count zero uses the empty string).
- RTT is measured with a high-resolution `Stopwatch` around `SendPingAsync`; `Ping.RoundtripTime` is not used because loopback rounds to integer milliseconds. Order and duplicate observability are explicitly reported as `not_observable_with_System.Net.NetworkInformation.Ping`.
- Ping permission or unsupported-protocol exceptions are classified as `blocked` with a reason containing the family, target and "no raw-socket ... bypass attempted"; transient errors such as no route or timeout remain failures (`icmpError`), not blocked. The local entry name is `local-socket`.

### CPU, runner evidence and accounting

- CPU is reported both as total process CPU during the run (setup, measured window, stop preparation) and measured-window CPU. `cpuSecondsPerDeliveredGiB` and `cpuSecondsPerOfferedGiB` divide measured-window CPU by delivered or offered measured application payload in GiB (1 GiB = 1073741824 bytes); both are null when the denominator is zero. Local loopback includes the benchmark process and its in-process peer threads; external target mode includes only the bench process (the separate peer is not in the bench snapshot). Runner mode adds spawned runner client/server children only when recorded. Kernel netem/qdisc softirq CPU is excluded only when a runner shaping declaration states `kernelSoftirqCpuExcluded=true`; OS ICMP/kernel worker CPU is outside the process snapshot for ICMP. CPU-s/GiB for 64-byte ping traffic is dominated by per-call overhead and is reported for completeness, not throughput ranking.
- A runner spec may include `fair3: { entry, scope, baseCommit, description, capabilities: { udp-echo|udp-stream|icmp4|icmp6: { status, reason } }, notes }`. Loading normalizes capability keys case-insensitively and statuses to trimmed lowercase `ready`, `blocked` or `not_run`; any other status is rejected. Missing `fair3` or missing mode capability is `blocked`. A blocked/not_run report includes runner status, entry, base commit, capability reason and `blocked=true`, with no child processes started.
- A ready runner checks `RunnerShapingValidation` with FairBench shaping inactive, requires `--transport-shape none`, generates fixtures/PKI/bearer where declared, starts server/client with ready checks, and after the traffic run collects observations, stats (raw and mapped), evidence file SHA-256, auxiliary outputs, child exits and cleanup failures. Missing required observations or stats marks the run failed (`runnerEvidence`). This adapter is exercised by tests with a synthetic `udp-peer` server/client; the product/TLS templates are blocked and never launched.
- `wire` is always unavailable for local sockets, external `udp-peer` and OS Ping in this version; `wireBytes`, `wireToAppRatio` and wire scope are null/not measured. Only a future attached shaper or runner-provided counters could populate wire bytes; no such number is claimed here.

## Commands and tests

```powershell
$dotnet = 'dotnet'
& $dotnet build tests/Lingran.FairBench.Tests/Lingran.FairBench.Tests.csproj -c Release
& $dotnet test tests/Lingran.FairBench.Tests/Lingran.FairBench.Tests.csproj -c Release --no-build --filter 'FullyQualifiedName~Fair3TrafficTests'
$bench = 'tests/Lingran.FairBench/bin/Release/net11.0/Lingran.FairBench.dll'
& $dotnet $bench udp-bench --mode echo --local-loopback --datagrams 2000 --warmup-datagrams 200 --datagram-bytes 1200 --seed 101 --send-rate-mbps 100 --drain-ms 1000 --timeout-seconds 30 --out local-udp-echo.json
& $dotnet $bench udp-bench --mode stream --bidirectional --local-loopback --datagrams 3000 --warmup-datagrams 300 --datagram-bytes 1200 --seed 251 --send-rate-mbps 50 --drain-ms 2000 --timeout-seconds 30 --out local-udp-bidir.json
& $dotnet $bench icmp-echo --family ipv6 --target ::1 --count 50 --size 64 --interval-ms 10 --timeout-ms 1000 --seed 401 --out local-icmp6.json
& $dotnet $bench udp-bench --mode echo --runner tests/Lingran.FairBench/examples/fair3.product-cli-serverhost.global-tun.template.runner.json --upstream-dir tmp/missing --transport-shape none --out blocked-product.json
```

Local raw reports and logs from 2027-01-02 are intentionally kept outside git in ignored `C:/Codes/Lingran/tmp/fair-3traffic-local/` (matrix replicates under `matrix/`, external peer and blocked-template reports at the root); they are not committed.

## Local socket-entry self-test results (2027-01-02)

Host: Windows 10, .NET SDK/runtime 11.0.1, loopback only, three replicates per case with seeds listed above; no product process, no shaping, no WAN. Values are median [min..max]. These numbers are only evidence that the C# measurement and exact-SHA paths work and show variance.

| Case (measured config) | 3 reps delivered / expected app bytes | Goodput Mbps median [min..max] | p50 / p95 / p99 ms median [min..max for p95/p99] | CPU-s per delivered GiB median [min..max] | exact SHA reps |
| :--- | :--- | :--- | :--- | :--- | :--- |
| UDP echo local loopback, 2000×1200 B, warmup 200, pacing 100 Mbps, seeds 101-103 | 2,400,000 / 2,400,000 each | 97.54 [97.536..98.453] | 0.0448 / 0.3998 [0.2398..0.8825] / 2.9934 [2.1655..3.3685] | 116.51 [116.51..132.04] | 3/3 |
| UDP stream one-way local, 3000×1200 B, warmup 300, pacing 100 Mbps, seeds 301-303 | 3,600,000 / 3,600,000 each | 97.508 [97.504..97.512] | 0.0196 / 0.0882 [0.0479..0.1340] / 0.2781 [0.1772..0.4505] | 108.74 [103.56..119.10] | 3/3 |
| UDP stream bidirectional local, 3000×1200 B per direction, warmup 300, pacing 50 Mbps, seeds 251-253 | 7,200,000 / 7,200,000 each (both directions) | forward 48.74 [48.739..48.751], reverse 48.73 [48.721..48.737] | forward 0.0219 / 0.0905 [0.0543..0.1011] / 0.3258 [0.2907..0.5332]; reverse 0.0218 / 0.1533 [0.0653..0.2243] / 0.4119 [0.4119..1.2869] | 196.77 [194.18..214.89] | 3/3 |
| ICMPv4 loopback 127.0.0.1, 50×64 B, interval 10 ms, seeds 401-403 | 3,200 / 3,200 matched each, 50/50 replies | 0.03332 [0.03322..0.03349] | 0.441 / 1.0364 [0.7795..1.2110] / 13.5858 [9.5033..13.9003] | 31,457 [15,729..36,700] | 3/3 |
| ICMPv6 loopback ::1, 50×64 B, interval 10 ms, seeds 401-403 | 3,200 / 3,200 matched each, 50/50 replies | 0.03331 [0.03245..0.03333] | 0.4657 / 0.9984 [0.9589..1.2189] / 15.2554 [12.7564..16.8648] | 41,943 [31,457..89,129] | 3/3 |

Observed variance and honest caveats: an exploratory bidir run at 100 Mbps pacing (seed 202) lost 2 of 7200 datagrams in one direction (delivered 7,197,600 / 7,200,000 bytes; `exactPayloadSha256=false`, `receivedPayloadSha256=null`, zero corrupt); the 50 Mbps three-replicate row above was exact 3/3. Earlier unpaced 3000-packet loopback bursts dropped 4-24% in kernel socket buffers and correctly produced `exact=false`; pacing is required for reproducible local checks. TCP CPU-s/GiB from older FairBench product rows must never be compared to these UDP/ICMP local socket numbers.

## Limitations and next steps

- Product and TLS-TCP templates are blocked on base f45ee3dd; no product three-carrier UDP/ICMP result exists yet. Next product work must wire real UDP echo/continuous datagrams and IPv4/IPv6 ICMP through the unified global TUN (or an explicitly accepted existing entry), then replace blocked reasons only with verified runner commands, target/peer and evidence.
- The runner interface is ready for echo entries (external `udp-peer` echo or a product echo endpoint) with observations/stats/evidence collection; stream runner needs a peer report channel before it may be marked ready, and external stream is not supported. ICMP runner ready uses the same evidence adapter; OS permission limitations must remain explicit blocked reports.
- For shaped UDP/ICMP weak-network matrices, attach a real shaper (runner-owned netns/veth/TUN with tc-netem, or a FairBench UDP shaper) and declare whether kernel softirq CPU is excluded; include shaper/harness CPU in the total budget and report the deduction method. This branch did not run such a matrix and makes no WAN/upstream/Tsubasa/Hysteria2/VLESS performance claim.
- Added code is pure C# plus JSON templates/tests and bilingual docs; no upstream source or binary was copied or changed, and no new Python/shell helper was added.
