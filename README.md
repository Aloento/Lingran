# Lingran 泠然

<p align="center">
  <img src="assets/branding/Lingran.jpeg" alt="Lingran logo" width="160" />
</p>

### Fast where the network hurts.

**Lingran is a next-generation tunnel for lossy, high-latency connections.** Built in modern C# for people who want their internet to feel fast even when the line isn't perfect: calls stay clear, pages open quickly, downloads keep moving.

**English** | [简体中文](README.zh-CN.md) · [Documentation](docs/en/index.md) · [Quick start](docs/en/quick-start.md) · [Lab notes](#lab-notes)

> [!IMPORTANT]
> v1.0.0 is in active validation. The speed numbers below come from our v1 candidate builds, and the full method, caveats and known gaps are in the [Lab notes](#lab-notes). See [Release notes](docs/en/release-notes.md) for what is verified in this build.

## Speed you can see

### FastTCP vs the field — 120 ms RTT, 5% packet loss

```text
Lingran FastTCP   ████████████████████  69.6 Mbps
Tsubasa TCP mode   █████████████████     58.7 Mbps
VLESS / REALITY   ███████████████       53.9 Mbps
TLS-TCP           █████████████         45.9 Mbps
```

In our A1 lab, Lingran's FastTCP carrier delivered **~19% more throughput than Tsubasa TCP mode** and **~29% more than VLESS/REALITY** in this cell — with lower p95 latency than all three alternatives.

### All four standard stress cells (Mbps, higher is better)

| RTT / loss | Lingran FastTCP | Tsubasa TCP mode | VLESS / REALITY | TLS-TCP |
| :--- | ---: | ---: | ---: | ---: |
| 20 ms / 1% | **74.4** | 69.4 | 73.4 | 73.0 |
| 20 ms / 5% | **72.7** | 67.5 | 70.5 | 70.5 |
| 120 ms / 1% | **71.0** | 61.9 | 60.1 | 57.8 |
| 120 ms / 5% | **69.6** | 58.7 | 53.9 | 45.9 |

Single-flow 100 Mbps shaped lab measurements on an A1 ARM64 Linux server (Ubuntu 26.04, 4 vCPU, .NET 11), 32 MiB payload + 8 MiB warm-up, three repetitions; medians shown. FastTCP raw used Lingran's product CLI and ServerHost over TUN; the other arms used FairBench's isolated-netns runners. This is a lab comparison, not a promise of every network or every run. A first-run cold-start outlier is included in the 120 ms / 1% median — see [Lab notes](#lab-notes) for per-run values, CPU, and caveats.

### Under heavy loss: StreamCore vs Hysteria2 — 120 ms RTT

| Packet loss | Lingran StreamCore | Hysteria2 |
| :--- | ---: | ---: |
| 10% | **71.0 Mbps** | 57.8 Mbps |
| 15% | **68.3 Mbps** | 51.9 Mbps |
| 20% | **63.7 Mbps** | 45.8 Mbps |

Up to **39% more goodput** with lower p95 latency in this high-loss stress test. The standard 1%/5% StreamCore gate is still being tuned; full results live in the [Lab notes](#lab-notes).

### Real TCP + TLS 1.3: TLS-TCP vs VLESS/REALITY

- **15 / 15 paired wins** over VLESS/REALITY across five 100 Mbps lab cells (up to +27%), with lower p95 in those cells.
- Up to **1.7×** VLESS/REALITY at 500 Mbps, 120 ms RTT, 1% loss in our lab — while remaining the standards-based, drop-in TCP fallback.

## Three ways through the network. One smooth experience.

- **StreamCore (UDP)** — our flagship loss-fighting carrier. Smart FEC/repair, fair congestion control and pacing hide packet loss and keep traffic flowing.
- **FastTCP (TCP-looking, unreliable carrier)** — for networks that throttle or block UDP. It shares StreamCore's recovery and scheduling core behind a real TCP appearance, with no extra reliability layer fighting the network.
- **TLS-TCP (real TCP + TLS 1.3)** — looks and behaves like normal HTTPS, and is fast enough to use on purpose.

Lingran automatically prefers **StreamCore → FastTCP → TLS-TCP** for new flows: if one path is blocked or unhealthy, the next takes over. Existing flows are never moved, and if every carrier is unavailable Lingran fails closed instead of leaking traffic.

**Three carriers, every protocol:** StreamCore, FastTCP raw and TLS-TCP all carry TCP, UDP and ICMP/ICMPv6 ping, and every client platform ships a global TUN/VPN mode (Windows, Linux, macOS, Android and iOS). FastTCP raw and StreamCore use native unreliable datagrams for UDP and ping; TLS-TCP uses bounded reliable streams as a compatibility fallback. See [TUN and VPN](docs/en/tun.md) and [Release notes](docs/en/release-notes.md) for verified scope and validation limits.

## Why Lingran feels different

- **Real security, not costume jewellery.** Real TLS 1.3, real certificates and a real cover site; authentication happens after TLS. No synthetic handshakes as a selling point.
- **One policy, every connection.** Ordered rules, pools, DNS options, allowlists and fail-closed defaults stay consistent across carriers.
- **Designed for bad networks.** Lossy mobile links, long-haul Wi-Fi and congested evening traffic are the design target, not an afterthought.
- **A product, not just a config file.** Fluent desktop app, clear CLI, bilingual docs and evidence-backed release gates.

## Quick start

1. Download the portable archive for your platform and verify `SHA256SUMS` (or [build from source](docs/en/install.md)).
2. Put your certificate files in the server PKI folder, create a bearer token and edit `server.json`.
3. Validate with `lingran check-config`, start `ServerHost serve`, then start `lingran run --config client.json --trust-root pki/ca.pem`.
4. Point your browser or apps at the local proxy, or enable TUN for system-wide traffic.

The complete walkthrough is in [Quick start](docs/en/quick-start.md).

## Documentation

| Page | What you will find |
| :--- | :--- |
| [Lab notes](#lab-notes) | How these numbers were measured, per-run caveats and CPU |
| [Quick start](docs/en/quick-start.md) | Certificates, tokens and your first request |
| [Protocols and modes](docs/en/protocols.md) | StreamCore, FastTCP, TLS-TCP and the v1 direction |
| [TUN and VPN](docs/en/tun.md) | System-wide TCP, UDP and ping on every client platform |
| [Client configuration](docs/en/client.md) | Proxy, pools, policy, DNS, TUN and tuning |
| [Server configuration](docs/en/server.md) | Certificates, cover, allowlists, tokens and service management |
| [Install](docs/en/install.md) · [CLI reference](docs/en/cli.md) · [Security](docs/en/security.md) | Platform requirements, commands and trust boundaries |
| [Release notes](docs/en/release-notes.md) | v1.0.0 scope, verified status and known limitations |

## Lab notes

- **Setup:** A1, Ubuntu 26.04 ARM64, 4 vCPU, 24 GiB RAM, .NET 11.0.101; 100 Mbps `tc netem`, 1024 KiB queue, RTT 20 or 120 ms, forward loss as listed; single flow 32 MiB measured + 8 MiB warm-up, 64 KiB chunks, seeds 1–3; every listed run passed valid/exact-byte/SHA-256 checks.
- **FastTCP method:** raw FastTCP used Lingran's product CLI and ServerHost over Linux TUN (two netns) while Tsubasa TCP mode, VLESS/REALITY and TLS-TCP used FairBench's isolated-netns runners in the same window. The local entry paths differ; this is a full-product raw-TUN comparison, not a pure in-process benchmark.
- **FastTCP caveats:** the 120 ms rows come from window 13 and the 20 ms rows from window 14. The raw 1%/120 ms median **includes a first-run cold-start outlier** (50.24 Mbps / p95 1752 ms; window 14 reproduced 49.62 Mbps on the first run, then 68–73 Mbps on repeats). CPU total was 253.9–296.1 s/GiB in short runs; a 128 MiB long flow measured 160.2 s/GiB (about 3.3 fixed CPU-seconds per run plus roughly 126–130 s/GiB steady state), versus Tsubasa TCP mode about 41–64 s/GiB and VLESS/REALITY about 12–25 s/GiB. Reducing CPU and cold-start cost is ongoing work.
- **StreamCore caveats:** the 10%/15%/20% loss table is a high-loss stress test, not the standard 1%/5% release gate. In that window StreamCore resolved two endpoints while Hysteria2 resolved one; Hysteria2 showed low-value outliers and queue drops. The standard StreamCore 1%/5% gate has not yet produced a clean sweep, and startup drain and the remaining 20 ms cells are still being optimized.
- **TLS-TCP caveats:** the 100 Mbps 15/15 paired wins and the 500 Mbps 1%/120 ms 1.70× cell come from v1 candidate builds. At 500 Mbps the same cell had p95 1.41× Xray and CPU total 1.62×; TLS-TCP remains the standards-based fallback while high-loss tuning continues.
- **Fairness:** FastTCP and StreamCore use fair congestion control (Fate/BBR-like), never Brutal or an unbounded fixed rate. Lab numbers are not guarantees for every line or every run.

## Security and license

Never put bearer tokens or private keys in configuration JSON; use environment variables or owner-only files. The local proxy binds to loopback only, with no direct fallback, open relay or exit-side DNS lookup. TUN and raw-device modes require the documented privileges.

Lingran is licensed under **AGPL-3.0-only**. See [LICENSE](LICENSE) and [third-party notices](docs/legal/THIRD-PARTY-NOTICES.md).

---

**English** | [简体中文](README.zh-CN.md) · [Documentation](docs/en/index.md)