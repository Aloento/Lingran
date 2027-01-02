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

Three carriers. Three head-to-head fights. Lingran wins the headline round.

### 01 · UDP — StreamCore vs Tsubasa UDP and Hysteria2

**Against Tsubasa's UDP carrier: 4 / 4 stress cells won.** StreamCore delivered higher official goodput in every cell and **59–62% lower p95 latency**. In the representative 120 ms cell: **71.3 Mbps vs 60.0 Mbps** (about +19%).

**Against Hysteria2 under heavy loss at 120 ms RTT:**

| Packet loss | Lingran StreamCore | Hysteria2 |
| :--- | ---: | ---: |
| 10% | **71.0 Mbps** | 57.8 Mbps |
| 15% | **68.3 Mbps** | 51.9 Mbps |
| 20% | **63.7 Mbps** | 45.8 Mbps |

**Up to 39% more goodput, with lower p95 latency.** When the network gets ugly, StreamCore keeps the picture moving.

### 02 · FastTCP — FastTCP vs Tsubasa fakeTCP

**Four cells. Four wins. No split decision.**

```text
Lingran FastTCP   ████████████████████  69.6 Mbps
Tsubasa fakeTCP   █████████████████     58.7 Mbps
```

| RTT / loss | Lingran FastTCP | Tsubasa fakeTCP | FastTCP lead | p95: Lingran / Tsubasa |
| :--- | ---: | ---: | ---: | ---: |
| 20 ms / 1% | **74.4 Mbps** | 69.4 Mbps | +7% | **469 ms** / 1116 ms |
| 20 ms / 5% | **72.7 Mbps** | 67.5 Mbps | +8% | **487 ms** / 1165 ms |
| 120 ms / 1% | **71.0 Mbps** | 61.9 Mbps | +15% | **689 ms** / 1613 ms |
| 120 ms / 5% | **69.6 Mbps** | 58.7 Mbps | +19% | **620 ms** / 1716 ms |

**Up to 19% more throughput and 57–64% lower p95 latency** against Tsubasa's TCP-mode carrier. And Lingran's latest v13 candidate also cuts CPU to about **168 s/GiB** (down ~38% from default) while keeping the lead — see [Lab notes](#lab-notes).

### 03 · TCP — TLS-TCP vs VLESS/REALITY

**Real TCP. Real TLS 1.3. Up to ~2× faster than VLESS/REALITY in our lab.**

- **15 / 15 paired wins** over VLESS/REALITY across five 100 Mbps lab cells (up to +27%), with lower p95 in those cells.
- Up to **1.7×** at 500 Mbps, 120 ms RTT, 1% loss — and up to **~1.96×** at 1 Gbps, 120 ms RTT, 1% loss in our lab candidate builds.

Every headline number above comes from our A1 lab; full method, CPU, per-run values and honest caveats are in [Lab notes](#lab-notes). Lab wins are not a promise for every line — but they are why we're confident.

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
- **StreamCore vs Tsubasa UDP:** same-window A1 24/24 valid/exact/SHA (Lingran a736 vs official Tsubasa v314.72 full-stack). The U1/U4/U5/U6 cells all won official goodput, with p95 59–62% lower (one 120 ms cell: 71.27 Mbps / 646 ms vs 60.01 Mbps / 1869 ms; a long-loss cell: 22.76 Mbps / 1691 ms vs 20.11 Mbps / 4083 ms). StreamCore CPU was about 1.5–1.9× Tsubasa and near equal in the long-loss cell; wire/pps were not collected. This is an A1 shaping-lab result, not a WAN hard gate.
- **StreamCore vs Hysteria2:** the 10%/15%/20% iid-loss table at 120 ms is a high-loss stress diagnostic, not the standard 1%/5% release gate. StreamCore resolved two endpoints while Hysteria2 resolved one, and Hysteria2 showed low-value outliers and queue drops in that window. The standard StreamCore 1%/5% gate has not yet produced a clean sweep; startup drain and the remaining 20 ms cells are still being optimized.
- **FastTCP method and caveats:** raw FastTCP used Lingran's product CLI and ServerHost over Linux TUN (two netns) while Tsubasa TCP mode (fakeTCP), VLESS/REALITY and TLS-TCP used FairBench's isolated-netns runners in the same window; the local entry paths differ, so this is a full-product raw-TUN comparison, not a pure in-process benchmark. The 120 ms rows come from window 13 and the 20 ms rows from window 14; values are 3-rep medians. The raw 1%/120 ms median **includes a first-run cold-start outlier** (50.24 Mbps / p95 1752 ms; window 14 reproduced 49.62 Mbps on the first run, then 68–73 Mbps on repeats). CPU total was 253.9–296.1 s/GiB in those short runs, versus Tsubasa TCP mode about 41–64 s/GiB and VLESS/REALITY about 12–25 s/GiB. The v13 candidate's release runtimeconfig sets System.Runtime.TieredPGO=false: warm 1%/120 measured 72.40 Mbps / 628.4 ms / 168.2 CPU s/GiB vs default 72.13 / 617.1 / 270.3; cold-first 72.66 / 593.4 / 159.0. That cut CPU by ~38% and removed the cold-start tail, though the window-16 p95 gain was not reproduced in window 17. CPU and startup optimization continue.
- **TLS-TCP caveats:** the 100 Mbps 15/15 paired wins, the 500 Mbps 1%/120 ms 1.70× cell and the ~1.96× 1 Gbps cell come from v1 candidate builds. At 500 Mbps that cell had p95 1.41× Xray and CPU total 1.62×; at 1 Gbps the candidate cells had p95 about 1.40–1.45× and CPU total about 1.6–2.1×. TLS-TCP remains the standards-based fallback while high-loss tuning continues.
- **Fairness:** FastTCP and StreamCore use fair congestion control (Fate/BBR-like), never Brutal or an unbounded fixed rate. Lab numbers are not guarantees for every line or every run.

## Security and license

Never put bearer tokens or private keys in configuration JSON; use environment variables or owner-only files. The local proxy binds to loopback only, with no direct fallback, open relay or exit-side DNS lookup. TUN and raw-device modes require the documented privileges.

Lingran is licensed under **AGPL-3.0-only**. See [LICENSE](LICENSE) and [third-party notices](docs/legal/THIRD-PARTY-NOTICES.md).

---

**English** | [简体中文](README.zh-CN.md) · [Documentation](docs/en/index.md)