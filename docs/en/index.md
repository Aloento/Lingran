# Lingran documentation

**English** | [简体中文](../zh-CN/index.md) · [README](../../README.md)

> [!NOTE]
> This handbook describes current main `e5dfbe80` (2027-01-02). v1.0.0 archives are unsigned packaging candidates; there is no tagged/published release, signed installer or qualified general OS service, and macOS ships only an unsigned opt-in L3 LaunchDaemon helper (see [L3 host](l3-host.md#macos-launchdaemon-service-helper)). Current profiles are `streamCoreV1` (default UDP carrier), `tlsTcpV1` (direct T1), and explicit `http3Exit` cover; removed LUC/1, QUIC-FEC/1, QUIC-UDP-FEC/1, LegacyV0 and thin-QUIC profiles are not configuration choices. Raw FastTCP is a separate explicit opt-in (`fastTcpRaw`; raw-only or three-tier with `fastTcpFallback=true` and a dedicated raw port), off by default and unqualified. QUIC-L3/1 is another separate explicit opt-in. Mobile artifacts are previews. See [Status and limits](status.md) for verified evidence and open gaps. No v1 completion is claimed.

## What Lingran is

Lingran carries TCP flows from a loopback HTTP CONNECT or SOCKS5 CONNECT proxy through a policy/pool layer to an exit server. The server checks a bearer token and a numeric destination allowlist before connecting. The sole default data plane is **StreamCoreV1 over UDP with TLS 1.3**, with a same-port **T1/TLS-TCP** fallback enabled by default when UDP is unavailable or lost (`quicStream.tcpFallback` defaults to `true`). T1 can also be selected directly for TCP-only operation. No current profile provides UDP exits, so SOCKS5 UDP ASSOCIATE fails closed; direct-connector UDP support is code-only. HTTP/3 cover, Windows TUN and raw-IP L3 are explicit opt-ins. The final target is three tiers sharing one tunnel core, StreamCoreV1 → FastTCP → T1, with each carrier keeping the sole capacity authority; the default remains two-tier StreamCoreV1 → T1; current main wires the explicit opt-in third tier (`fastTcpFallback=true` with a dedicated raw port; `lossyWan` is a further both-end opt-in), with FastTCP off by default and not qualified.

## Start here

| I want to… | Read |
| :--- | :--- |
| Install a portable archive or build from source | [Install and runtime requirements](install.md) |
| Run a server and client from scratch | [Quick start](quick-start.md) |
| Configure the exit server, certificates, carriers and tokens | [Server configuration](server.md) |
| Configure the local proxy, nodes, policy and DNS | [Client configuration](client.md) |
| Choose StreamCoreV1 + T1 fallback, T1-only, HTTP/3 cover or L3 | [Protocols and modes](protocols.md) |
| Look up commands, flags, defaults and exit codes | [CLI reference](cli.md) |
| Review T1 framing, portable TLS, fallback semantics and measurements | [TLS 1.3 and T1/TLS-TCP](tls-tcp.md) |
| Configure the QUIC-L3/1 raw-IP host | [QUIC-L3/1 host opt-in](l3-host.md) |
| Capture IPv4 TCP through foreground Windows TUN | [Windows TUN opt-in](windows-tun.md) |
| Protect keys, tokens and trust | [Security and trust](security.md) |
| Fix an error or refused connection | [Troubleshooting](troubleshooting.md) |
| Check what is verified or missing | [Status and limits](status.md) |
| Review v1.0.0 candidate scope, compatibility and limitations | [Release notes: v1.0.0 candidate](release-notes.md) |
| Check open v1.0.0 release gates and required actions | [Release checklist](release-checklist.md) |
| Review ci-small reduced anti-detection profile preregistration/runbook (unexecuted, not original C1) | [Anti-detection ci-small profile](anti-detect-ci-small.md) |
| Build, test or package the project | [Development and testing](development.md) |
| Review Linux shared UDP batch and opt-in GSO/GRO offload evidence (not a performance gate) | [StreamCoreV1 Linux UDP offload](streamcore-linux-udp-offload.md) |
| Review T2 FastTCP research and limits (explicit opt-in, not default or qualified) | [FastTCP experiment](fasttcp-experiment.md) |
| Audit the FastTcp v2 unreliable carrier over shared StreamCore, fair-rate policy, retirement path and fair weak-network plan (no gate-eligible result) | [FastTcp v2 shared-core carrier](fasttcp-streamcore-v2.md) |
| Design the shared core, fixed three-tier fallback and 1%/5% loss follow-up for StreamCoreV1 UDP, FastTCP and T1 (desktop design study) | [Transport research: three-tier tunnel, shared core and loss follow-up](transport-research.md) |
| Build mobile foundations | [Android client](android-client.md) · [iOS client](ios-client.md) |
| Understand component boundaries | [Architecture](architecture.md) · [Module map](modules.md) |

## Choose a mode

| Mode | Use it when… | What to configure |
| :--- | :--- | :--- |
| **StreamCoreV1 + T1 fallback** (default) | You want the product default: UDP primary with TCP fallback when UDP is unavailable or lost | Both sides `quicStream.profile: streamCoreV1` (also the default when omitted), the same UDP/TCP bind IP and numeric port, trust roots and overlap with the server's HTTPS cover port. `tcpFallback` defaults to `true`. [Details](protocols.md#streamcorev1-and-t1-fallback) |
| **T1/TLS-TCP only** | You need TCP-only operation or explicit diagnosis without UDP | Both sides `quicStream.profile: tlsTcpV1`; TCP exits only, kernel TCP congestion control, trust roots required. [Details](tls-tcp.md#architecture) |
| **HTTP/3 cover** | Exits should share a public HTTP/3-capable cover port | Both sides `quicStream.profile: http3Exit`; server QUIC port must equal a cover listener. Optional client `lookProfile: u2Look`; TCP exits only. [Details](protocols.md#http3-cover-profile) |
| **QUIC-L3/1 raw IP** | You need an IPv4/IPv6 TUN tunnel with kernel forwarding, NAT and ICMP | Server `l3` section instead of `quicStream`; client `l3` section plus `run --l3 --l3-state-dir <dir>` and `--trust-root`. [Details](l3-host.md) |
| **Windows TUN** | You need foreground numeric IPv4 TCP capture on Windows | `tun` section plus `run --tun-adapter ... --tun-state-dir ...`, Wintun 0.14.1 and elevation. [Details](windows-tun.md) |

## Project map

- [Architecture](architecture.md) — how entry, policy, transport and exit fit together.
- [Modules](modules.md) — current main-solution and mobile project roles, wiring and removed modules.
- [Development and testing](development.md) — builds, tests, packaging and repository checks.
- [TLS 1.3 and T1/TLS-TCP](tls-tcp.md) — portable TLS backend, wire framing, fallback and measurements.
- [Status and limits](status.md) — what is wired, opt-in, unverified or not delivered.
- [Release notes](release-notes.md) and [release checklist](release-checklist.md) — candidate scope, compatibility and open v1.0.0 gates.
- [Root README](../../README.md) · [License](../../LICENSE) · [Third-party notices](../../THIRD-PARTY-NOTICES.md)

## Legal and provenance

- [MsQuic third-party notices](../legal/MsQuic-THIRD-PARTY-NOTICES.md) and [MsQuic hosting notices](../legal/MsQuic-Hosting-THIRD-PARTY-NOTICES.md).
- [MsQuic provenance](../legal/msquic-PROVENANCE.md) and [native provenance](../legal/native-PROVENANCE.md).

---

**English** | [简体中文](../zh-CN/index.md)
