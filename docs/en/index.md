# Tsubasa-Sharp Documentation

**English** | [简体中文](../zh-CN/index.md) · [Project README](../../README.md)

Tsubasa-Sharp is a self-hosted network tunnel. A client captures traffic as a raw-IP Layer 3 TUN device or exposes a local SOCKS5/HTTP proxy; an authenticated session carries it to a server you operate, and the server forwards allowed traffic to the Internet.

This documentation describes **v0.5.0**, a preview release built around the current latest-v2 transport. Older configuration files, profiles, commands and screenshots do not describe this release. The v1.0.0 measured-performance gate has **not** been passed.

## Documentation map

| Guide | Read it for |
| --- | --- |
| [Getting Started](getting-started.md) | A working server, desktop client and first tunnel |
| [Server](server.md) | `setup server`, the unified `serve` gateway and keyrings |
| [Client](client.md) | Desktop capture modes, profiles, mobile and CLI TUN |
| [CLI Reference](cli.md) | Commands, options, control output and exit codes |
| [Configuration](configuration.md) | Strict server schema v4, client profiles, capture preferences |
| [Protocol](protocol.md) | Latest-v2 transport, carriers, framing, capabilities and limits |
| [Security & Privacy](security.md) | Secrets, trust boundaries, privileges, signing and data handling |
| [Development](development.md) | Build, test, structure, CI and release workflow |
| [Operations & Troubleshooting](operations.md) | Diagnostics, metrics, recovery, rollouts and common failures |

## What is in v0.5.0

- **Raw-IP Layer 3 TUN.** `tsubasa-sharp tun` creates an operating-system TUN device and carries complete IPv4/IPv6 packets, including TCP, UDP and ICMP, through the latest authenticated transport. It is the normal client data plane, not an optional legacy mode.
- **One unified server.** `tsubasa-sharp serve` serves the raw-IP Layer 3 gateway and, when streams are enabled, the upstream-compatible reliable stream relay on one listener, keyring and session admission path.
- **Ordinary local proxies.** `socks5` exposes a mixed SOCKS5/HTTP listener with CONNECT, HTTP forwarding and SOCKS5 UDP ASSOCIATE. `http` exposes an HTTP-only proxy. Both carry streams over upstream CapStream with the latest carrier.
- **Current wire generation.** Public capabilities include CapPq, CapStream, CapDatagram, Cap310 and Cap312. Hybrid ML-KEM-768 is mandatory, short headers are negotiated, and FEC/HARQ/reorder and path-MTU calibration belong to the data path.
- **Optional network shape controls.** UDP or an unreliable fake-TCP carrier, automatic carrier selection, PSK obfuscation, QUIC-shaped or TLS-record-shaped Look, multiple paths, experimental per-path congestion control, CapHops via a middle relay and CapCarry via `--via` / `--carry-listen`.
- **Desktop and mobile clients.** The desktop app has three capture modes — TUN, System proxy and Local proxy only. Android and iOS use the latest raw-IP Transport client; neither is validated on physical hardware in this repository.

## Removed from earlier releases

The old TSMS/1 stream mux, TSLV/1 gateway framing, CapTsm, the private relay datagram and other private capability profiles, the reliable fake-TCP transport, the old normal TUN packet pipeline and gVisor are gone. So are the old server presets, `postQuantum` config field, `tun --l3-vpn`, rules/fake-IP/DNS-transport flags, the direct `client` and `server` commands, and `upstreamStreams` in profiles.

Do not carry forward commands or documents from v0.4 or earlier. A strict v4 server config or current client profile is required. Start from [Configuration](configuration.md) when migrating.

## Release status and validation boundaries

| Area | v0.5.0 status |
| --- | --- |
| Wire protocol | Targets upstream `tsubasa` `0fcb1e0` / `yamabiko` `f1d997d` (v312.25 generation); independent implementation, no upstream source vendored in v0.5.0 |
| Performance | **v1.0.0 gate not passed.** Residual fake-TCP/automatic-carrier CPU is about 1.3×; automatic delivery is 94 versus 96; clean-path baseline throughput and tail measurements remain short of the goal. Treat performance as preview quality |
| Platform hardening | Linux service/rollout packaging and Windows service path are statically tested and fixture-tested; live systemd and real-world upgrade paths are not verified here |
| Hardware | Desktop and mobile TUN implementations are not validated on physical hardware in this repository. iOS needs a signed tunnel entitlement to use the extension |
| Features | Experimental: per-path congestion control (`--cc on`), Look/TLS-record Look, obfs, multipath, CapHops/CapCarry. No feature is a censorship-bypass, anonymity or uptime guarantee |

See [Security & Privacy](security.md) for the threat model and [Development](development.md) for what CI proves.

## Related files

- [Release and packaging](../../packaging/README.md) — archives, installers, signing and CI.
- [Update feed contract](../../packaging/UPDATE-CONTRACT.md) — signed feed schema and staging rules.
- [Third-party notices](../../THIRD-PARTY-NOTICES.md) — dependencies and provenance.
- [License](../../LICENSE) — GNU AGPL-3.0-only.
