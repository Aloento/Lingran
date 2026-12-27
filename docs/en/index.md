# Tsubasa-Sharp Documentation

**English** | [简体中文](../zh-CN/index.md) · [Project README](../../README.md)

Tsubasa-Sharp is a self-hosted network tunnel. A client captures traffic as a raw-IP Layer 3 TUN device or exposes a local SOCKS5/HTTP proxy; an authenticated session carries it to a server you operate, and the server forwards allowed traffic to the Internet. This documentation describes **v0.7.0** and the authenticated v2 transport.

The compatibility target is upstream `tsubasa` `14fe23b6` / `yamabiko` `f1d997d` (v313.05). Tsubasa-Sharp is an independent C# implementation and vendors no upstream source. Functional tests and lab evidence define validation boundaries; the release makes no measured performance-parity claim.

**End of upstream compatibility:** v0.7.0 is the final Tsubasa-Sharp release with upstream compatibility. Later releases do not promise compatibility with the upstream Tsubasa protocol or wire surfaces.

## Documentation map

| Guide | Read it for |
| --- | --- |
| [Getting Started](getting-started.md) | A working server, desktop client and first tunnel |
| [Server](server.md) | `setup server`, the unified `serve` gateway, keyrings, control API and self-update host |
| [Linux kernel gateway](kernel-gateway.md) | Opt-in Linux TUN/forwarding/NAT backend, policy, transactions and cleanup |
| [Client](client.md) | Desktop capture modes, profiles, mobile and CLI TUN |
| [CLI Reference](cli.md) | Commands, options, control output and exit codes |
| [Configuration](configuration.md) | Strict server schema version 6, tuning, client profiles, capture preferences, recovery ledgers and update trust |
| [Protocol](protocol.md) | Authenticated v2 transport, carriers, capabilities, raw-IP, streams and limits |
| [Security & Privacy](security.md) | Secrets, trust boundaries, privileges, signing and data handling |
| [Development](development.md) | Build, test, structure, CI and release workflow |
| [Operations & Troubleshooting](operations.md) | Diagnostics, metrics, recovery, rollouts and common failures |

## What is in v0.7.0

- **Raw-IP Layer 3 TUN.** `tsubasa-sharp tun` creates an operating-system TUN device and carries complete IPv4/IPv6 TCP, UDP and ICMP packets through the authenticated transport. Desktop and mobile clients supply the OS packet interface.
- **One unified server.** `tsubasa-sharp serve` serves the raw-IP gateway and, when streams are enabled, the upstream-compatible reliable stream relay on one listener, keyring and session admission path.
- **Local proxies and forwarding.** `socks5` exposes a mixed SOCKS5/HTTP listener with CONNECT, HTTP forwarding and UDP ASSOCIATE; `http` is HTTP-only; `relay` is a forwarding exit or a measured `--next` middle. They carry streams over CapStream using the selected carrier.
- **Protocol and transport.** Public capabilities include CapPq, CapStream, CapDatagram, Cap310/Cap312, CapWaits and CapProbed. Optional CapAlong marks numbered FEC symbols, CapBack/CapTwoKeys/CapAnyCut serve Look (AnyCut reassembles TLS-record Look replies split at arbitrary peer MSS; peers without it receive the intact first 1400-byte prefix), CapHops/CapCarry serve relays and CapDatagramPacket carries stream datagrams; the opt-in mesh runtime uses a separate private capability. Hybrid ML-KEM-768 is mandatory, short headers are negotiated, and FEC/HARQ/reorder, path-MTU probing/calibration, native multipath and explicit tail repair belong to the data path.
- **Optional network forms.** UDP or an unreliable fake-TCP carrier, automatic carrier selection, PSK obfuscation, QUIC-shaped or TLS-record-shaped Look, extra paths, optional data-path congestion control and pacing, per-path timing scorecards, CapHops via a middle relay and CapCarry via `--via` / `--carry-listen`.
- **Gateway choices.** The default userspace gateway forwards TCP/UDP, resolves DNS and answers gateway-local ICMP echo. Linux `gateway.mode: kernel|auto` provides a kernel TUN/NAT backend with transactional setup, full-cone UDP, policy tables and crash-journal recovery.
- **Operations and updates.** `serve` has status, users, flows, guarded reload and, when enabled, signed self-update endpoints. Explicit `self-update` trials require operator-provided trust material and support confirmation, health evaluation, rollback and recovery; `settings describe --json` exposes the shared client/server tuning catalog. The `mesh` command group provides offline local identity, membership, map, invitation and share tools. The opt-in `serve --mesh DIR` host adds live signed map exchange and revocation through `GET /v1/mesh` (with `--control`); there is no mesh client runtime/UI, dataplane, DHT, hole punching or exit forwarding, and share limits are not enforced.
- **Desktop and mobile clients.** The desktop app offers TUN, System proxy and Local proxy, profile editing for routes, reconnect policy and supported profile tuning, and a Server workspace for the saved gateway mode, kernel gateway fields, tuning and firewall. It also has launch-only TUN policy overrides and server run overrides with a readiness check. Android and iOS use the raw-IP Transport client; neither is validated on physical hardware in this repository.

## Validation boundaries

| Area | v0.7.0 status |
| --- | --- |
| Wire compatibility | Reference target is upstream `tsubasa` `14fe23b6` / `yamabiko` `f1d997d` (v313.05); independent implementation, no upstream source vendored. Pin is not a blanket real-binary interoperability claim for every optional feature. Selected pinned Look interoperability scenarios, including multipath, pass |
| Performance | No measured performance-parity claim. Functional tests do not establish throughput, latency or CPU cost; optional carriers, congestion control and pacing are optional or diagnostic |
| Linux userspace lab | Real-machine runs in isolated network namespaces exercise the packaged client/server on real hosts, including terminal and DNS-sink checks. Coverage is not universal; see the [lab limitations](../../scripts/lab/README.md) |
| Kernel gateway and hardening | Linux kernel activation is covered by planners and unit tests, not that userspace lab. Service/rollout packaging and Windows service paths remain fixture/automated tested; live upgrades require operator validation |
| Hardware | Privileged TUN, fake-TCP and mobile packet-tunnel paths are not validated on every OS or physical device. iOS needs matching signing entitlements for its tunnel extension |
| Operational limits | Look, shape calibration, obfs, multipath and congestion control are optional. No feature is a censorship-bypass, anonymity or uptime guarantee |

See [Security & Privacy](security.md) for the threat model and [Development](development.md) for what CI proves.

## Related files

- [Release and packaging](../../packaging/README.md) — archives, installers, signing and CI.
- [Update feed contract](../../packaging/UPDATE-CONTRACT.md) — signed feed schema, staging and trial-update boundaries.
- [Third-party notices](../../THIRD-PARTY-NOTICES.md) — dependencies and provenance.
- [License](../../LICENSE) — GNU AGPL-3.0-only.
