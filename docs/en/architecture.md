# Architecture

**English** | [简体中文](../zh-CN/architecture.md) · [Documentation index](index.md)

## Overview

Tsubasa-Sharp separates transport carriers from the host logic that uses them. The only carrier wired in v1 is **QUIC-STREAM/1** (`ts1-quic-stream/1`): a dedicated QUIC v1 + TLS 1.3 listener and client exit over native MsQuic, carrying one reliable TCP exit flow per client bidirectional stream and, when both peers opt in, an optional best-effort RFC 9221 DATAGRAM UDP exit on a `0x02`-tagged reliable control stream with sibling datagrams. Policy, entry, DNS, configuration, auth and platform libraries do not depend on a specific carrier. The old TS1 session/runtime, the HTTP-lane stack (`HttpLane`, `HttpLane.Hosting`, `HttpLane.Bond`, `ClientHost.Http2`, `Exit.Hosting`) and their tests were removed; there is no legacy-carrier switch or fallback.

## Planes and projects

| Plane | Projects | Responsibility |
| :--- | :--- | :--- |
| **Entry and client host** | `Entry`, `ClientHost`, `QuicStreams` | `Entry` terminates loopback SOCKS5/HTTP CONNECT and opt-in SOCKS5 UDP ASSOCIATE. `ClientHost` evaluates compiled policy with matching TCP/UDP transport facts, performs explicit custom DNS for domain targets, tracks live exit health and drives an injected `IClientHostDirectTcpExit` plus optional `IClientHostDirectUdpExit`. `QuicStreams` implements that direct TCP exit and optional DATAGRAM UDP exit over `ts1-quic-stream/1` and composes the thin host (`QuicStreamClientHostComposer`). |
| **Exit contracts and connectors** | `Exit` | Version 1 numeric TCP/UDP wire codecs (`TcpExitProtocol`, `UdpExitProtocol`), authorizer interfaces, connector contracts and socket connectors (`SocketTcpExitConnector`, `SocketUdpExitConnector`). |
| **Server and persistence** | `ServerHost`, `Cover`, `Auth`, `Acme`, `Acme.Hosting`, `QuicStreams` | `ServerHost` runs the HTTPS cover site, bearer-token lifecycle, optional ACME lifecycle and the optional separate QUIC-STREAM/1 listener (`QuicStreamServerHost`). Scalar state is persisted as atomic JSON files. |
| **Configuration and identity data** | `Config`, `Nodes` | Strict version-1 configuration parsing/validation/writing (`quicStream`, `exitAllowRule`-based TCP `allow` and optional independent UDP `udpExit.allow` lists, client `enableDatagrams` default `false`) and node/credential/snapshot schema models. |
| **Policy, rule sets, DNS** | `Policy`, `Policy.Data`, `RuleSets`, `RuleSets.Data`, `Dns.Protocol`, `Dns.Host`, `Dns.System` | Deterministic policy evaluation, pinned rule-set bundle/compiler/store/feed, DNS wire protocols and in-process host resolution. |
| **Platform** | `Platform`, `Platform.Windows`, `Platform.Linux`, `Platform.MacOS`, `SystemProxy.*`, `Tun.*`, `Tun.Host`, `SplitTun` | Platform abstractions, TUN planners and route backends, the opt-in Windows TUN foreground host slice, transactional system-proxy adapters and Linux system tuning. TUN is wired only into the explicit Windows CLI opt-in; no live Wintun/OS validation is claimed. |
| **Diagnostics and desktop** | `Diagnostics`, `Diagnostics.Host`, `Desktop.Runtime`, `Desktop` | 25-check diagnostics catalog and adapters; Avalonia shell and its in-process runtime. The runtime composes the same `QuicStreamClientHostComposer` as the CLI. |
| **Retained models** | `Relay`, `Gateway`, `MsQuic`, `MsQuic.Hosting` | Relay envelopes/topology/identifiers/share-grant authorization; Gateway L3 policy/flow models; `MsQuicConnectionStatisticsSnapshot`; five shared MsQuic host helpers. Their old runtimes/adapters were removed. |

## Request flow: CLI and desktop to TCP exit

```
Application
  │  SOCKS5 CONNECT / HTTP CONNECT / opt-in SOCKS5 UDP ASSOCIATE (loopback)
  ▼
Entry  ──►  ClientHost (policy rules/rule sets, custom DNS for domain targets,
                         live exit health, failover for new flows)
              │  injected IClientHostDirectTcpExit (+ optional UDP capability)
              ▼
         QuicStreams: QuicStreamExitSession
              │  QUIC v1 + TLS 1.3, ALPN ts1-quic-stream/1
              │  stream 0: TS1Q bearer frame → 1-byte reply
              │  TCP: untagged bidi stream, TcpExitProtocol open/status + relay bytes
              │  UDP (opt-in RFC 9221): 0x02-tagged bidi control open/status
              │      + sibling DATAGRAMs (flow_id | version=1 | kind=0x02 | payload)
              ▼
         ServerHost: QuicStreamServerHost
              │  separate MsQuic listener, current cover certificate per new handshake
              │  bearer admission against the token store
              ▼
         Exit: TcpExitProtocol or UdpExitProtocol, allowlist authorizer,
               SocketTcpExitConnector or SocketUdpExitConnector
              ▼
         Destination (numeric TCP or UDP)
```

Key properties:

- **One exit flow per QUIC stream.** Client stream 0 performs bearer admission before any exit request. The server bounds inbound bidirectional streams and concurrent flows per connection. TLS 1.3 is mandatory and 0-RTT is disabled. RFC 9221 DATAGRAM is opt-in and disabled unless both peers enable it; the UDP control stream starts with `0x02` followed by the unchanged `UdpExitProtocol` open (10/22 bytes).
- **Carrier-neutral contracts.** `ClientHost` talks to `IClientHostDirectTcpExit` (and optional `IClientHostDirectUdpExit`); the thin exit session talks to `TcpExitProtocol` / `UdpExitProtocol`, `ITcpExitAuthorizer` / `IUdpExitAuthorizer` and `ITcpExitConnector` / `IUdpExitConnector`. There is exactly one carrier composition in CLI, server and Desktop.
- **Policy before connection.** A permitted target rule and a selected exit must both exist. Domain TCP and UDP targets are admitted by domain with the matching transport facts, then each resolved A/AAAA address is re-evaluated before use. There is no direct fallback and no OS-resolver fallback when custom DNS is chosen.
- **Live health drives new flows only.** Exit health is refreshed from the runtime exit; failover applies to new flows, never mid-flow reroute.
- **UDP DATAGRAM is optional and fail closed.** SOCKS5 UDP ASSOCIATE is available only when the composed direct exit negotiated RFC 9221 DATAGRAM (client `quicStream.enableDatagrams: true` default `false`, server `quicStream.udpExit.allow`; both required); otherwise it is refused/unavailable. The server uses the independent UDP allowlist and `SocketUdpExitConnector`; UDP opens return `UdpExitProtocol` status values on the reliable `0x02` control stream, while payloads travel in sibling DATAGRAMs with a 6-byte header (`big-endian u32 flow_id | u8 version=1 | u8 kind=0x02 | payload`) and `flow_id` equal to the control stream id. Invalid/unknown/pre-admission/unestablished datagrams are dropped; payloads above `min(65507, MaxDatagramSendSize - 6)` are dropped or rejected without splitting. It is best effort: no ordering, retransmission, deduplication, fragmentation, FEC or reliable-stream fallback. Bounds default to 32 pre-admission datagrams (drained/discarded), 16 pending datagrams per flow, 5 s open/auth, 10 s connect, 60 s idle, 5 min max lifetime and 5 s cleanup, sharing TCP flow caps. Linux high-throughput deployments need the operator to set `net.core.rmem_max >= 32 MiB`; MsQuic sets `SO_RCVBUF` itself and the product never mutates sysctls.

## Opt-in Windows TUN request flow

Applications send IPv4 TCP through a Wintun adapter whose MTU, address and capture/bypass routes are applied as a journaled SplitTun transaction. `TunPipeline` (IPv4 only, DNS interception and protected-destination forwarding off) hands admitted TCP packets to `VpnHoodTcpTerminator`, which calls `WindowsTunHostOptions.OpenTcpFlow`. The CLI wires that callback to `ClientHost.DispatchTunTcpAsync`, so every flow is evaluated by the same compiled policy and uses the same selected, healthy connected QUIC-STREAM/1 exit as TCP entry. UDP (including UDP/53), ICMP, fragments, IPv6 and protected destinations are dropped. Local addresses, broadcasts, relay endpoints and private defaults outside explicit capture stay bypassed. Normal stop/cancel rolls the transaction back while the adapter is open; a durable exclusive-lock journal supports startup recovery and retains failed rollbacks. No live Wintun or elevated route mutation is tested.

## Server composition

`ServerHost` composes `Cover` (Kestrel HTTPS) with `Auth` and optionally `Acme.Hosting`. When `ServerConfig.quicStream` is present, `QuicStreamServerHost` starts a **separate** MsQuic listener beside the cover server, sharing the token store and selecting the cover host's current certificate snapshot for each new QUIC handshake. A certificate reload updates new QUIC handshakes without restarting the listener; established connections keep their negotiated certificate. It validates `bind`/`port`/`tokenStoreDirectory`/`allow`, optionally validates `udpExit.allow` (which enables DATAGRAM and maps to the independent UDP authorizer), enforces the flow, UDP queue and receive-window bounds, and cleans up the listener and certificate copies on stop. `quicStream` conflicts with `--tls12-compatibility`. Without `quicStream` the host serves only the cover site. The legacy `httpLane` configuration branch and HTTP-lane hosting branches are gone.

## Configuration and storage

- `TsubasaSharp.Config` parses strict version-1 JSON: unknown or duplicate fields fail. It owns `quicStream` models (including optional `udpExit` and client `enableDatagrams`) and the shared exit allow-rule/allow-port validation used by the thin listener; HTTP-lane records and branches were removed.
- `TsubasaSharp.Auth` owns bearer-token issue, list, revoke and rotate, stored atomically under the configured token directory. Keys are unencrypted at rest in the current pre-release.
- `TsubasaSharp.RuleSets` owns a deterministic compiler/matcher, a pinned 16-set built-in bundle, a validated single-writer store and a feed scheduler; updates apply after restart. The feed relies on GitHub HTTPS and digests and has no offline publisher signature.
- `TsubasaSharp.Nodes` keeps product-schema names such as `Ts1Credential` and snapshot models; it is not a P-256 account system and is not a legacy carrier dependency.

## Removed runtimes and cross-cutting constraints

- **Removed:** `TsubasaSharp.TS1` and `TsubasaSharp.Session` (plus tests), `HttpLane`, `HttpLane.Hosting`, `HttpLane.Bond`, `ClientHost.Http2`, `Exit.Hosting`, old MsQuic carrier/host APIs (`MsQuicTs1Carrier`, `MsQuicTs1HybridPacketRouter`, datagram helpers, old `MsQuicServerHost`, MsQuic.Hosting host classes), `TcpExitService`, `UdpExitService`, `ExitFlowKindRegistry`, `ClientHostTcpFlow`, `ClientHostUdpFlow`, Relay hop/endpoint runtime (`RelayHopNode`, `RelayEndpoints`, `IRelayPeerAuthenticator`), and `GatewayL3Adapter`.
- **Kept seams:** `TcpExitProtocol`, `SocketTcpExitConnector`, `TcpExitContracts` authorizer/connector interfaces (including `IUdpExit*`), `UdpExitProtocol`, Config `quicStream` models, and the five shared MsQuic helpers (`MsQuicHostTimeouts`, `MsQuicHostRuntime`, `MsQuicHostBindingException`, `MsQuicStrictCertificateValidator`, `MsQuicHostProtocol`).
- **No runtime for Relay/Gateway:** only envelopes, topology, identifiers, share-grant authorization and L3 policy/flow models remain; there is no runnable relay hop or packet-forwarding gateway.
- **Platform features are explicit opt-ins:** the Windows TUN slice can be composed only by `run --tun-adapter <name> --tun-state-dir <dir>` (see [Windows TUN host slice](windows-tun.md)); default CLI/Desktop paths still reject `tun`, and nothing mutates OS state implicitly. System-proxy apply/restore and Linux `network-tuning` remain separate explicit per-run/administrator commands.

## Related documentation

- [Module reference](modules.md) — every project by role
- [Project status](status.md) — capability matrix and evidence
- [Security model](security.md) — trust boundaries and limits
- [Development and testing](development.md) — build and tests
- [Documentation index](index.md) · [README](../../README.md)

---

**English** | [简体中文](../zh-CN/architecture.md)
