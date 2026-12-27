# Protocol

**English** | [简体中文](../zh-CN/protocol.md) · [Project README](../../README.md)

v0.5.0 implements the **latest upstream-style v2 wire generation** rather than the project's former TSMS/1, TSLV/1 and private-capability protocols. The target is pinned upstream `tsubasa` `0fcb1e0` / `yamabiko` `f1d997d` (v312.25 generation). Tsubasa-Sharp v0.5.0 is an independent implementation; no upstream source is vendored in this release, and historical releases are not represented as clean-room. Pinning is a target statement, not a claim that every optional feature has passed real-binary interoperability testing.

<p align="center"><img src="../../assets/diagrams/architecture.svg" alt="Tsubasa-Sharp v0.5.0 data path: clients, latest transport, unified server and Internet" width="900" /></p>

## Layered data path

1. **Local entry.** Desktop/CLI `tun` and mobile clients read complete raw IPv4/IPv6 packets from an OS TUN device. `socks5` and `http` terminate local SOCKS5 and HTTP proxy requests and map TCP or UDP targets into the upstream stream layer. The desktop app offers the same three capture styles and no rule engine.
2. **Latest transport session.** The client establishes a version-2 authenticated session with the server using the public capabilities below. A raw-IP session exchanges raw packets as DATA/FRAG payloads; a proxy session negotiates CapStream and runs upstream stream packets over it. Both use the same admission, keys and carriers.
3. **Recovery and shaping.** The outer transport can apply FEC, NACK-driven HARQ, receive reordering, path-MTU calibration, multipath and optional experimental per-path congestion control/pacing. Stream traffic has its own reliable stream layer and is not governed by the outer FEC/reorder settings.
4. **Carrier and outer front.** All sessions use UDP or the unreliable raw-TCP-looking fake-TCP carrier. Optional PSK obfuscation or Look shapes individual datagrams/handshakes. A carrier is chosen for a session; there is no in-session UDP↔TCP migration guarantee.

## Latest-v2 session

- **Password to key.** The connection password is UTF-8 and stretched with Argon2id v1.3: three iterations, 64 MiB memory, parallelism 4, 32-byte output, fixed salt `tsubasa-psk-v1\0\0`. The result is the pre-shared key. The same password/credential must exist on both endpoints; a named peer has its own.
- **Handshake and transition.** Peers negotiate a transcript including capabilities and establish ephemeral X25519 material authenticated under the pre-shared key. Hybrid post-quantum key exchange then runs in phase 0 as ML-KEM-768 symbols; application traffic is not released until it succeeds. Session keys are derived with HKDF-SHA256 with role and transcript context. No non-PQ mode exists: `--pq off` is rejected and the old `postQuantum` server field is gone.
- **Packets.** Phase-1 traffic is protected with AES-256-GCM (16-byte tag), per-direction keys, nonces and replay windows. Cap312 negotiation switches to compact 8-byte short headers and short DATA/FEC frame forms where allowed. CapPq (0x1) and Cap312 (0x8000) are mandatory baseline capabilities.
- **Payload types.** Raw-IP sessions deliver validated IPv4/IPv6 datagrams as opaque application DATA/FRAG frames. Stream sessions carry opaque upstream stream-layer packets in STREAM frames controlled by CapStream; the transport does not inspect stream payloads. The obsolete private bits, TSMS/1 magic, TSLV/1 gateway framing, 0x100 relay datagram extension and old managed TUN pipeline are not part of this wire or CLI.

### Public capabilities

| Capability | Bit | v0.5.0 use |
| --- | --- | --- |
| CapPq | 0x1 | Mandatory ML-KEM-768 exchange on every current session |
| CapStream | 0x8 | Upstream reliable stream layer packets inside STREAM frames |
| CapDatagram | 0x10 | With CapStream: stream-layer UDP datagram connections (e.g. `udp:` targets) |
| CapCarry | 0x20 | Outer carried-session service on `relay --carry-listen`; consumed by `--via` |
| CapHops | 0x40 | Relay-middle measured hop reports for `relay --next` and `socks5/http --hops` |
| Cap310 | 0x180 | Both bits 7 and 8, upstream TALLY/AGAIN stream feedback; offered with CapStream |
| CapBack | 0x1000 | Look-owned resting/resume lifecycle; never advertised by plain transport |
| Cap312 | 0x8000 | Short headers and short frame forms; mandatory with CapPq |

An ordinary exit and its inner carried session offer `0x8199` (CapPq, CapStream, CapDatagram, Cap310, Cap312). A middle offers `0x81f9` (adding CapHops and CapCarry). An outer carry session offers `0x8021` (CapPq, CapCarry, Cap312); the carried inner session is still end-to-end `0x8199`. CapBack is negotiated only by Look fronts. Private capability bits from earlier Tsubasa-Sharp releases are removed.

## Carriers

### UDP

UDP is the baseline and is the only carrier on unsupported fake-TCP platforms. A UDP listener accepts plain latest packets and, per shared or named credential, PSK-obfuscated datagrams and QUIC Look handshakes. The server uses the credential/keyring to select the matching decode path. Extra local paths (`--paths`) repeat the same authenticated session over additional UDP sockets/ports.

### Fake-TCP (unreliable)

Fake-TCP emits TCP-looking IPv4 packets with a user-space sequence/ack state machine and an unreliable datagram payload: it provides no TCP reliability. It carries the same authenticated session.

- **Linux x64/arm64:** raw sockets and scoped RST suppression. Processes need `CAP_NET_RAW` and `CAP_NET_ADMIN` (or root); the carrier uses iptables or an nftables table for reset suppression. The packaged systemd unit grants these capabilities plus `AF_NETLINK`. Probe failure reports the missing prerequisite.
- **Windows x64:** Administrator rights and WinDivert 2.2.2 (`WinDivert.dll` and driver beside the executable). WinDivert intercepts and injects the raw TCP-looking IPv4 packets and their resets. Other RIDs do not ship it.
- **Unsupported:** Windows arm64 and macOS fail explicit fake-TCP with `E_TRANSPORT_UNSUPPORTED`; `auto` stays UDP there. No IPv6 endpoint is supported for fake-TCP.

`--carrier auto` (the default on proxy commands and stored profile carrier) starts UDP and, where fake-TCP is available, attaches a measured fake-TCP option and switches/falls back on its carrier judgement. `tun --transport auto` similarly prefers UDP, probes and can switch; it tries UDP for half its connect-timeout budget before making fake-TCP primary if needed, and keeps probing. Obfuscation sessions stay UDP. Look sessions stay UDP unless the carrier is explicitly `fake-tcp`. `serve` with `transport: auto` serves UDP always and adds fake-TCP on the same port when the IPv4 listen, platform and privileges allow; failure of the optional attachment leaves UDP running. An explicit unsupported choice fails. This is handshake/carrier measurement, not a guarantee against middlebox detection: fake-TCP is not TLS or an HTTP upgrade and there is no fallback protocol.

### Obfuscation (obfs)

`--obfs` wraps every UDP datagram with a 17-byte outer prefix/nonce and PSK-keyed AES-256-CTR encryption of the original transport datagram: `prefix[5] | nonce[12] | body`, exactly 17 bytes overhead. The five prefix bytes are decorative — random by default, or the TLS application-data-record pattern `17 03 03` plus a length for `tls`; `none` is zero/neutral. The receiver strips the header and body cryptographically; session keys and replay protection remain those of the latest session inside.

**The obfuscation wrapper has no authentication tag and is not authenticated encryption or TLS.** It hides packet content and decorates headers only; it does not hide sizes/timing. It requires matching shared key and prefix-agnostic decoding, consumes UDP only, and cannot be combined with Look. Use it only as an optional outer wrapper on top of the authenticated session, never as a replacement for it.

### Look and CapBack

`--look quic` selects the Look handshake. A client also supplies `--look-name NAME` (a DNS hostname used as the site/SNI in the synthetic ClientHello); a relay supplies `--look-site HOST:PORT`, a real HTTP/3 site to which UDP datagrams that do not carry this relay's Look handshake are passed. The server's Listen front distinguishes Look from ordinary traffic; this real-site forwarding is not a fallback for failed TLS/TCP sessions.

- **QUIC Look** runs over UDP: a synthetic Chrome/QUIC-like ClientHello/flight with hybrid X25519 + ML-KEM-768 key exchange, QUIC-shaped packets and a traffic shaper. It is not a real QUIC/TLS server.
- **TLS-record Look** runs over explicit fake-TCP: it uses the TLS-record-shaped front on that carrier. Obfuscation conflicts with both Look forms. `--look quic` with `auto` stays on UDP.
- **Shape file.** `relay --look quic --look-shape PATH` accepts schemaVersion 1 calibration JSON. The first valid sample sets the server first-flight datagram sizes, packet classes and padding; `afterMs` values are validated but not applied as send delays. With no shape file the first server flight is two 1250-byte datagrams (Initial carrying ACK + ServerHello, Handshake carrying the hybrid reply). There is no automatic site-shape probing.
- **CapBack rest/resume.** A Look session offers CapBack 0x1000 by default. After 29 seconds with no open stream/UDP application activity it may enter rest, retaining authenticated phase-one keys, counters, replay state and path measurements. The next stream/UDP flow opens a fresh Back look flow that resumes the same session without a fresh application handshake. Plain and obfuscated sessions never rest or advertise CapBack. Closing/expiry of the resting state ends the session.

Look, shape calibration and resting are preview features. They are distinct from a production circumvention guarantee and have no TLS/TCP Listen fallback.

## Optional transport machinery

- **FEC.** Outer FEC groups session packets into generations. The sender adds up to `fecRepairs` repair symbols to `fecGeneration` source units (1–256, repairs 0–64) using GF(256) coding. A partial generation flushes on the configured flush timer. FEC consumes bandwidth and adds encode/decode state; it is not a throughput guarantee. `--fec auto` selects the profile policy, `--fec off` disables it; `--fec-repairs`, `--fec-generation`, `--fec-flush-ms` override. HARQ needs repairs greater than zero.
- **HARQ and reorder.** HARQ sends authenticated NACKs for missing source packets and can emit fresh repairs from retained generations. Reorder receives packets after FEC/loss recovery into a bounded ring (default depth 256, hold 40 ms; `--reorder-hold-ms`/`--reorder-depth` on `tun`). Both are options for raw-IP/transport traffic; they are independent of the stream layer's own reliability. FEC/HARQ/reorder profile fields are ignored with a warning on proxy stream commands.
- **Multipath.** `--paths N` (1–16) opens additional local paths for the same server endpoint. Plain/obfuscated UDP paths, QUIC Look, TLS-record Look over fake-TCP and automatic plain-mode fake-TCP shadow paths follow their respective rules; Look rejects more than one path. Paths are authenticated as one session and scheduled per path; they are not anonymity or link aggregation. `--hops` (proxy commands) requests CapHops reports from a `relay --next` middle; `--next` forwards streams, UDP targets and raw IP toward the next hop.
- **Carry chains.** `relay --carry-listen HOST:FIRST-LAST --carry-password PW` keeps its ordinary exit on `--listen` and opens outer CapCarry listeners on a UDP port range. The outer session authenticates with the carry password (distinct from exit), advertises CapPq+CapCarry+Cap312, and carries inner `0x8199` sessions end-to-end to the exit credential. `socks5/http --via HOST:PORT --via-password PW` selects this outer hop instead of `--server`; the inner connection password remains the exit credential. The outer hop is plain or obfuscated UDP only at present: no Look, hops or fake-TCP outer chain. `--carry-listen` cannot combine with `--look` or `--next`.
- **PMTU calibration.** Transport options enable path-MTU calibration and discovery by default (inner MTU baseline 1380 at the raw-IP transport; TUN MTU configurable up to that). Calibration probes and diagnostic counters feed the path scorecard (`tun --report`). This is preview machinery and not a guarantee that every path reaches the nominal MTU.
- **Congestion control (experimental).** `--cc on` on `tun` or `serve` enables the upstream-style per-path congestion controller and pacer for the session: delivery-rate, RTT, queueing delay and loss estimates drive bounded queues and pacing. It is **off by default**, needs both endpoints to enable it, and is set by invocation rather than config; restart to change. It is not a fix for the unpassed v1.0.0 performance gate.

## Raw-IP Layer 3 TUN

A raw-IP client uses the same latest-v2 transport and session admission as the server's stream clients, but opens no streams. The OS TUN adapter supplies complete IPv4/IPv6 packets. IPv4/IPv6 TCP, UDP and ICMP packets are carried unchanged as raw application datagrams (DATA/FRAG), not proxied by a user-space TCP stack. The latest raw-IP client and server gateway validate packet length/version, source ownership and declared client prefixes, destination allowlists, TTL and limits.

On the server, the gateway admits the authenticated credential, maps its declared `/32` or `/128` sources and forwards allowed TCP/UDP flows (user-space NAT), serves local DNS from configured upstreams, and answers ICMP echo only for its own `localAddresses`. Other ICMP, unsupported protocols, spoofed sources, disallowed destinations and oversized packets are dropped. Client IPv6 `auto` performs a gateway-local ICMPv6 echo probe before using IPv6; IPv6 failure rolls back to leak-block routes while IPv4 proceeds. IPv4-only operation is supported with client `--ipv6 off` and/or server `enableIpv6: false`.

The mobile apps use the latest raw-IP client over UDP/UDP-only Transport, not the former managed stack. They have not been validated on physical hardware here. Desktop TUN and the server gateway are distinct from the stream relay used by `socks5`/`http`; one unified server carries both when streams are on.

## Stream relay, SOCKS5 and HTTP

For `socks5` and `http`, the latest transport exposes CapStream, CapDatagram and Cap310 to the upstream stream layer. TCP targets use stream connections; `udp:` targets use stream datagrams where the server offers CapDatagram. The relay resolves target host names and opens outbound TCP/UDP flows; local proxy clients do not resolve targets. Stream packets are already inside the authenticated, AEAD-protected transport. The stream layer supplies its own reliability, flow control, FEC/repair, pacing and congestion behaviour; outer profile FEC/HARQ/reorder fields are not applied, though outer carrier and FEC framing can still protect transport packets carrying streams.

Local protocol handling is separate from the wire: SOCKS5 CONNECT and UDP ASSOCIATE, HTTP CONNECT/absolute-form forwarding, chunked bodies and Upgrade/101 are implemented locally; TLS is not intercepted, so TLS security remains end-to-end between the destination application and server. HTTP proxy requests are not covered by SOCKS5 username/password authentication. The local listener is unauthenticated by design; bind loopback.

## Compatibility and validation boundaries

- **Wire version.** Earlier Tsubasa-Sharp releases and documents targeted a different stack (TSMS/1, TSLV/1, CapTsm and private capabilities, reliable fake-TCP, old normal TUN/gVisor). None of those peers, configs, profiles or commands are compatible with v0.5.0. No migration shim exists.
- **Upstream targets.** Capability values and naming follow the pinned upstream generation. This release does not repeat older releases' interoperability measurements; the reproducible harnesses under `scripts/interop` are development tools, not a CI guarantee for every Look, obfs, fake-TCP, multipath, carry, CC or TUN combination.
- **Measured performance gate.** v0.5.0 is a preview. The v1.0.0 measured-performance gate **has not passed**: residual fake-TCP/auto CPU is about 1.3×, automatic delivery is 94 versus 96, and clean-path baseline throughput and tail measurements remain short of the target. Functional correctness tests do not replace those measurements.
- **Hardware and deployment.** Routing/DNS mutation, privileged desktop TUN, fake-TCP on real networks, mobile hardware and iOS entitlement signing are not validated on physical hardware here. Server/admin lifecycle is statically and fixture tested; validate in your environment before relying on it.

See [Security & Privacy](security.md) for guarantees and secret handling, and [Operations & Troubleshooting](operations.md) for diagnostics.
