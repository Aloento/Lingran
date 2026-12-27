# Protocol

**English** | [简体中文](../zh-CN/protocol.md) · [Project README](../../README.md)

v0.7.0 implements the **authenticated upstream-style v2 wire format** described here. The compatibility reference is pinned upstream `tsubasa` `14fe23b6` / `yamabiko` `f1d997d` (v313.05). Tsubasa-Sharp is an independent implementation; no upstream source is vendored in this release. Pinning identifies the reference target and does not claim that every optional feature has passed real-binary interoperability testing.

<p align="center"><img src="../../assets/diagrams/architecture.svg" alt="Tsubasa-Sharp v0.7.0 data path: clients, authenticated transport, unified server and Internet" width="900" /></p>

## Layered data path

1. **Local entry.** Desktop/CLI `tun` and mobile clients read complete raw IPv4/IPv6 packets from an OS TUN device. `socks5` and `http` terminate local SOCKS5 and HTTP proxy requests and map TCP or UDP targets into the upstream stream layer. The desktop app offers the same three capture styles and no rule engine.
2. **Authenticated transport session.** The client establishes a version-2 authenticated session with the server using the public capabilities below. A raw-IP session exchanges raw packets as DATA/FRAG payloads; a proxy session negotiates CapStream and runs upstream stream packets over it. Both use the same admission, keys and carriers.
3. **Recovery and shaping.** The outer transport can apply FEC, NACK-driven HARQ, receive reordering, path-MTU calibration, multipath and optional per-path congestion control/pacing. Stream traffic has its own reliable stream layer and is not governed by the outer FEC/reorder settings.
4. **Carrier and outer front.** All sessions use UDP or the unreliable raw-TCP-looking fake-TCP carrier. Optional PSK obfuscation or Look shapes individual datagrams/handshakes. A carrier is chosen for a session; there is no in-session UDP↔TCP migration guarantee.

## Authenticated v2 session

- **Password to key.** The connection password is UTF-8 and stretched with Argon2id v1.3: three iterations, 64 MiB memory, parallelism 4, 32-byte output, fixed salt `tsubasa-psk-v1\0\0`. The result is the pre-shared key. The same password/credential must exist on both endpoints; a named peer has its own.
- **Handshake and transition.** Peers negotiate a transcript including capabilities and establish ephemeral X25519 material authenticated under the pre-shared key. Hybrid post-quantum key exchange then runs in phase 0 as ML-KEM-768 symbols; application traffic is not released until it succeeds. Session keys are derived with HKDF-SHA256 with role and transcript context. Hybrid post-quantum exchange is mandatory.
- **Packets.** Phase-1 traffic is protected with AES-256-GCM (16-byte tag), per-direction keys, nonces and replay windows. Cap312 negotiation switches to compact 8-byte short headers and short DATA/FEC frame forms where allowed. CapPq (0x1) and Cap312 (0x8000) are mandatory baseline capabilities.
- **Payload types.** Raw-IP sessions deliver validated IPv4/IPv6 datagrams as opaque application DATA/FRAG frames. Stream sessions carry opaque upstream stream-layer packets in STREAM frames controlled by CapStream; the transport does not inspect stream payloads.

### Public capabilities

| Capability | Bit | v0.7.0 use |
| --- | --- | --- |
| CapPq | 0x1 | Mandatory ML-KEM-768 exchange on every current session |
| CapStream | 0x8 | Upstream reliable stream layer packets inside STREAM frames |
| CapDatagram | 0x10 | With CapStream: stream UDP datagram service; required for CapDatagramPacket and the base for stream-layer DATAGRAM fallback |
| CapCarry | 0x20 | Outer carried-session service on `relay --carry-listen`; consumed by `--via` |
| CapHops | 0x40 | Relay-middle measured hop reports for `relay --next` and `socks5/http --hops` |
| Cap310 | 0x180 | Both bits 7 and 8, upstream TALLY/AGAIN stream feedback; offered with CapStream |
| CapWaits | 0x40000 | With CapStream: an idle session enters silent wait instead of timing out, retaining streams while the sleeping peer returns; authenticated packets wake the same session |
| CapBack | 0x1000 | Look-owned resting/resume lifecycle; extra Look paths join as Back flows; never advertised by plain transport |
| Cap312 | 0x8000 | Short headers and short frame forms; mandatory with CapPq |
| CapTwoKeys | 0x10000 | Look clients use the hybrid repeated-share hello on first contact, learn this bit from the authenticated reply, then send an independent X25519 share alongside the hybrid share in later hellos |
| CapAlong | 0x20000 | Offered when outer FEC is enabled: numbered source/repair symbols spanning packets, came reports and bounded repair requests replace generation FEC when both peers negotiate it |
| CapDatagramPacket | 0x80000 | With CapStream and CapDatagram: UDP stream datagrams travel as ordinary outer DATA/FRAG; fall back to stream-layer DATAGRAM without it |
| CapProbed | 0x200000 | PMTU PROBE reports carry a 128-bit came bitmap and drive probe retry and sending-size caps; offered by default |

The upstream-implemented public mask is `0x248199` (CapPq, CapStream, CapDatagram, Cap310, Cap312, CapWaits and CapProbed). Offered masks depend on enabled features. With default unified server settings, an ordinary stream exit and the carried inner proxy session offer `0x2c8199`: the public mask plus CapDatagramPacket. A default middle offers `0x2c81f9`, adding CapHops and CapCarry. An outer CapCarry session has base capabilities `0x8021` (CapPq, CapCarry, Cap312) and offers `0x28021` with default probing; its carried inner session uses its own end-to-end stream capabilities. Look adds CapBack and CapTwoKeys. Turning CapWaits off omits `0x40000`; FEC adds CapAlong; enabling probing adds `0x200000` where not already present. CapAnyCut (`0x100000`) is recognized but not advertised.

`CapMesh` is a separate TsubasaSharp-local private bit (bit 37, `0x2000000000`) for opt-in MAP/VIA mesh exchange. Upstream v313.05 defines no mesh session capability. The server enables it only for `serve --mesh DIR`; mesh frames and held/seen-from fields are exchanged only when both ends negotiate this bit, and offline `mesh` commands never open a network connection.

## Carriers

### UDP

UDP is the baseline and is the only carrier on unsupported fake-TCP platforms. A UDP listener accepts plain protocol packets and, per shared or named credential, PSK-obfuscated datagrams and QUIC Look handshakes. The server uses the credential/keyring to select the matching decode path. Extra local paths (`--paths`) repeat the same authenticated session over additional UDP sockets/ports.

### Fake-TCP (unreliable)

Fake-TCP emits TCP-looking IPv4 packets with a user-space sequence/ack state machine and an unreliable datagram payload: it provides no TCP reliability. It carries the same authenticated session.

- **Linux x64/arm64:** raw sockets and scoped RST suppression. Processes need `CAP_NET_RAW` and `CAP_NET_ADMIN` (or root); the carrier uses iptables or an nftables table for reset suppression. The packaged systemd unit grants these capabilities plus `AF_NETLINK`. Probe failure reports the missing prerequisite.
- **Windows x64:** Administrator rights and WinDivert 2.2.2 (`WinDivert.dll` and driver beside the executable). WinDivert intercepts and injects the raw TCP-looking IPv4 packets and their resets. Other RIDs do not ship it.
- **Unsupported:** Windows arm64 and macOS fail explicit fake-TCP with `E_TRANSPORT_UNSUPPORTED`; `auto` stays UDP there. No IPv6 endpoint is supported for fake-TCP.

`--carrier auto` (the default on proxy commands and stored profile carrier) starts UDP and, where fake-TCP is available, attaches a measured fake-TCP option and switches/falls back on its carrier judgement. `tun --transport auto` similarly prefers UDP, probes and can switch; it tries UDP for half its connect-timeout budget before making fake-TCP primary if needed, and keeps probing. Obfuscation sessions stay UDP. Look sessions stay UDP unless the carrier is explicitly `fake-tcp`. `serve` with `transport: auto` serves UDP always and adds fake-TCP on the same port when the IPv4 listen, platform and privileges allow; failure of the optional attachment leaves UDP running. An explicit unsupported choice fails. This is handshake/carrier measurement, not a guarantee against middlebox detection: fake-TCP is not TLS or an HTTP upgrade and there is no fallback protocol.

### Obfuscation (obfs)

`--obfs` wraps every UDP datagram with a 17-byte outer prefix/nonce and PSK-keyed AES-256-CTR encryption of the original transport datagram: `prefix[5] | nonce[12] | body`, exactly 17 bytes overhead. The five prefix bytes are decorative. `random` fills them randomly but resamples the prefix when its first bytes would begin with a TLS application-data-record header (`17 03 03`); `auto` resolves to that wire-safe style (or TLS-record style for TLS-record Look); `tls` writes the TLS application-data-record pattern plus a length; `none` is neutral. The receiver strips 17 bytes, ignores prefix style, and decrypts the body; session keys and replay protection remain those of the authenticated v2 session inside.

**The obfuscation wrapper has no authentication tag and is not authenticated encryption or TLS.** It hides packet content and decorates headers only; it does not hide sizes/timing. It requires matching shared key and prefix-agnostic decoding, consumes UDP only, and cannot be combined with Look. Use it only as an optional outer wrapper on top of the authenticated session, never as a replacement for it.

### Look and CapBack

`--look quic` selects the Look handshake. A client also supplies `--look-name NAME` (a DNS hostname used as the site/SNI in the synthetic ClientHello); a relay supplies `--look-site HOST:PORT`, a real HTTP/3 site to which UDP datagrams that do not carry this relay's Look handshake are passed. The server's Listen front distinguishes Look from ordinary traffic; this real-site forwarding is not a fallback for failed TLS/TCP sessions.

- **QUIC Look** runs over UDP: a synthetic Chrome/QUIC-like ClientHello/flight with hybrid X25519 + ML-KEM-768 key exchange, QUIC-shaped packets and a traffic shaper. It is not a real QUIC/TLS server.
- **TLS-record Look** runs over explicit fake-TCP: it uses the TLS-record-shaped front on that carrier. Obfuscation conflicts with both Look forms. `--look quic` with `auto` stays on UDP.
- **Shape file.** `relay --look quic --look-shape PATH` accepts schemaVersion 1 calibration JSON. The first valid sample sets the server first-flight datagram sizes, packet classes and padding; `afterMs` values are validated but not applied as send delays. With no shape file the first server flight is two 1250-byte datagrams (Initial carrying ACK + ServerHello, Handshake carrying the hybrid reply). There is no automatic site-shape probing.
- **CapTwoKeys key shares.** Both QUIC Look and TLS-record Look implement CapTwoKeys. First contact uses the hybrid repeated-share hello; the client learns the bit from the authenticated server reply. Later hellos to that server carry an independent X25519 share alongside the hybrid share. This is independent of CapBack resting.
- **CapBack rest/resume.** A Look session offers CapBack 0x1000 by default. After 29 seconds with no open stream/UDP application activity it may enter rest, retaining authenticated phase-one keys, counters, replay state and path measurements. The next stream/UDP flow opens a fresh Back look flow that resumes the same session without a fresh application handshake. Plain and obfuscated sessions never rest or advertise CapBack. Closing/expiry of the resting state ends the session.

Look, shape calibration and resting are optional features. They do not provide a production circumvention guarantee and have no TLS/TCP Listen fallback.

## Optional transport machinery

- **CapWaits and session retention.** CapWaits is offered with CapStream by default. After the ordinary idle interval (120 seconds by default) with no peer packet, both ends stay in a silent wait rather than resetting streams; the wait lasts one day after the last authenticated packet from the peer. The sender is silent during the wait, and an authenticated packet resumes the same session, keys and streams without a new handshake. `KEEPALIVE 2|anew` ends the session gracefully. This wait has a separate retention period from Look CapBack rest and from server rest after a carrier loss (`tuning.restRetentionSeconds`, default 86400, `restOnCarrierLoss`, and `maxRetainedSessions`, default 64).
- **FEC.** Outer FEC with CapAlong uses numbered source and repair symbols spanning packets: linear-code repair combinations let the receiver solve missing symbols, came reports report which numbered counters arrived, and repair requests are bounded. Long clean runs reduce repair traffic and old frames are retired. With FEC enabled but CapAlong not negotiated, the transport uses generation FEC: the sender adds up to `fecRepairs` repair symbols to `fecGeneration` source units (1–256, repairs 0–64) using GF(256) coding, and a partial generation flushes on the configured timer. FEC consumes bandwidth and adds encode/decode state; it is not a throughput guarantee. `--fec auto` selects the profile policy, `--fec off` disables it; `--fec-repairs`, `--fec-generation`, `--fec-flush-ms` override. HARQ needs repairs greater than zero.
- **HARQ and reorder.** HARQ sends authenticated NACKs for missing source packets and can emit fresh repairs from retained generations. Reorder receives packets after FEC/loss recovery into a bounded ring (default depth 256, hold 40 ms; `--reorder-hold-ms`/`--reorder-depth` on `tun`). Both are options for raw-IP/transport traffic; they are independent of the stream layer's own reliability. FEC/HARQ/reorder profile fields are ignored with a warning on proxy stream commands.
- **Multipath.** `--paths N` (1–16) opens additional local paths for the same server endpoint. Plain/obfuscated UDP paths, QUIC Look, TLS-record Look over fake-TCP and automatic plain-mode fake-TCP shadow paths follow their respective rules. Proxy stream commands accept multiple Look paths: extra QUIC or TLS-record Look paths join as Look Back flows when CapBack is negotiated. Raw-IP `tun` accepts only one Look path. Paths are authenticated as one session and scheduled per path; they are not anonymity or link aggregation. `--hops` (proxy commands) requests CapHops reports from a `relay --next` middle; `--next` forwards streams, UDP targets and raw IP toward the next hop.
- **Carry chains.** `relay --carry-listen HOST:FIRST-LAST --carry-password PW` keeps its ordinary exit on `--listen` and opens outer CapCarry listeners on a UDP port range. The outer session authenticates with the carry password (distinct from exit), advertises CapPq+CapCarry+Cap312 (plus CapProbed by default), and carries inner stream sessions (default offered mask `0x2c8199`) end-to-end to the exit credential. `socks5/http --via HOST:PORT --via-password PW` selects this outer hop instead of `--server`; the inner connection password remains the exit credential. The outer hop is plain or obfuscated UDP only at present: no Look, hops or fake-TCP outer chain. `--carry-listen` cannot combine with `--look` or `--next`.
- **PMTU calibration and probing.** Path-MTU calibration and discovery are enabled by default (inner MTU baseline 1380 at the raw-IP transport; TUN MTU configurable up to that). With CapProbed, a sender whose largest datagrams vanish can issue an unsolicited PROBE round (`0xffffffff`) with eight ascending wire sizes from half the largest failed size to that size. A report carries the latest 128 probe counters as a 128-bit came bitmap. The tracker allows at most three rounds per path with a two-second active timeout and cooldown; the longest arriving probe caps later sends, and no arrival leaves the size unchanged. Without CapProbed, reports omit the bitmap and three vanished reports lower the ceiling to 1220 bytes. `--report` on `tun`, `socks5` and `http` prints a measured path scorecard (RTT, queue, variation, loss before repair, delivered/rebuilt counts and rates; unavailable measurements print as gaps). Tracker and loopback tests do not establish recovery on every lossy network, and the scorecard is diagnostic, not a throughput guarantee.
- **Congestion control (optional).** `--cc on|off` on `tun`, `serve`, `socks5` and `http` opts into the upstream-style per-path congestion controller and pacer for application datagrams: delivery-rate, RTT, queueing delay and loss estimates drive pacing with a bounded queue (256 datagrams, 1 MiB, 50 ms maximum wait; drops when full). Reliable streams bypass the application pacer. Carried sessions pace on their inner transport. It is **off by default**, needs both endpoints to enable it, and is set by invocation rather than config; restart to change. It is optional and does not establish measured performance parity.

## Raw-IP Layer 3 TUN

A raw-IP client uses the same v2 transport and session admission as the server's stream clients, but opens no streams. The OS TUN adapter supplies complete IPv4/IPv6 packets. IPv4/IPv6 TCP, UDP and ICMP packets are carried unchanged as raw application datagrams (DATA/FRAG), not proxied by a user-space TCP stack. The raw-IP client and server gateway validate packet length/version, source ownership and declared client prefixes, destination allowlists, TTL and limits.

On the server, the gateway admits the authenticated credential, maps its declared `/32` or `/128` sources and forwards allowed TCP/UDP flows (user-space NAT), serves local DNS from configured upstreams, and answers ICMP echo only for its own `localAddresses`. Other ICMP, unsupported protocols, spoofed sources, disallowed destinations and oversized packets are dropped. Client IPv6 `auto` performs a gateway-local ICMPv6 echo probe before using IPv6; IPv6 failure rolls back to leak-block routes while IPv4 proceeds. IPv4-only operation is supported with client `--ipv6 off` and/or server `enableIpv6: false`.

The mobile apps use the raw-IP client over UDP Transport. They have not been validated on physical hardware here. Desktop TUN and the server gateway are distinct from the stream relay used by `socks5`/`http`; one unified server carries both when streams are on.

## Stream relay, SOCKS5 and HTTP

For `socks5` and `http`, the transport exposes CapStream, CapDatagram, Cap310 and, by default, CapDatagramPacket to the upstream stream layer. TCP targets use stream connections. With CapDatagramPacket negotiated, `udp:` stream datagrams travel as ordinary outer transport DATA/FRAG and use the selected carrier and optional outer congestion-control pacer; without it they use stream-layer DATAGRAM frames. The relay resolves target host names and opens outbound TCP/UDP flows; local proxy clients do not resolve targets. Stream packets are already inside the authenticated, AEAD-protected transport. The reliable stream layer supplies its own reliability, flow control, stream FEC/tail repair and congestion behaviour; outer profile FEC/HARQ/reorder fields are not applied to streams, and reliable streams bypass the outer application-datagram pacer.

Local protocol handling is separate from the wire: SOCKS5 CONNECT and UDP ASSOCIATE, HTTP CONNECT/absolute-form forwarding, chunked bodies and Upgrade/101 are implemented locally; TLS is not intercepted, so TLS security remains end-to-end between the destination application and server. HTTP proxy requests are not covered by SOCKS5 username/password authentication. The local listener is unauthenticated by design; bind loopback.

## Compatibility and validation boundaries

- **Upstream targets.** Capability values and naming follow the pinned upstream generation. The reproducible harnesses under `scripts/interop` are development tools, not a CI guarantee for every Look, obfs, fake-TCP, multipath, carry, CC or TUN combination.
- **Performance validation.** v0.7.0 makes no measured performance-parity claim. Functional correctness tests do not establish throughput, latency, CPU-cost or delivery guarantees; optional carriers, congestion control and pacing remain optional or diagnostic.
- **Hardware and deployment.** The real-machine Linux lab exercises the packaged userspace client and server in isolated network namespaces on real hosts, recording terminal and DNS-sink checks. Its coverage is not universal: kernel-gateway activation is covered by planners and unit tests rather than that lab, and Windows/macOS TUN, fake-TCP on every real network, all IPv6 combinations, client-to-client routing, mobile hardware and iOS entitlement signing are not validated on physical hardware here. Server/admin lifecycle is statically and fixture tested; validate in your environment before relying on it.

See [Security & Privacy](security.md) for guarantees and secret handling, and [Operations & Troubleshooting](operations.md) for diagnostics.
