# Protocols and modes

**English** | [简体中文](../zh-CN/protocols.md) · [Documentation index](index.md)

Lingran's default single-node configuration uses three tiers: **StreamCore** over UDP and TLS 1.3, **FastTCP raw** on a dedicated port, and **TLS-TCP** fallback. `tlsTcp` selects TLS-TCP directly, `http3Exit` enables the HTTP/3 cover profile, and the `l3` section enables the raw-IP QUIC-L3 tunnel. On the default `streamCore` profile, the FastTCP raw middle tier and both lower tiers are enabled automatically for one node; `fastTcpFallback: false` removes the middle tier, and `tcpFallback: false` removes TLS-TCP (raw-only remains an explicit legacy mode).

## At a glance

| Mode / profile | ALPN | Transport | Exits | Availability |
| :--- | :--- | :--- | :--- | :--- |
| **StreamCore** (`streamCore`, default) | `h3` | UDP + TLS 1.3, one session per TCP flow and one TLS/StreamCore admission control session per UDP association | TCP + native UDP | Default UDP primary; FastTCP raw middle tier and same-port TLS-TCP fallback enabled by default for one node |
| **TLS-TCP** (`tlsTcp`, or default fallback) | `h2` | Real TCP + TLS 1.3 multiplexing | TCP only | Automatic fallback and direct TCP-only option; Linux prefers native OpenSSL 3 with kTLS when available |
| **HTTP/3 cover** (`http3Exit`) | `h3` with cover listener | UDP HTTP/3 plus TCP HTTP/1.1+HTTP/2 cover | TCP only | Explicit opt-in on both ends |
| **FastTCP raw** (`quicStream.fastTcpRaw`) | TLS 1.3 + StreamCore admission inside the raw FastTCP carrier | Raw IP packets over Linux TUN or WinDivert, plus Kestrel bootstrap/cover | TCP only | Default middle tier for one StreamCore node when the shared key and raw device are available; skipped with a warning otherwise |
| **QUIC-L3** (`l3` section) | `h3` | QUIC DATAGRAM over TUN | IPv4/IPv6 raw IP | Explicit opt-in in CLI and ServerHost |

## StreamCore, FastTCP raw and TLS-TCP fallback

`quicStream.profile` defaults to `streamCore` on both client and server; omitted or null `tcpFallback` on `streamCore` means `true`. The server binds a shared UDP listener for StreamCore and, when fallback is enabled, a TLS-TCP listener on the **same bind IP and numeric port**. TCP and UDP therefore coexist on that port; the public HTTPS cover listener still needs its own port as documented in [Server configuration](server.md). FastTCP raw uses the next TCP port by default and is described below.

StreamCore uses TLS 1.3 with the standard ALPN `h3`, StreamCore admission inside TLS, strict remote-endpoint/session-id demultiplexing, a StreamCore cookie handshake and one TLS/StreamCore session per TCP exit flow. The exit then applies the numeric allowlist and TcpExit connector. TLS backend selection is `auto` (default), `platform` or `portable`; only `streamCore` accepts a non-auto setting. Callers must provide PEM trust roots; certificate hostname verification is strict. There is no 0-RTT, QUIC DATAGRAM or multiplexing over the StreamCore reliable flow.

**Native UDP exit.** SOCKS5 UDP ASSOCIATE is available while StreamCore is the active carrier. Association setup and lifetime use a dedicated authenticated TLS 1.3 + StreamCore admission control session; a random association id and two independent AES-256-GCM keys are returned inside that TLS session. User payloads travel as unreliable, unordered native datagrams (magic `LRUD`) directly on the shared UDP listener, with a per-packet authenticated header covering direction, association id, counter and length, and a 64-packet replay window. The exit binds the client's data endpoint to the first authenticated datagram only after local authorization and upstream socket creation, then forwards payloads to a connected UDP socket for the authorized numeric destination. No retransmission, ordering or head-of-line blocking is added. A single datagram carries at most 65468 payload bytes (65507 bytes on the wire); there is no IP fragmentation and oversized datagrams are dropped. The exit applies the configured numeric allow-list to UDP and never resolves names; domain targets are resolved only on the client through custom DNS, and the SOCKS5 UDP reply header preserves the original domain name. Server limits include per-association idle timeout, bounded queued datagrams, per-association packet rate, and global/per-IP association caps; authentication failures never bind or forward.

Wire v3 is negotiated by default: the session announces v3 capability over a v2 frame and, once the peer announces too, switches its send direction to the compact 27-byte header with an 8-byte derived session tag; v2-only peers keep the 40-byte header. `ProtocolConfig.SymbolBytes` defaults to 1412 and shared batch receive (`EnableSharedBatchReceive`) is enabled by default.

On startup the client performs a real UDP readiness probe. If UDP cannot start, handshake, or stops carrying traffic, bounded exponential-recovery probes and a circuit breaker mark the UDP primary unavailable and open **new** flows over TLS-TCP. Existing flows are not migrated or replayed; an Open failure is not retried on the other carrier. Background probes affect only later flows, and fallback is disabled by `tcpFallback: false`. Switching the active carrier away from StreamCore closes existing UDP associations, and UDP ASSOCIATE fails closed on TLS-TCP until StreamCore is active again.

StreamCore exposes rate-control modes `fate` (default), `brutal` and `bbr` through `--streamcore-rate-control` (or config), with `--streamcore-rate-mbps` valid only for `brutal`. Linux builds have a shared UDP `recvmmsg`/`sendmmsg` fast path and opt-in `UDP_SEGMENT` (GSO)/`UDP_GRO` offload (`--streamcore-udp-offload`, default off) on client owned sockets and the server shared listener; non-Linux or failed probes fall back to managed paths.

## TLS 1.3 and TLS-TCP

TLS-TCP is a real TCP connection secured by TLS 1.3 with the standard HTTPS ALPN `h2` and StreamCore admission inside TLS. It multiplexes TCP exit flows with 10-byte frames, a 64 KiB maximum data frame, credit-windowed per-flow receive windows (4 MiB default), half-close support and kernel TCP congestion control. `tlsTcp` selects it directly; `tcpFallback=false` disables the automatic fallback listener. On Linux the default backend prefers native OpenSSL 3 with kTLS requested and falls back when native OpenSSL is unavailable; `LINGRAN_TLS_TCP_TLS_BACKEND=portable|platform|openssl|auto` overrides the choice and `LINGRAN_TLS_TCP_KTLS=0` opts out of kTLS.

The TLS-TCP multi-carrier auto policy is enabled by default but acts only on a valid positive `LINGRAN_TLS_TCP_INITIAL_PROBE_MBPS` measurement. At or above 300 Mbps it selects 4 carriers (2–6 range), a fixed 24 MiB window and at most 8 flows; lower values keep 1 adaptive carrier. Without a valid probe it stays on single-carrier manual defaults, so weak or unmeasured links are not moved into fixed high-bandwidth tuning. `LINGRAN_TLS_TCP_AUTO_HB=0` disables the policy and `LINGRAN_TLS_TCP_CARRIERS` explicitly sets the carrier count.

`Lingran.TlsPortable` is the pure C# TLS 1.3-only stream backend used by portable and Desktop paths when platform TLS 1.3 is unavailable. It supports AES-GCM and ChaCha20-Poly1305 with mandatory exact ALPN, explicit custom-root trust only, and no 0-RTT, PSK, tickets, resumption, client certificates, CRL, OCSP or CT. Server private keys must be exportable. It may have lower throughput and higher CPU use than native TLS.

## HTTP/3 cover profile

`quicStream.profile: http3Exit` must be set on both ends and must match a public cover listener/port. The server serves HTTP/1.1 and HTTP/2 on TCP and HTTP/3 on UDP; exit flows are TCP only. There is no WebTransport, 0-RTT, HTTP/3 DATAGRAM or HTTP/2 fallback. A client on `http3Exit` may set `lookProfile: u2Look` to select the managed QuicLook client stack; server authentication and configuration do not change. u2Look is CUBIC-only and rejects conflicting window/buffer/datagram tuning. It is an appearance option, not a speed guarantee, and may be slower than native MsQuic.

## FastTCP raw carrier

FastTCP raw is not a `quicStream.profile`; it is the middle tier of the default single-node `streamCore` configuration. With a single node and no `quicStream` block (or with omitted raw fields), both peers derive matching defaults:

- **Port:** `quicStream.port + 1` for the three-tier chain (for example 8443 → 8444). The port must differ from the StreamCore/TLS-TCP port and from any cover listener; a service port of 65535 requires an explicit raw port. A raw-only legacy block without `serverPort` keeps using the node endpoint port.
- **Key:** the same admission key in `LINGRAN_FASTTCP_ADMISSION_KEY` on both ends (at least 16 bytes, base64, base64url or hex). The key is never stored in JSON or logged; `admissionKeyEnv` overrides the variable name on each end.
- **Profile:** `protocolProfile: lossyWan` on both ends selects BBR with 100 Mbps initial pacing and the validated lossy-WAN tuning. Explicit `default` selects the original tuning and must match the peer.
- **Client endpoint:** the bootstrap base URI derives from the node endpoint authority (`https://<host>:<endpoint port>/`), the raw server address resolves from the endpoint host or IP, and the local source address comes from a route probe to the raw port. Explicit `coverBaseUri`, `serverAddress`, `localAddress` and `serverPort` override these fields.
- **Device:** Linux auto-detects an existing TUN interface and needs CAP_NET_ADMIN or root; Windows auto-discovers the bundled WinDivert 2.2.2 x64 DLL and driver beside the application, or uses explicit `winDivertDllPath` and `winDivertFilter`; Linux accepts an explicit `linuxTunInterface`. Windows x64 archives include the pinned files and verify them at load.

The server auto-enables the raw listener for `streamCore` when `fastTcpRaw` is omitted or `enabled` is not false, mounts the bootstrap endpoint on the configured real cover listener using the existing token store and a per-start authority, and binds a separate raw TCP port on `bind`. No raw key file is distributed: each peer reads the configured environment variable. `fastTcpRaw.enabled: false` opts out. Explicit `enabled: true` and explicit raw CLI flags remain strict and fail validation or startup when their prerequisites are missing.

QUIC-L3 is independent of `quicStream`: configure an `l3` section and run with `--l3 --l3-state-dir`. It uses the standard ALPN `h3`, strict TLS 1.3 MsQuic sessions, StreamCore admission, dynamic leases, TUN capture and kernel-handled forwarding/NAT/ICMP. Clients exist for Linux, Windows and macOS; gateways exist for Linux, macOS 14+ and Windows (WinDivert Model R2). See [L3 host](l3-host.md).

## ALPN and active probing

TLS-TCP (including the StreamCore fallback) advertises and requires the standard HTTPS ALPN `h2`; UDP StreamCore and QUIC-L3 advertise and require the standard HTTP/3 ALPN `h3`. Servers accept only these values, so peers offering the old project-specific tokens fail the TLS handshake. These standard tokens are not a complete camouflage: StreamCore and TLS-TCP still bind their own port instead of the public HTTPS cover listener, the TLS handshake completes before StreamCore bearer admission, the TCP listener does not implement HTTP/2, StreamCore is TLS over UDP rather than QUIC, and QUIC-L3 carries raw IP rather than HTTP/3 requests. Active probes against those dedicated ports can still distinguish the service.

## Transport limits

- StreamCore carries TCP exits and native UDP datagrams; TLS-TCP, http3Exit and FastTCP raw are TCP-exit only and fail closed for SOCKS5 UDP ASSOCIATE (UDP is never carried over TCP). QUIC-L3 carries IPv4/IPv6 raw IP in its own explicit mode.
- No direct fallback, open relay, exit-side DNS lookup, QUIC DATAGRAM exit, 0-RTT, HTTP/2 fallback or WebTransport. Traffic and speed counters cover only TCP payload through the desktop runtime's loopback entry (see [Desktop traffic metrics](client.md#desktop-traffic-metrics)); CLI, TUN, L3 and mobile hosts do not report them.
- FastTCP raw and `lossyWan` are default parts of the single-node three-tier path; Windows TUN, Linux GSO/GRO, direct TLS-TCP, L3 and HTTP/3 cover require explicit configuration. Raw listeners need Linux TUN plus CAP_NET_ADMIN/root or the bundled WinDivert supply on Windows (or an explicit path); when unavailable, the default three-tier path degrades to lower tiers with a clear warning.
