# Security and trust

**English** | [简体中文](../zh-CN/security.md) · [Documentation index](index.md)

> [!NOTE]
> This page describes the design intent and boundaries tested in this repository. It is not an independent audit, certification, or production security claim. The project is still a source-built pre-release.

## Trust boundaries

| Boundary | Trusted side | Controls and assumptions |
| :--- | :--- | :--- |
| **Local applications → loopback proxy** | Processes running under your account on the same host | The client listens on loopback only and offers HTTP CONNECT and SOCKS5 CONNECT. SOCKS5 UDP ASSOCIATE is offered only when both peers opted in to DATAGRAM and negotiation succeeded. LAN sharing is rejected. |
| **Client → server QUIC transport** | Client config and explicit PEM trust roots | TLS 1.3 only; 0-RTT is never offered or accepted. The client validates the server certificate against `--trust-root` (1–64 `CERTIFICATE` blocks, at most 1 MiB), which replaces platform trust, and checks the endpoint host or `serverName` plus `serverAuth` EKU. There is no silent profile or carrier fallback; the explicit client-only `quicStream.fec.allowPlainFallback` may retry plain v1 only when the server refuses the FEC ALPN (`0x178`) before any bearer bytes are sent. |
| **Bearer admission** | Server token store and config | Stream 0 carries the bearer admission frame; the server checks the store before admitting exit flows. The store holds digests, not plaintext tokens. Issue, rotate, and revoke are explicit commands. |
| **Exit authorization → destination** | Server numeric allowlists and the host OS socket | The exit authorizes the numeric destination and port against `allow` (TCP) or `udpExit.allow` (UDP) before dialing. Lists are default-deny, independent per transport, and accept no wildcard, hostname, or `/0`. No DNS or open relay runs at the exit. |
| **Configuration → runtime** | Local operator | Strict version-1 JSON rejects unknown or duplicate fields, comments, and wrong types. Secrets stay outside the document as references. Changing the config requires a restart. |
| **Policy and DNS** | Compiled policy snapshot, explicit DNS settings and trust roots | Policy is ordered first-match with a protection floor and no direct fallback. Custom DNS runs in-process with no OS-resolver fallback; every resolved address is re-evaluated. Encrypted DoH/DoT needs `--dns-trust-root`. There is no DNS listener. |
| **Platform mutation** | Explicit operator opt-in | System-proxy changes require per-run consent flags; Windows TUN requires explicit `run` flags and elevation; Linux `network-tuning` requires root and `--consent`. None runs during `check-config`. |

## Certificates, tokens, and secrets

- **Server certificates:** `manualPem` and `manualPfx` load external certificate/key files only with `--allow-external-certificate-files`. Both certificate and key files must be owner-only. On Unix clear group/other bits (`chmod 600`). On Windows the ACL may allow only the current user, `SYSTEM`, and `Administrators`. `selfSigned` generates a fresh ephemeral certificate at each start and is unsuitable for pinned trust.
- **ACME:** the schema and ServerHost support an opt-in host-owned ACME lifecycle when configured explicitly. It requires an account key, HTTPS directory, private state directory, terms-of-service and issuance consent, challenge and renewal settings. Public-CA issuance and live DNS verification are not qualified; there is no dedicated ACME CLI management. Manual PEM/PFX is the practical documented path.
- **Trust roots:** `--trust-root` is used by `run` and `check-config --check-secrets`; `--dns-trust-root` is separate and required for encrypted DNS. Both are UTF-8 PEM bundles of 1–64 `CERTIFICATE` blocks and at most 1 MiB. They are never stored in the config.
- **Client credentials:** only `environment` and `file` secret references are supported by the CLI; `store` is rejected. A file secret needs `--secret-file-root <dir>`, must be a single owner-only file of at most 4096 bytes under that root, and must contain the token issued by the server. Never paste tokens or private keys into a shared config, issue report, or repository.
- **Token store:** `bearer-tokens.json` stores digests. `token issue` displays the plaintext once (or writes it to a new protected file with `--output`); losing it requires issuing or rotating another token. The store and config files are protected by file permissions/ACLs, not by application-level encryption.
- **Private keys and certificate passwords:** the product relies on host ownership and ACLs for files; it does not provide an encrypted vault. Protect `ca.pem`, `server.pem`, `server-key.pem`, the token directory, and any secret files accordingly.

## Transport and exit guarantees

- **QUIC-STREAM/1 LegacyV0:** QUIC v1 over TLS 1.3, ALPN `ts1-quic-stream/1`, no 0-RTT. Stream 0 authenticates one bearer token. Later client bidirectional streams each carry one reliable TCP flow; the server never opens streams toward the client. Bounds limit sessions, flows per connection, total flows, streams, and timeouts.
- **QUIC-FEC/1 TCP profile:** opt-in on both ends and off by default; separate ALPN `ts1-quic-fec/1`, TCP exits only. Each flow keeps a reliable QUIC control stream while payload and repair symbols use RFC 9221 DATAGRAM with a systematic Cauchy Reed-Solomon code over GF(2^8). Receive windows and credit are bounded; UDP CDF is not implemented and `tcpFec: false`/`udpFec: true` are rejected. The client must also set `enableDatagrams: true`, and an FEC-enabled server enables DATAGRAM for its listener itself. `allowPlainFallback` is client-only and limited to the pre-bearer ALPN retry above. No performance or anti-detection superiority is claimed. See [QUIC-FEC/1](quic-fec.md).
- **TCP and UDP authorization:** `TcpExitProtocol` and `UdpExitProtocol` destinations are numeric. TCP and UDP allowlists are independent, so opening UDP never widens TCP access. Flow caps and timeouts bound resource use. Invalid destinations fail closed.
- **UDP DATAGRAM:** opt-in on both ends and LegacyV0-only. It is best effort with no ordering, retransmission, deduplication, FEC, fragmentation, or reliable-stream fallback. Malformed, unknown, closed, or not-yet-established datagrams are dropped. Linux high-throughput deployments must set `net.core.rmem_max >= 32 MiB`; the product never touches `net.core.*`.
- **HTTP/3 cover profile:** opt-in on both ends on the shared public cover port. The server serves HTTP/1.1 and HTTP/2 on TCP and HTTP/3 on UDP with the shared certificate snapshot; certificate rotation affects new handshakes. Missing or invalid authentication passes through to the ordinary cover pipeline. The client validates the server name with explicit roots, uses TLS 1.3 and HTTP/3 only, and has no TCP/HTTP/2 fallback. There is no WebTransport, 0-RTT, or HTTP/3 datagram support. TCP exits only; `udpExit` and `enableDatagrams` are rejected. Client-only `lookProfile: u2Look` on `http3Exit` selects the managed U2 look stack in CLI and Desktop; it has no silent fallback, accepts only CUBIC with fixed U2 receive windows, and rejects DATAGRAM or conflicting tuning. M4 performance and final anti-detection qualification are not claimed.

## Policy and DNS

- The client policy evaluates immutable snapshots in order. A rule needing a missing fact is skipped; it is not treated as a match. A flow is admitted only if policy selects a permitted exit. There is no direct fallback and no mid-flow reroute.
- Loopback, link-local, multicast, broadcast, local/source addresses, and platform-reserved ranges are protected/direct-only. Private ranges are direct by default unless an earlier explicit RuleBased route covers them. The CLI host dispatches only a `route` decision to a selected exit.
- With `dns.mode: custom`, resolution happens in-process through configured UDP, TCP, DoH, or DoT upstreams. There is no OS resolver fallback, plaintext downgrade from DoH/DoT, or DNS listener. Each A/AAAA answer is re-evaluated by policy. Hostname-based DoH/DoT upstreams fail closed (`bootstrap_required`) because the CLI schema carries no bootstrap address; use IP literals. Fake-IP is schema-only and rejected by the CLI.
- Rule sets are evidence-based. The embedded catalog is versioned; the feed uses GitHub HTTPS plus digests. There is no offline publisher signature or pinned signing key in this release slice. Adopted rule-set updates apply at the next start, with no hot reload.

## Explicit opt-in platform changes

- **Windows TUN:** only `run --tun-adapter <name> --tun-state-dir <dir>` with an IPv4 `split`/`full` config, `includeIpv6: false`, Wintun, and elevation. It rejects custom DNS, `systemProxy.enabled`, and `--rule-set-store`. Numeric IPv4 TCP only; UDP, DNS, IPv6, fragments, and protected destinations are dropped/rejected. All automated TUN tests use injected platform, device, and flow doubles. No live Wintun adapter, elevated route change, system capture, or remote-node TUN session is verified.
- **System proxy:** only with `systemProxy.enabled: true` plus per-run consent and app-data flags; macOS also requires a service name. A journal supports explicit recovery. Real OS proxy mutation is not verified.
- **Linux network tuning:** only `network-tuning apply/restore` with effective root and `--consent`. It manages only `net.ipv4.tcp_wmem` and `net.ipv4.tcp_rmem` maxima up to 32 MiB, never `net.core.*`, affects all TCP sockets in the current network namespace, persists only with `--persist`, and schedules no automatic restore. Tests use a fake filesystem.

## Known limitations and non-goals

- No independent security audit, fuzzing campaign, production hardening review, or side-channel assessment is claimed. Native QUIC tests are environment-gated loopback tests; CI runs them on Windows x64, Ubuntu 24.04 x64, and the macOS-native groups (the full `QuicStreams.Tests` and `CLI.Tests` projects plus the selected ServerHost native group of 4 tests), while H3 ServerHost/Cover native groups run on Windows/Ubuntu only. Remote nodes, lossy networks, production throughput, and anti-detection are unqualified.
- There is no tagged v1.0.0 release, installer, or service. Desktop is an unpackaged developer preview: LegacyV0 TCP default plus explicit `http3Exit` (`lookProfile: u2Look` optional), with DATAGRAM, TUN, system proxy, Fake-IP, LAN, and persistence unavailable; QUIC-FEC/1 is not wired into Desktop.
- No complete mobile VPN app is delivered. The Android client foundation is build-verified only, not runtime-verified on Android; its VPN Start fails closed until shared L3 configuration lands. The iOS client foundation is an unsigned simulator-build-verified scaffold (42 managed tests) with a NetworkExtension packet-tunnel provider and a fail-closed app; it is not runtime-verified on a device, is not signed or provisioned, and lacks shared L3 configuration and the iOS native MsQuic runtime. No OpenWrt app is delivered. Native macOS arm64/x64 hosts use a pinned, self-built MsQuic 2.6.5 OpenSSL dylib and are exercised by CI; this handbook's local hands-on verification was Windows x64. ARM64 builds are cross-compiled without native execution. Linux operational qualification is not claimed.
- L3 forwarding is available only through the explicit opt-in QUIC-L3/1 host path described in [QUIC-L3/1 host opt-in](l3-host.md); it is off by default and never falls back to the TCP/UDP proxy carriers. The client route/address backend is Linux-only in this branch (Windows/macOS client route backends fail closed before opening a TUN); ServerHost composes the Linux or macOS 14+ kernel gateways, with the macOS gateway an explicit partial IPv4-only slice (review fixes merged; `includeIpv6` rejected fail-closed, not accepted M2-M). Real privileged client OS TUN/route operation is not verified; tests inject TUN/platform/gateway doubles where OS administration is unavailable. Kernel gateways do forwarding/NAT/ICMP without user-space NAT/ICMP. The iOS extension wraps the same client contract over `NEPacketTunnelFlow` instead of a raw fd; its provider and app also fail closed and have not run on a device. Legacy Gateway, KernelGateway, Firewall, and Relay projects and tests were removed. LAN sharing is rejected and the CLI rejects Fake-IP.
- HTTP/3 production hardening and anti-detection are unqualified. The `http3Exit` profile does not support WebTransport, 0-RTT, or HTTP/3 datagrams.

## Related pages

[Status and limits](status.md) · [Protocols and features](protocols.md) · [Server configuration](server.md) · [Client configuration](client.md) · [Troubleshooting](troubleshooting.md)

---

**English** | [简体中文](../zh-CN/security.md) · [Documentation index](index.md)
