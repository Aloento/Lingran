# Release notes: v1.0.0

**English** | [简体中文](../zh-CN/release-notes.md) · [Documentation index](index.md)

## Highlights

- **Default data plane:** StreamCoreV1 over UDP with TLS 1.3, plus same-port T1/TLS-TCP fallback for new flows when UDP is unavailable or lost (`quicStream.tcpFallback` defaults to `true`). Existing flows are not migrated or replayed.
- **Raw-IP L3 tunnel:** QUIC-L3/1 is available in CLI and ServerHost with IPv4/IPv6 TUN capture, kernel gateways on Linux and macOS 14+, and a WinDivert gateway on Windows. Clients are available on Linux, Windows and macOS.
- **Explicit transports:** `tlsTcpV1` selects T1 directly; `http3Exit` enables the HTTP/3 cover profile with optional client-only `u2Look`; `quicStream.fastTcpRaw` enables raw FastTCP alone or as the middle tier of StreamCoreV1 → FastTCP → T1.
- **Capture and host options:** Windows TUN is a foreground opt-in for numeric IPv4 TCP; Linux GSO/GRO is an opt-in StreamCoreV1 UDP path; system proxy and Linux TCP memory tuning require explicit consent flags.
- **Clients and server:** loopback HTTP/SOCKS5 proxy, ordered policy with 16 embedded rule sets, in-process DNS over UDP/TCP/DoH/DoT, Fluent 2 desktop app, Android and iOS L3 clients, and HTTPS cover with bearer-token lifecycle management.

## Configuration and upgrade notes

- Configuration documents use strict UTF-8 version-1 JSON. Unknown fields, duplicate keys, comments, trailing commas and relative paths are rejected.
- `quicStream.profile` defaults to `streamCoreV1`; omitted or null `tcpFallback` means `true`. Packaged server and client templates state those defaults explicitly and omit `fastTcpRaw`.
- Unknown profile names and removed fields fail validation. Use `streamCoreV1`, `tlsTcpV1` or `http3Exit`.
- Three-tier FastTCP composition requires a distinct raw server port (`--fasttcp-raw-port` or `fastTcpRaw.Port`), client `fastTcpRaw.serverPort`, `fastTcpFallback: true` and an enabled `tcpFallback`. Raw-only mode uses `tcpFallback: false`.
- Windows x64 archives now include the unmodified official WinDivert 2.2.2 x64 DLL and driver with license, notice, provenance and checksum files. The Windows L3 gateway still requires an absolute `winDivertDllDirectory` (for example the archive's `server` directory); explicit raw FastTCP and the Windows L3 gateway require elevated privileges.

## Known limitations

- StreamCoreV1 carries TCP exits and native UDP datagrams; T1/TLS-TCP, HTTP/3 cover and FastTCP raw carry TCP exits only and fail closed for SOCKS5 UDP ASSOCIATE. QUIC-L3/1 carries IPv4/IPv6 raw IP in a separate explicit mode.
- TUN and L3 modes do not provide custom DNS, Fake-IP, a local DNS listener, OS-wide kill switch or system proxy integration. TUN capture is IPv4 TCP only.
- Windows client-to-Windows WinDivert server L3 and macOS full-tunnel routing may require additional driver setup and testing on your topology.
- Android and iOS packages load configuration from app-private files or the iOS App Group and provide in-app import for configuration JSON and trust roots; tokens and private keys are never imported. There is no Keystore integration, DNS proxy or app-store signing.
- FastTCP raw, `lossyWan`, T1 direct, HTTP/3 cover, Linux GSO/GRO and Windows TUN are explicit opt-ins and are not enabled by default.

---

**English** | [简体中文](../zh-CN/release-notes.md) · [Documentation index](index.md)
