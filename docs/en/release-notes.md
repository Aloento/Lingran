# Release notes: v1.0.0

**English** | [简体中文](../zh-CN/release-notes.md) · [Documentation index](index.md)

## Highlights

- **Default data plane:** for one node, StreamCore over UDP with TLS 1.3 → FastTCP raw (lossy-WAN profile on `quicStream.port + 1`) → TLS-TCP fallback for new flows (`quicStream.tcpFallback` defaults to `true`). FastTCP raw uses the shared `LINGRAN_FASTTCP_ADMISSION_KEY` and an available raw device; when either is unavailable, both peers warn and continue over StreamCore → TLS-TCP. Existing flows are not migrated or replayed.
- **Raw-IP L3 tunnel:** QUIC-L3 is available in CLI and ServerHost with IPv4/IPv6 TUN capture, kernel gateways on Linux and macOS 14+, and a WinDivert gateway on Windows. Clients are available on Linux, Windows and macOS.
- **Advanced transports:** `tlsTcp` selects TLS-TCP directly; `http3Exit` enables the HTTP/3 cover profile with optional client-only `u2Look`; FastTCP raw is enabled by default as the middle tier and `fastTcpFallback: false` or server `fastTcpRaw.enabled: false` opts out. Linux TLS-TCP prefers native OpenSSL 3 with kTLS when available; multi-carrier auto-tuning is default-on but acts only with a valid `LINGRAN_TLS_TCP_INITIAL_PROBE_MBPS` probe.
- **Capture and host options:** Windows TUN is a foreground opt-in for numeric IPv4 TCP; Linux GSO/GRO is an opt-in StreamCore UDP path; system proxy and Linux TCP memory tuning require explicit consent flags.
- **On-demand elevation:** interactive client CLI runs request Windows UAC or Unix `sudo` when the loaded configuration needs a missing privilege (FastTCP raw, system DNS, Windows TUN, QUIC-L3 or root-only maintenance); Desktop requests UAC on Windows and closes its original window after handing the configuration to the elevated instance, or shows a localized administrator/sudo hint elsewhere. Non-interactive CLI runs print a copy-pasteable command; `LINGRAN_NO_ELEVATION=1` disables automatic requests; denied or failed required elevation exits `126` (the default three-tier CLI chain falls back over StreamCore → TLS-TCP when optional FastTCP raw elevation is denied).
- **Clients and server:** loopback HTTP/SOCKS5 proxy, ordered policy with 16 embedded rule sets, in-process DNS over UDP/TCP/DoH/DoT, Fluent 2 desktop app, Android and iOS L3 clients, and HTTPS cover with bearer-token lifecycle management.

## Configuration and upgrade notes

- Configuration documents use strict UTF-8 version-1 JSON. Unknown fields, duplicate keys, comments, trailing commas and relative paths are rejected.
- `quicStream.profile` defaults to `streamCore`; omitted or null `tcpFallback` means `true`, and the single-node FastTCP raw middle tier defaults to enabled with `protocolProfile: lossyWan` on port `quicStream.port + 1`. Packaged server and client templates state these defaults explicitly and read the admission key from `LINGRAN_FASTTCP_ADMISSION_KEY`.
- Unknown profile names and removed fields fail validation. Use `streamCore`, `tlsTcp` or `http3Exit`.
- Three-tier FastTCP composition derives a matching raw server port (one above the StreamCore/TLS-TCP port), profile and key variable on both ends. Explicit `fastTcpRaw.serverPort` and server `fastTcpRaw.port` or `--fasttcp-raw-port` override the port and must match. Client `fastTcpFallback: false` takes the ordinary StreamCore/TLS-TCP path; server `fastTcpRaw.enabled: false` disables its raw listener; raw-only remains explicit with `tcpFallback: false` and no `fastTcpFallback`.
- Windows x64 archives include the unmodified official WinDivert 2.2.2 x64 DLL and driver with license, notice, provenance and checksum files. Linux FastTCP raw auto-detects an existing TUN interface and needs CAP_NET_ADMIN/root; Windows auto-discovers the bundled WinDivert supply or uses `winDivertDllPath`, with elevated privileges. The Windows L3 gateway uses the bundled files or an explicit `winDivertDllDirectory` and requires elevated privileges.

## Known limitations

- StreamCore carries TCP exits and native UDP datagrams; TLS-TCP, HTTP/3 cover and FastTCP raw carry TCP exits only and fail closed for SOCKS5 UDP ASSOCIATE. QUIC-L3 carries IPv4/IPv6 raw IP in a separate explicit mode. Desktop metrics count TCP payload, active flows and three-second average speed through the local loopback entry only; CLI, TUN, L3 and mobile hosts do not report them.
- TUN and L3 modes do not provide custom DNS, Fake-IP, a local DNS listener, OS-wide kill switch or system proxy integration. TUN capture is IPv4 TCP only.
- Windows client-to-Windows WinDivert server L3 and macOS full-tunnel routing may require additional driver setup and testing on your topology.
- Android and iOS packages load configuration from app-private files or the iOS App Group and provide in-app import for configuration JSON and trust roots; tokens and private keys are never imported. There is no Keystore integration, DNS proxy or app-store signing.
- FastTCP raw and `lossyWan` are part of the default single-node three-tier configuration and are skipped with a clear warning when the admission key or raw device/permission is unavailable. Direct TLS-TCP, HTTP/3 cover, Linux GSO/GRO and Windows TUN remain explicit opt-ins. TLS-TCP high-bandwidth multi-carrier tuning only activates with a valid probe; otherwise single-carrier defaults apply.

---

**English** | [简体中文](../zh-CN/release-notes.md) · [Documentation index](index.md)
