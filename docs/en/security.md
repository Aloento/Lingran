# Security and trust

**English** | [简体中文](../zh-CN/security.md) · [Documentation index](index.md) · [Quick start](quick-start.md)

This page describes the security model, permissions and operational limits of Lingran.

## Trust model

- **Transport:** TLS 1.3 only for StreamCore (UDP), FastTCP raw, TLS-TCP and QUIC-L3; 0-RTT is never offered or accepted. The client validates the server certificate against explicit trust roots (`--trust-root`), replacing platform trust. Encrypted DNS uses a separate `--dns-trust-root`.
- **Profiles:** `streamCoreV1` (default), `tlsTcpV1` (direct TLS-TCP), `http3Exit` (cover) and `fastTcpRaw` (raw FastTCP middle tier) are the supported `quicStream` choices; Windows TUN and raw-IP QUIC-L3 are separate explicit choices. The default single-node `streamCoreV1` chain enables FastTCP raw with `lossyWan` and derives its port, bootstrap URI and key environment variable; raw requires the shared admission key and a raw device/permission. Missing prerequisites produce a warning and skip only the raw tier while StreamCore and TLS-TCP continue. Unknown or unsupported profile names and fields fail validation. Existing flows and failed Opens are never replayed; new flows use the remaining tiers with bounded probes/circuit breakers, and certificate, hostname and token checks are never relaxed.
- **Admission:** the exit authenticates a bearer token and authorizes the numeric destination and port. Missing authentication is not a bypass. On cover requests, missing or invalid tokens are handled as ordinary cover traffic, not as an error page that reveals the tunnel.
- **No open relay:** server allowlists default to deny and contain numeric CIDRs, not hostnames. TCP and UDP allowlists are independent. QUIC-L3/1 has its own allowlist with protocols and optional ports.

## Secrets, certificates, and permissions

- Never put raw tokens or private keys in configuration JSON. Use `credential` and certificate `{ "path": ... }` or secret references.
- File credentials and `kind: "file"` secrets require `--secret-file-root <dir>`; the secret is a single owner-only file under that root, at most 4096 bytes. `store` secret references are rejected by the CLI.
- `manualPem` and `manualPfx` require `--allow-external-certificate-files` on both `check-config` and `serve`. Certificate and key files must be owner-only; ServerHost reports `host.certificate_preflight_failed` otherwise. On Windows restrict the ACL to the current user, `SYSTEM`, and `Administrators`; on Unix use `chmod 600`.
- `selfSigned` certificates are ephemeral per start and marked HIGH RISK. They suit local development only and break clients that pin trust across restarts.
- The `acme` lifecycle is host-owned and explicit, but public-CA issuance and live DNS verification require your own validation. There is no dedicated ACME management CLI.
- The token store holds SHA-256 digests in `bearer-tokens.json`, not plaintext tokens. Keep the store directory private (Unix mode 700, restricted Windows ACL). Plaintext is printed once or written once to a new protected file with `--output`.

## Tokens and authentication

```text
Lingran.ServerHost token issue  --store <absolute-dir> --label <label> [--lifetime-days 1-90] [--output <absolute-new-file>]
Lingran.ServerHost token list   --store <absolute-dir>
Lingran.ServerHost token revoke --store <absolute-dir> --id <guid>
Lingran.ServerHost token rotate --store <absolute-dir> --id <guid> [--lifetime-days 1-90] [--output <absolute-new-file>]
```

Issue a separate token per client or device so it can be revoked or rotated independently. `--store` must be absolute. Losing plaintext requires issuing a new token or rotating the credential; it cannot be recovered from the server store. Client credentials should come from an environment variable or an owner-only file, not command history or a repository file. See the [CLI reference](cli.md) and [Server configuration](server.md).

## Network behavior and fail-closed design

- The local proxy listens on a loopback IP literal only; LAN sharing (`lanShare.enabled`) is rejected. HTTP CONNECT, SOCKS5 CONNECT and SOCKS5 UDP ASSOCIATE are supported. UDP uses authenticated native StreamCore datagrams only while StreamCore is the active carrier; T1/TLS-TCP, FastTCP raw and HTTP/3 fail closed for UDP. The exit applies the numeric allow-list to UDP, performs no DNS lookup, and binds the client data endpoint only after authentication and authorization.
- There is no direct fallback for policy-allowed traffic when the selected exit fails. Protected, `block`, and `reject` decisions are never a direct bypass. New flows skip unhealthy exits; existing flows are not rerouted mid-stream.
- The server exit performs no DNS lookup. Policy name resolution, when used, runs in-process on the client under explicit `dns.mode: custom` with no OS resolver fallback; plain `run` opens no DNS listener. With explicit system DNS takeover (`run --system-dns` or the desktop System DNS toggle, off by default), the client binds loopback-only UDP and TCP listeners on `127.0.0.1:53` and `[::1]:53` and forwards to the configured upstreams directly. These DNS queries are **not tunnelled through the proxy** and are visible to the DNS upstream. Takeover accepts encrypted DoH/DoT upstreams with IP-literal endpoints and explicit `--dns-trust-root` trust, or plaintext UDP/TCP upstreams only on loopback addresses; system mode, Fake-IP and hostname endpoints are rejected.
- System DNS takeover, TUN, system-proxy integration, and L3 are explicit opt-ins with per-run flags, consent or an explicit desktop setting. System DNS and system-proxy changes are journalled, rolled back on failure and must be restored or recovered; an unresolved journal blocks a new takeover. Linux `network-tuning` is never automatic, requires root and `--consent`, changes only `net.ipv4.tcp_wmem` and `net.ipv4.tcp_rmem` maxima up to 32 MiB, and never touches `net.core.*`.
- The Windows L3 server gateway uses the bundled (or explicitly configured) WinDivert 2.2.2 driver, not WFP kernel NAT. The shared `L3QuicServer` synthesizes bounded sender-directed IPv4 Fragmentation Needed / IPv6 Packet Too Big errors for oversized downstream lease packets; the WinDivert forward ICMP-error path admits only those exact types/codes for allowlisted destinations. See [QUIC-L3 host](l3-host.md). Windows TUN uses Wintun 0.14.1 with elevation.

## Cover traffic and privacy

`http3Exit` shares one cover port between HTTP/1.1, HTTP/2 and HTTP/3, and the client sends an unauthenticated cover probe before authenticated exit requests. The optional client-only `lookProfile: u2Look` selects a managed QUIC stack; it does not change server semantics. Throughput depends on network conditions, kernel and hardware.

## Operational checklist

- **Service management:** Optional C# ServerHost `service install|uninstall|status` commands manage systemd, launchd or Windows SCM and require elevation; nothing is auto-installed. See [Server configuration](server.md).
- Keep certificates, private keys, token stores, and state directories owner-only and outside the repository.
- Replace example hostnames, endpoints, allowlists, and paths before any real deployment.
- Use the narrowest destination CIDRs and ports that work; keep TCP and UDP allowlists separate; rotate tokens on client loss or suspicion.
- Pass explicit `--trust-root` and, when needed, `--dns-trust-root`; never disable certificate validation or rely on `--tls12-compatibility` for QUIC.
- Protect TUN/L3/system-proxy/system-DNS state directories, do not delete active journals, and resolve failed rollback or recovery errors before restarting. After an interrupted system DNS session, run `lingran system-dns-recover` or `system-dns-restore` with the same state directory and target options and administrator privileges.
- Check logs for failed authentication, carrier fallback/readiness failures and configuration validation errors; follow [Troubleshooting](troubleshooting.md) instead of opening allowlists.

## Limits

Lingran does not ship a signed installer or complete general OS service management. It does not provide an OS-wide kill switch or Fake-IP. Optional system DNS takeover only redirects the system resolver to a loopback forwarder: DNS upstream traffic is direct rather than tunnelled, the proxy is not an OS-wide kill switch, and abrupt termination leaves a journal that must be recovered explicitly. System DNS management is unavailable where the platform tools, permissions or resolver layout cannot be safely controlled. Android and iOS clients load their configuration from app-private files. See [QUIC-L3/1 host](l3-host.md) and [Troubleshooting](troubleshooting.md) for platform-specific permissions and limits.

---

**English** | [简体中文](../zh-CN/security.md) · [Documentation index](index.md)
