# Security and trust

**English** | [简体中文](../zh-CN/security.md) · [Documentation index](index.md) · [Quick start](quick-start.md)

This page states the security assumptions and limits of the current tree. It is a design and operations guide, not a security audit or a production-readiness claim. For evidence and open gaps, see [Status and limits](status.md).

## Trust model

- **Transport:** TLS 1.3 only for StreamCoreV1 (UDP), T1/TLS-TCP and QUIC-L3/1; 0-RTT is never offered or accepted. The client validates the server certificate against explicit trust roots (`--trust-root`), replacing platform trust. Encrypted DNS uses a separate `--dns-trust-root`.
- **Profiles:** `streamCoreV1` (default), `tlsTcpV1` (direct T1) and `http3Exit` (cover) are the supported `quicStream` values; legacy Windows TUN and raw-IP QUIC-L3/1 are separate explicit choices. Profile mismatches and removed LUC/QUIC-FEC/thin-QUIC configs fail closed. The only automatic carrier retry is StreamCoreV1 moving new flows to same-port T1 when UDP is unavailable or lost; existing flows and failed Opens are never replayed.
- **Admission:** the exit authenticates a bearer token and authorizes the numeric destination and port. Missing authentication is not a bypass. On cover requests, missing or invalid tokens are handled as ordinary cover traffic, not as an error page that reveals the tunnel.
- **No open relay:** server allowlists default to deny and contain numeric CIDRs, not hostnames. TCP and UDP allowlists are independent. QUIC-L3/1 has its own allowlist with protocols and optional ports.

## Secrets, certificates, and permissions

- Never put raw tokens or private keys in configuration JSON. Use `credential` and certificate `{ "path": ... }` or secret references.
- File credentials and `kind: "file"` secrets require `--secret-file-root <dir>`; the secret is a single owner-only file under that root, at most 4096 bytes. `store` secret references are rejected by the CLI.
- `manualPem` and `manualPfx` require `--allow-external-certificate-files` on both `check-config` and `serve`. Certificate and key files must be owner-only; ServerHost reports `host.certificate_preflight_failed` otherwise. On Windows restrict the ACL to the current user, `SYSTEM`, and `Administrators`; on Unix use `chmod 600`.
- `selfSigned` certificates are ephemeral per start and marked HIGH RISK. They suit local development only and break clients that pin trust across restarts.
- The `acme` lifecycle is host-owned and explicit, but public-CA issuance and live DNS verification are not qualified. There is no dedicated ACME management CLI.
- The token store holds SHA-256 digests in `bearer-tokens.json`, not plaintext tokens. Keep the store directory private (Unix mode 700, restricted Windows ACL). Plaintext is printed once or written once to a new protected file with `--output`.

## Tokens and authentication

```text
Lingran.ServerHost token issue  --store <absolute-dir> --label <label> [--lifetime-days 1-90] [--output <absolute-new-file>]
Lingran.ServerHost token list   --store <absolute-dir>
Lingran.ServerHost token revoke --store <absolute-dir> --id <guid>
Lingran.ServerHost token rotate --store <absolute-dir> --id <guid> [--lifetime-days 1-90] [--output <absolute-new-file>]
```

Issue a separate token per client or device so it can be revoked or rotated independently. `--store` must be absolute. Losing plaintext requires issuing a new token or rotating the credential; it cannot be recovered from the server store. Client credentials should come from an environment variable or an owner-only file, not command history or a repository file. See the [CLI reference](cli.md) and [Server: Bearer tokens](server.md#bearer-tokens).

## Network behavior and fail-closed design

- The local proxy listens on a loopback IP literal only; LAN sharing (`lanShare.enabled`) is rejected. HTTP CONNECT and SOCKS5 CONNECT are the supported entry points. SOCKS5 UDP ASSOCIATE fails closed because no current profile carries UDP exits.
- There is no direct fallback for policy-allowed traffic when the selected exit fails. Protected, `block`, and `reject` decisions are never a direct bypass. New flows skip unhealthy exits; existing flows are not rerouted mid-stream.
- The server exit performs no DNS lookup. Name resolution, when used, is in-process on the client under explicit `dns.mode: custom`; there is no OS resolver fallback and no DNS listener.
- UDP DATAGRAM exits, QUIC-FEC/1, QUIC-UDP-FEC/1, LUC/1 and LegacyV0/thin-QUIC profiles were removed; their fields/options are rejected and no UDP exit is offered. StreamCoreV1's internal recovery is not the removed QUIC-FEC product profile.
- TUN, system-proxy integration, and L3 are explicit opt-ins with per-run flags or consent. System-proxy changes are journalled and must be restored or recovered; real OS proxy mutation is not verified in this tree. Linux `network-tuning` is never automatic, requires root and `--consent`, changes only `net.ipv4.tcp_wmem` and `net.ipv4.tcp_rmem` maxima up to 32 MiB, and never touches `net.core.*`.
- The Windows L3 server gateway uses WinDivert 2.2.2 over its signed driver, not WFP kernel NAT. Official WinDivert 2.2.2 is LGPLv3/GPLv2 with LGPLv3 selected for distribution; notice/source-offer obligations are handled as a packaging task and no bundled-driver claim is made until that work lands. The shared `L3QuicServer` synthesizes bounded sender-directed IPv4 Fragmentation Needed / IPv6 Packet Too Big errors for oversized downstream lease packets, and the WinDivert forward ICMP-error path admits only those exact types/codes for allowlisted destinations (see [QUIC-L3/1 host opt-in](l3-host.md#downstream-pmtu-signaling)). Legacy Windows TUN uses Wintun 0.14.1 with elevation and has injected-double tests only.

## Privacy and anti-detection limits

`http3Exit` shares one cover port between HTTP/1.1, HTTP/2, and HTTP/3, and the client sends an unauthenticated cover probe before authenticated exit requests. The optional client-only `lookProfile: u2Look` selects a managed QUIC look stack; it does not change server semantics. These are protocol features, not proof of undetectability.

Measured loopback throughput with `u2Look` remains about 2× slower than native MsQuic on large transfers. T1 fairness runs against Xray are namespace/loopback evidence (T1 lost the 120 ms/1% cell), and no speed advantage over VLESS, Hysteria2 or upstream Tsubasa is established. The anti-detection C1 gate has not passed; convergence-surface tests only pin active-probe rejection and malformed-UDP handling in local loopback. Final hardening is incomplete and no production or anti-censorship guarantee is made. See [Protocols and modes](protocols.md) and [Status and limits](status.md) for the actual contracts and gaps.

## Operational security checklist

- **Service management:** Optional C# ServerHost `service install|uninstall|status` commands manage systemd, launchd or Windows SCM and require elevation; nothing is auto-installed. `service/` contains only `service/README.md`, with no shell or PowerShell helper. Archive smoke validates README/help and C# unit tests use a fake runner/filesystem; real service-manager installation and runtime are not qualified.
- Keep certificates, private keys, token stores, and state directories owner-only and outside the repository.
- Replace example hostnames, endpoints, allowlists, and paths before any real deployment.
- Use the narrowest destination CIDRs and ports that work; keep TCP and UDP allowlists separate; rotate tokens on client loss or suspicion.
- Pass explicit `--trust-root` and, when needed, `--dns-trust-root`; never disable certificate validation or rely on `--tls12-compatibility` for QUIC.
- Protect TUN/L3 state directories, do not delete active journals, and resolve `l3.rollback_failed` / `l3.recovery_failed` before restarting.
- Check logs for failed authentication, carrier fallback/readiness failures and removed-profile validation errors; follow [Troubleshooting](troubleshooting.md) instead of opening allowlists.

## What is not claimed

This tree has no completed independent security audit, production qualification, signed installer, general OS service, or v1 completion (macOS has only an unsigned opt-in L3 LaunchDaemon helper, documented in [QUIC-L3/1 host opt-in](l3-host.md#macos-launchdaemon-service-helper)). Anti-detection superiority is not established, and six-platform delivery is not complete: Android and iOS are previews with build evidence, not runtime-qualified VPN apps. See [Status and limits](status.md) and [QUIC-L3/1 host opt-in](l3-host.md) for the full boundary.

---

**English** | [简体中文](../zh-CN/security.md) · [Documentation index](index.md)
