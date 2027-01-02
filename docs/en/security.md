# Security and trust

**English** | [简体中文](../zh-CN/security.md) · [Documentation index](index.md) · [Quick start](quick-start.md)

This page describes the security model, permissions and operational limits of Lingran.

## Trust model

- **Transport:** TLS 1.3 only for StreamCore, FastTCP raw and TLS-TCP; 0-RTT is never offered or accepted. The client validates the server certificate against explicit trust roots (`--trust-root`), replacing platform trust. Encrypted DNS uses a separate `--dns-trust-root`.
- **Profiles and carriers:** `quicStream.profile` is `streamCore` (default) or `tlsTcp`. FastTCP raw is the optional middle tier of StreamCore, selects `lossyWan` by default and derives its port, bootstrap URI and key environment variable; raw requires the shared admission key and a raw device/permission. All three carriers carry TCP, UDP and ICMPv4/ICMPv6 echo. Missing raw prerequisites produce a warning and skip only the raw tier while StreamCore and TLS-TCP continue. Unknown or removed profile names and fields fail validation. Tiers are tried best-first and a lower tier is used only when a better one is unavailable or lost; only new flows switch, existing flows are never migrated or replayed, and when all tiers are down new flows fail closed. Certificate, hostname and token checks are never relaxed.
- **Admission:** the exit authenticates a bearer token and authorizes the numeric destination; TCP and UDP also require an allowed port. Missing authentication is not a bypass. On cover requests, missing or invalid tokens are handled as ordinary cover traffic, not as an error page that reveals the tunnel.
- **No open relay:** the server allowlist defaults to deny and contains numeric CIDRs and ports, never hostnames. TCP and UDP require both a destination CIDR match and a listed port; ICMPv4/ICMPv6 echo has no port and is allowed only when the destination address is inside a configured CIDR. The rules are shared by all three carriers, and the exit performs no DNS lookup.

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

- The local proxy listens on a loopback IP literal only; LAN sharing (`lanShare.enabled`) is rejected. HTTP CONNECT, SOCKS5 CONNECT and SOCKS5 UDP ASSOCIATE are supported. UDP is carried over the active carrier: StreamCore and FastTCP raw use native unreliable encrypted datagrams, while TLS-TCP carries each UDP association as a bounded FIFO message stream inside a TLS-TCP flow and serializes ICMP echo inside one flow. Switching the active carrier closes existing UDP and ICMP associations; they are never migrated. The exit applies the numeric allowlist to every flow and performs no DNS lookup; the client data endpoint is bound only after authentication and authorization.
- There is no direct fallback for allowed traffic when the selected exit or carrier fails. Protected, `block` and `reject` decisions are never a direct bypass. New flows skip unhealthy exits and carriers; existing flows are not rerouted mid-stream.
- **TUN and VPN:** a `tun` section with `mode: split` or `mode: full` makes the CLI enter ProxyTunHost automatically and Desktop run the same global/split TUN path; Android and iOS run a full-tunnel VPN and reject `tun.mode: split` with `mobile.config.tun_split_unsupported`. TCP is terminated by the in-process user-space stack and, like captured UDP and ICMPv4/ICMPv6 echo, is dispatched through the shared ClientHost policy and selected carrier. Protected destinations stay bypassed, private-range capture is an explicit route opt-in, loopback/local/broadcast/platform-reserved destinations and resolved relay endpoints are protected, and at least one connected direct relay endpoint is required. TUN rejects `systemProxy.enabled`, custom DNS, `--rule-set-store` and `--system-dns`; DNS sent to UDP/53 is ordinary tunneled UDP payload. Startup failures roll back or retain a journal; a failed rollback faults and exits nonzero.
- The server exit performs no DNS lookup. Policy name resolution, when used, runs in-process on the client under explicit `dns.mode: custom` with no OS resolver fallback; plain `run` opens no DNS listener. With explicit system DNS takeover (`run --system-dns` or the desktop System DNS toggle, off by default, and unavailable with TUN), the client binds loopback-only UDP and TCP listeners on `127.0.0.1:53` and `[::1]:53` and forwards to the configured upstreams directly. These DNS queries are **not tunnelled through the proxy** and are visible to the DNS upstream. Takeover accepts encrypted DoH/DoT upstreams with IP-literal endpoints and explicit `--dns-trust-root` trust, or plaintext UDP/TCP upstreams only on loopback addresses; system mode, Fake-IP and hostname endpoints are rejected.
- **Platform state:** Windows proxy TUN uses the bundled Wintun 0.14.1 adapter with NetTCPIP/PowerShell address, route and scoped inbound ICMP firewall changes owned by a durable transaction journal; Linux and macOS use their platform TUN and route backends. Loading Wintun or WinDivert requires elevated permissions. WinDivert 2.2.2 backs the raw FastTCP client/server carrier only, not proxy TUN. System DNS takeover, system-proxy integration and Linux `network-tuning` remain explicit opt-ins; DNS/proxy changes are journalled, rolled back on failure and must be restored or recovered, and an unresolved journal blocks a new takeover. Linux `network-tuning` is never automatic, requires root and `--consent`, changes only `net.ipv4.tcp_wmem` and `net.ipv4.tcp_rmem` maxima up to 32 MiB, and never touches `net.core.*`.

## Cover traffic and privacy

Cover is plain HTTPS on the configured `listeners`; unauthenticated cover requests and requests with missing or invalid bearer tokens receive the configured cover site. StreamCore, FastTCP raw and TLS-TCP carry tunnel traffic only after authentication and admission. There is no alternate cover protocol profile or client appearance stack. TUN/VPN forwards captured traffic only through the selected carriers and is not an anonymity system; exit operators can observe destination addresses and traffic metadata permitted by policy. Throughput depends on network conditions, kernel and hardware.

## Operational checklist

- **Service management:** Optional C# ServerHost `service install|uninstall|status` commands manage systemd, launchd or Windows SCM and require elevation; nothing is auto-installed. See [Server configuration](server.md).
- Keep certificates, private keys, token stores, TUN state directories and journals owner-only and outside the repository.
- Replace example hostnames, endpoints, allowlists, and paths before any real deployment.
- Use the narrowest destination CIDRs and only required ports. TCP and UDP require a CIDR-and-port match, but ICMPv4/ICMPv6 echo is authorized by destination CIDR alone, so every listed CIDR also permits echo to its addresses. Rotate tokens on client loss or suspicion.
- Pass explicit `--trust-root` and, when needed, `--dns-trust-root`; never disable certificate validation or use `--tls12-compatibility` with `quicStream`.
- Protect TUN, system-proxy and system-DNS state directories, do not delete active journals, and resolve failed rollback or recovery errors before restarting. After an interrupted system DNS session, run `lingran system-dns-recover` or `system-dns-restore` with the same state directory and target options and administrator privileges.
- Check logs for failed authentication, carrier fallback/readiness failures and configuration validation errors; follow [Troubleshooting](troubleshooting.md) instead of opening allowlists.

## Limits

Lingran does not ship a signed installer or complete general OS service management. It does not provide an OS-wide kill switch or Fake-IP. TUN/VPN capture depends on platform permissions, devices and route control; Windows Wintun/NetTCPIP/firewall and Linux/macOS route backends have code and fake-backend tests, but real elevation and real-device TUN/VPN paths have not been validated end to end. Mobile clients support only a full tunnel. System DNS takeover only redirects the system resolver to a loopback forwarder: DNS upstream traffic is direct rather than tunnelled, and abrupt termination leaves a journal that must be recovered explicitly. System DNS management is unavailable where the platform tools, permissions or resolver layout cannot be safely controlled, and cannot be combined with TUN. See [TUN and VPN](tun.md) and [Troubleshooting](troubleshooting.md) for platform-specific permissions and limits.

---

**English** | [简体中文](../zh-CN/security.md) · [Documentation index](index.md)
