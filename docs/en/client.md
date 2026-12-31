# Client configuration and use

**English** | [简体中文](../zh-CN/client.md) · [Documentation index](index.md) · [Quick start](quick-start.md)

`tsubasa` is the foreground proxy client. By default it listens only on loopback and offers HTTP CONNECT, SOCKS5 CONNECT, and — only when negotiated — SOCKS5 UDP ASSOCIATE. Allowed flows go to a selected node over QUIC-STREAM/1; there is no direct fallback. The Windows TUN mode is separate and requires explicit flags.

## Configuration file rules

- UTF-8 version-1 JSON, at most 262,144 bytes and nesting depth 32.
- Unknown fields, duplicate fields, wrong-case names, comments, trailing commas, and non-integer values where integers are required are rejected.
- Paths are absolute. Credentials use references, never raw tokens.
- Validation is static unless noted; restart the client after editing the configuration.

## Minimal LegacyV0 configuration

This matches the [Quick start](quick-start.md); adjust paths and the node endpoint to your server.

```json
{
  "version": 1,
  "localProxy": { "bind": "127.0.0.1", "port": 7890 },
  "nodes": [
    {
      "id": "edge-a",
      "name": "Edge A",
      "endpoint": "https://edge.example.com:8443/",
      "credential": { "kind": "environment", "name": "TSUBASA_EDGE_A_TOKEN" }
    }
  ],
  "pools": [
    { "id": "primary", "members": ["edge-a"], "selector": "failover" }
  ],
  "policy": { "defaultPool": "primary" }
}
```

## Top-level fields

| Field | Required | Purpose |
| :--- | :--- | :--- |
| `version` | Yes | Integer `1`. |
| `localProxy` | Yes | Loopback HTTP/SOCKS5 entry. Defaults to `127.0.0.1:7890`. |
| `nodes` | Yes | 1–256 remote exit nodes. |
| `pools` | Yes | 1–64 pools of existing node IDs. |
| `policy` | Yes | Default pool and ordered routing rules. |
| `dns` | No | Explicit in-process DNS settings for domain targets. Default mode is `system`. |
| `tun` | No | Windows TUN capture settings. Requires explicit `run` flags; see [Windows TUN](windows-tun.md). |
| `systemProxy` | No | Explicit OS proxy integration flag. See [System proxy](protocols.md#system-proxy). |
| `lanShare` | No | Present in the schema only. Enabling it is rejected by the CLI and is not supported. |
| `quicStream` | No | Profile and transport tuning for the QUIC-STREAM/1 client. |

## Local proxy

`localProxy.bind` must be a loopback IP literal (default `127.0.0.1`); `localProxy.port` defaults to 7890. The client is not a LAN-sharing proxy. Applications can use it as an HTTP proxy (CONNECT) or SOCKS5 proxy. SOCKS5 UDP ASSOCIATE is advertised only when the client opted in with `quicStream.enableDatagrams: true`, the selected node opted in on the server with `quicStream.udpExit.allow`, and the QUIC association negotiated DATAGRAM; otherwise UDP is unavailable and fails closed. TCP is unaffected. This UDP path is LegacyV0 only; QUIC-FEC/1 uses DATAGRAM internally for TCP exits and does not open UDP exits.

## Nodes

| Field | Rules |
| :--- | :--- |
| `id` | Unique node identifier referenced by pools. |
| `name` | Optional display name. |
| `endpoint` | HTTPS URL with no userinfo, query, or fragment. Its port depends on the profile below. |
| `serverName` | Optional hostname override for certificate validation and SNI. Defaults to the endpoint host. Use it when the endpoint is an IP literal but the certificate names a host. |
| `credential` | Secret reference `{ "kind": "environment|file|store", "name": "..." }`. Holds a bearer token issued by the server. |

| Profile | Node `endpoint` |
| :--- | :--- |
| `legacyV0` (default) | The server `quicStream` UDP endpoint, for example `https://edge.example.com:8443/`. It is not the cover TCP port. |
| `http3Exit` | The public cover endpoint on the shared TCP/UDP port, for example `https://edge.example.com/` or `https://edge.example.com:443/`. |

The CLI supports `environment` and `file` credential references. The `file` kind requires `--secret-file-root <dir>`; the named file must be a single owner-only file of at most 4096 bytes under that root. The `store` kind is not supported by the CLI. Never put a raw token in the configuration.

## Pools and selectors

Each pool has a unique `id`, `members` (1–64 existing node IDs), and a `selector`:

| Selector | Notes |
| :--- | :--- |
| `auto` | Default selector. |
| `smart` | Chooses using exit health and available measurements. |
| `manual` | Pins one node. Requires `manualNodeId`, which must be a member of the pool. |
| `failover` | Uses the first healthy member in member order. |
| `loadBalance` | Distributes flows across healthy members. |

Exit health is derived from the live runtime exit. New flows skip unhealthy exits; an existing flow is never rerouted mid-stream. The policy always selects a pool and a node; pool membership is validated at load time.

## Policy and rules

`policy` fields:

| Field | Rules |
| :--- | :--- |
| `defaultPool` | Required; must name an existing pool. The implicit terminal route sends unmatched traffic here. |
| `ruleSetIds` | Optional; 0–64 rule-set IDs used by rules. |
| `rulesVersion` | Required and must be `1` when `rules` is non-empty. |
| `rules` | Optional; 1–128 rules. Each has a unique `id`, a non-empty `match`, and an `action`. |

`action` is `block`, `reject`, or `route`. A `route` action requires `pool`; `block` and `reject` must not have one. Rules are evaluated in order and the first match wins. Missing or unknown facts cause a rule to be skipped, not to match.

`match` is an object with one or more of these fields (values inside a list are ORed; different fields are ANDed):

| Match field | Values |
| :--- | :--- |
| `domainExact` | Up to 64 exact domain names. |
| `domainSuffix` | Up to 64 domain suffixes. |
| `destinationCidr` | Up to 64 CIDR prefixes. |
| `destinationPorts` | Up to 64 ports, each 1–65535. |
| `transport` | `tcp` or `udp`. |
| `ruleSet` | A rule-set ID declared in `ruleSetIds`; optional `ruleSetVersion`. |

Each list must be non-empty with distinct values. Security protections are built in: loopback, link-local, multicast, broadcast, the source/local address, and platform-reserved ranges are protected/direct-only; private ranges (`10.0.0.0/8`, `100.64.0.0/10`, `172.16.0.0/12`, `192.168.0.0/16`, `fc00::/7`) are direct by default unless an earlier explicit RuleBased route covers them. The CLI host dispatches only a `route` to a selected exit; protected, `block`, and `reject` decisions are never a direct bypass.

Example policy using the embedded `airlane-ads` rule set:

```json
"policy": {
  "defaultPool": "primary",
  "ruleSetIds": ["airlane-ads"],
  "rulesVersion": 1,
  "rules": [
    {
      "id": "block-ads",
      "match": { "ruleSet": "airlane-ads", "transport": "tcp" },
      "action": "block"
    },
    {
      "id": "route-work",
      "match": { "domainSuffix": ["example.com"], "transport": "tcp" },
      "action": "route",
      "pool": "primary"
    }
  ]
}
```

### Rule sets

Embedded catalog: release `v20261227` with 16 sets: `airlane-cn`, `airlane-ads`, `airlane-gfw`, `airlane-google`, `airlane-microsoft`, `airlane-apple`, `airlane-ai`, `airlane-streaming`, `airlane-gaming`, `airlane-social`, `airlane-dev`, `airlane-private`, `airlane-iran`, `airlane-iran-blocked`, `airlane-russia`, `airlane-ru-blocked`. The rule-set feed uses GitHub HTTPS and digests; it does not use an offline publisher signature or pinned signing key. Rule-set matching is evidence-based and skips rules with missing facts.

- `tsubasa rule-sets-bootstrap --store <dir>` initializes a local store offline from the embedded catalog.
- `--rule-set-store <dir>` loads a persisted store read-only for `check-config` and `simulate-policy`, and at startup for `run`.
- During `run`, the feed scheduler checks the authorized GitHub feed when due. An adopted update takes effect on the next start; there is no hot reload. Keep one writer per store (there is no OS lock).

## DNS

`dns.mode` is `system` (default) or `custom`. Domain targets require `custom` DNS in the CLI; with `system` mode, use IP literals or configure custom DNS. The client never falls back to the OS resolver for an explicit custom DNS setup, and every resolved A/AAAA address is re-evaluated by policy. Resolution is in-process; no DNS listener is started.

`custom` mode requires 1–16 `pools`, a `defaultPool`, and 1–8 `upstreams` per pool:

| Upstream `type` | Fields |
| :--- | :--- |
| `doh` | `url`: HTTPS URL. |
| `dot` | `host`: hostname or IP literal; optional `port` (default 853). |
| `udp` / `tcp` | `address`: IP literal; optional `port` (default 53). |

Encrypted DNS (`doh` and `dot`) requires `--dns-trust-root <file>`. The bundle replaces platform trust roots for encrypted DNS and must validate the DNS endpoint's TLS certificate; the QUIC `--trust-root` is separate. The CLI schema has no DNS bootstrap address field, so hostname-based DoH/DoT endpoints fail closed with `bootstrap_required`; use an IP literal in the `doh` URL or `dot.host` today. `fakeIp` exists in the schema only: the CLI rejects it with `cli.dns_fakeip_unsupported`.

Example custom DNS using an IP-literal DoT upstream. Pass a separate PEM trust bundle for the DoT server with `--dns-trust-root <file>`; for `1.1.1.1:853` it must trust Cloudflare's DoT certificate (for example, it must contain the relevant public root CA). Do not pass the private `ca.pem` created for the QUIC server in Quick start unless it actually issued the DoT server's certificate.

```json
"dns": {
  "mode": "custom",
  "pools": [
    {
      "id": "resolver",
      "upstreams": [
        { "type": "udp", "address": "1.1.1.1", "port": 53 },
        { "type": "dot", "host": "1.1.1.1", "port": 853 }
      ]
    }
  ],
  "defaultPool": "resolver"
}
```

## QUIC-STREAM/1 settings

| Field | Default | Allowed values |
| :--- | :--- | :--- |
| `profile` | `legacyV0` | `legacyV0`, `http3Exit`. Must match the server profile; there is no fallback. |
| `lookProfile` | omitted (platform MsQuic look) | `u2Look` is accepted only with `profile: http3Exit`; it selects the managed client-only QUIC look stack (QuicLook M4) with no silent fallback. It rejects explicit receive-window/buffer tuning, `congestionControl: bbr`, and `enableDatagrams`. Measured loopback throughput remains about 2x slower than native MsQuic on large transfers; no speed-win or final anti-detection qualification is claimed, and the u2Look anti-detection evaluation has not passed. |
| `enableDatagrams` | `false` | `true` enables client DATAGRAM negotiation for the LegacyV0 UDP exit opt-in and is required when `fec.enabled: true`. It does not enable UDP by itself: UDP needs server `udpExit.allow`; QUIC-FEC/1 needs both sides' `fec.enabled`. Rejected with `http3Exit`. |
| `fec` | omitted; `enabled: false` | QUIC-FEC/1 settings (`enabled`, `tcpFec`, `udpFec`, and tuning fields). `enabled: true` opts into the separate TCP-only `ts1-quic-fec/1` profile and requires `enableDatagrams: true` and a server with `fec.enabled: true`. `tcpFec` must stay `true`; `udpFec` must stay `false` (UDP CDF is not implemented). Client-only `allowPlainFallback` retries plain v1 only on ALPN `0x178` before bearer. Fields and ranges: [QUIC-FEC/1](quic-fec.md). |
| `streamReceiveWindowBytes` | 16777216 | Power of two from 1 MiB to 64 MiB. |
| `streamReceiveBufferBytes` | 65536 | 4 KiB to 1 MiB. |
| `connectionFlowControlWindowBytes` | 67108864 | Power of two from 4 KiB to 256 MiB; at least the stream window. |
| `congestionControl` | `cubic` | `cubic`, `bbr`. |

See [Protocols and features](protocols.md) for the profile contracts and UDP limits. QUIC-FEC/1 is not wired into Desktop. `run` and `check-config` accept `--quic-fec`/`--no-quic-fec` and the `--quic-fec-*` tuning flags to override `quicStream.fec` for that run; `--quic-fec-udp` and `--no-quic-fec-tcp` fail closed. No throughput or anti-detection superiority is claimed.

## TUN (explicit flags required)

The schema accepts a `tun` section, but plain `run` and `check-config` reject it (`client_host.unsupported_capability`). TUN runs only with explicit `run --tun-adapter <name> --tun-state-dir <dir>` flags, a numeric IPv4 split or full configuration with `includeIpv6: false`, the Wintun DLL, and elevation. TUN rejects custom DNS, `systemProxy.enabled`, and `--rule-set-store`. It carries numeric IPv4 TCP only; see [Windows TUN opt-in](windows-tun.md). A separate explicit opt-in QUIC-L3/1 raw-IP path uses an `l3` section plus `run --l3 --l3-state-dir <dir>` (not the `tun` section); see [QUIC-L3/1 host opt-in](l3-host.md).

```json
"tun": {
  "mode": "split",
  "includeIpv6": false,
  "routes": ["203.0.113.0/24"]
}
```

## System proxy

Setting `systemProxy.enabled: true` requires per-run consent flags; `--system-proxy-consent <windows|linux-gnome|macos>` and `--system-proxy-app-data <existing-absolute-directory>`, plus `--system-proxy-service <name>` on macOS. Supplying the flags while `systemProxy.enabled` is false is rejected. Normal exit restores the previous settings; `system-proxy-restore` and `system-proxy-recover` are explicit maintenance commands. Real OS proxy mutation is not verified. See [System proxy](protocols.md#system-proxy).

## Command reference

```text
tsubasa help
tsubasa check-config --config <file> [--secret-file-root <dir>] [--rule-set-store <dir>]
tsubasa check-config --config <file> --check-secrets --trust-root <file>
tsubasa run --config <file> --trust-root <file> [--dns-trust-root <file>]
tsubasa simulate-policy --config <file> --facts <file> [--rule-set-store <dir>]
tsubasa rule-sets-bootstrap --store <dir>
tsubasa system-proxy-restore  --system-proxy-consent <mode> --system-proxy-app-data <dir> [--system-proxy-service <name>]
tsubasa system-proxy-recover  --system-proxy-consent <mode> --system-proxy-app-data <dir> [--system-proxy-service <name>]
```

| Command | Behaviour |
| :--- | :--- |
| `check-config` | Validates the config without binding sockets. Plain mode does not resolve credentials or check the TLS connection. `--check-secrets` resolves the credential and composes the real client host, so it requires `--trust-root`; `--dns-trust-root` is additionally required for encrypted DNS. |
| `run` | Starts the loopback proxy (or explicit TUN mode). Requires `--trust-root`. The trust-root file is UTF-8 PEM with 1–64 `CERTIFICATE` blocks, at most 1 MiB, and replaces platform trust. It is never stored in the config. |
| `simulate-policy` | Offline what-if evaluation of synthetic flow facts; opens no socket, performs no DNS or secret access, and does not run the rule-set feed. |
| `rule-sets-bootstrap` | Initializes a rule-set store from the embedded catalog without network access. |
| `system-proxy-restore` / `system-proxy-recover` | Restores normal or interrupted OS proxy transactions with explicit consent arguments. |

Exit codes: `0` for success or clean shutdown, `1` for configuration/runtime failures, `2` for usage errors. Errors go to stderr as `error: <code> [<json-path>]: <message>`. On Ctrl+C, the client stops and releases its listener.

## Simulating policy offline

`simulate-policy` uses strict flow facts, version 1, 1–256 flows, at most 262,144 bytes. A flow may contain `domain`, `destinationAddress`, `sourceAddress`, `destinationPort`, `sourcePort`, and `transport` (`tcp` or `udp`); no other fields are accepted.

```json
{
  "version": 1,
  "flows": [
    { "domain": "example.com", "destinationPort": 443, "transport": "tcp" },
    { "destinationAddress": "1.1.1.1", "destinationPort": 443, "transport": "tcp" }
  ]
}
```

The report lists decisions, selector results, and rule explanations. It uses synthetic healthy exits with unknown measurements and fresh sticky state per flow. A simulated `route` is not authorization to connect; only real runtime dispatch uses live exit health.

## Not available on this client

- LAN sharing: `lanShare.enabled` is rejected.
- Fake-IP on the CLI: the schema field exists but is rejected.
- A system-wide default VPN or transparent proxy: only the loopback proxy runs by default; TUN and system-proxy modes are explicit opt-ins.
- Relay hops, L3 forwarding, and a complete mobile VPN app: see [Status and limits](status.md). The separate explicit opt-in QUIC-L3/1 raw-IP host path (IPv4/IPv6, kernel-handled ICMP, Linux/macOS 14+ kernel server gateways and Windows WinDivert Model R2 gateway, Linux/Windows/macOS client route/address backend) is documented in [QUIC-L3/1 host opt-in](l3-host.md); the macOS gateway is dual-stack with a scoped bounded C# IPv4 Fragmentation Needed fallback for the XNU dropped-error bug (real gate run 52879994546; live macOS server-gateway + MsQuic client-session raw-packet slice passed in run 52956904443, routed L3TunHost client + gateway E2E on one host remains blocked by the single XNU FIB, not accepted M2-M), and the Windows gateway uses operator-supplied WinDivert 2.2.2 (not WFP kernel NAT; release/LGPL approval pending). The Linux client full-path E2E gate passed at reviewed tip `0b99e044` on 2026-12-30 (real TUN + `L3TunHost` + QUIC + kernel gateway + real TCP/UDP/ICMP targets, including clean `StopAsync` rollback). The Windows and macOS client backends have real Wintun/utun address/route transaction gates; the Windows client over a WSL2 Linux kernel gateway passed dual-stack IPv4+IPv6 socket-level E2E in CI `52966391122` at tip `afe19e14` (UDP4/TCP4/ICMPv4 echo and translated ICMPv4 errors; UDP6/TCP6/ICMPv6 echo and translated ICMPv6 errors; policy deny and clean rollback; with a test-scoped IPv6 default-path fixture and scoped ICMPv4 type 3 / ICMPv6 type 1 firewall rules verified removed), and the Windows WinDivert server gateway passed a real dual-stack host-path gate with a WSL2 Linux client in CI `52957182717` at tip `10541758` (same protocol coverage, policy deny and client/gateway rollback). The historical single-host partial run `52821799186` is recorded in l3-host.md. The Windows client -> Windows WinDivert server same-topology path and Windows/macOS full-tunnel remain unproven; on Windows/macOS full-tunnel/IPv6 bypass routes are plan/fake-system only, no routed macOS L3TunHost client TUN + QUIC + server gateway traffic run is claimed (the live server-gateway + MsQuic client-session raw-packet slice passed in run 52956904443), and macOS adds no signing or DNS takeover. Relay and a user-facing non-opt-in L3 forwarding runtime are not delivered. The Android client foundation is build-verified only (shared client-v1 configuration loader, real `L3QuicTunClient`/`L3QuicClientSession` wiring, capture-aware TUN planning and bounded reconnect; CI run `52746219529`), runtime-unverified on Android, and fails closed on missing/invalid configuration or a failed native preflight. The iOS client foundation wires operator-provisioned App Group L3 configuration, trust roots and credential files into the shared QUIC-L3/1 client (`L3QuicTunClient`/`L3QuicClientSession`), a production `NETunnelProviderManager` controller and a `NEPacketTunnelProvider` over `NEPacketTunnelFlow`, and links CI-built pinned static MsQuic/OpenSSL archives; it is verified only by an unsigned simulator build and 55 managed tests. It has not run on a device or simulator, is not signed or provisioned, has no configuration import UI, and a missing/invalid configuration fails closed before the tunnel starts.

---

**English** | [简体中文](../zh-CN/client.md) · [Documentation index](index.md)
