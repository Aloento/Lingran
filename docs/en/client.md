# Client configuration and use

**English** | [简体中文](../zh-CN/client.md) · [Documentation index](index.md) · [Quick start](quick-start.md)

`lingran` is the foreground proxy client. By default it listens only on loopback and offers HTTP CONNECT, SOCKS5 CONNECT, and — only when negotiated — SOCKS5 UDP ASSOCIATE. Allowed flows go to a selected node over QUIC-STREAM/1 or the explicit raw-IP QUIC-L3/1 path. There is no direct fallback. TUN, system-proxy integration, and L3 require explicit opt-in flags.

For every command and flag, see the [CLI reference](cli.md).

## Configuration file rules

- UTF-8, `version: 1` JSON, at most 262,144 bytes and nesting depth 32.
- Unknown fields, duplicate fields, wrong-case names, comments, trailing commas, and non-integer values where integers are required are rejected.
- Every path must be absolute. On Windows write backslashes as `\\` in JSON.
- Credentials use references, never raw tokens.
- Validation is static unless noted. Restart the client after editing the configuration.

## Minimal LegacyV0 configuration

This matches the [Quick start](quick-start.md). Adjust paths and the node endpoint to your server.

```json
{
  "version": 1,
  "localProxy": { "bind": "127.0.0.1", "port": 7890 },
  "nodes": [
    {
      "id": "edge-a",
      "name": "Edge A",
      "endpoint": "https://edge.example.com:8443/",
      "credential": { "kind": "environment", "name": "LINGRAN_EDGE_A_TOKEN" }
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
| `dns` | No | Explicit in-process DNS settings. Default mode is `system`. |
| `tun` | No | Legacy Windows TUN capture settings. Requires explicit `run` flags; see [Windows TUN opt-in](windows-tun.md). |
| `systemProxy` | No | Explicit OS proxy integration switch. See [System proxy](protocols.md#system-proxy). |
| `lanShare` | No | Present in the schema only. Enabling it is rejected and it is not supported. |
| `quicStream` | No | Profile and transport settings for the QUIC-STREAM/1 client. |
| `l3` | No | Raw-IP QUIC-L3/1 settings. Requires explicit `--l3` flags; see [QUIC-L3/1 host opt-in](l3-host.md). |

## Local proxy

`localProxy.bind` must be a loopback IP literal (default `127.0.0.1`); `localProxy.port` defaults to 7890. The client is not a LAN-sharing proxy. Applications can use it as an HTTP proxy (CONNECT) or SOCKS5 proxy.

SOCKS5 UDP ASSOCIATE is advertised only when the client sets `quicStream.enableDatagrams: true`, the selected server allows UDP with `quicStream.udpExit.allow`, and the QUIC association negotiated DATAGRAM. Otherwise UDP is unavailable and fails closed; TCP is unaffected. This path is LegacyV0 only. QUIC-FEC/1 uses DATAGRAM internally for TCP exits and does not open UDP exits.

## Nodes

| Field | Rules |
| :--- | :--- |
| `id` | Unique node identifier referenced by pools. |
| `name` | Optional display name. |
| `endpoint` | HTTPS URL with no userinfo, query, or fragment. Its port depends on the profile. |
| `serverName` | Optional hostname override for certificate validation and SNI. Defaults to the endpoint host. Use it when the endpoint is an IP literal but the certificate names a host. |
| `credential` | Secret reference `{ "kind": "environment\|file", "name": "..." }` holding a bearer token issued by the server. The schema marks it optional, but the CLI host requires a credential reference on every configured node. |

| Profile | Node `endpoint` |
| :--- | :--- |
| `legacyV0` (default) | The server `quicStream` UDP endpoint, for example `https://edge.example.com:8443/`. It is not the cover TCP port. |
| `http3Exit` | The public cover endpoint on the shared TCP/UDP port, for example `https://edge.example.com/`. |
| `streamCoreV1` | The server `quicStream` shared UDP listener endpoint, for example `https://edge.example.com:8443/`. Only host and port are used; there is no path, query, userinfo or fragment. |
| `tlsTcpV1` | The server `quicStream` TCP endpoint, for example `https://edge.example.com:8443/`. It is a real TLS/TCP endpoint, not UDP or an HTTP/3 cover listener. |
| `l3` | The server `l3.port` endpoint, for example `https://edge.example.com:9443/`. |

The CLI supports `environment` and `file` credential references. `kind: "file"` requires `--secret-file-root <dir>`; the named file must be a single owner-only file of at most 4096 bytes under that root. The `store` kind is not supported by the CLI. Never put a raw token in the configuration.

## Pools and selectors

Each pool has a unique `id`, `members` (1–64 existing node IDs), and a `selector`:

| Selector | Notes |
| :--- | :--- |
| `auto` | Default selector. |
| `smart` | Chooses using exit health and available measurements. |
| `manual` | Pins one node. Requires `manualNodeId`, which must be a member of the pool. |
| `failover` | Uses the first healthy member in member order. |
| `loadBalance` | Distributes flows across healthy members. |

Exit health comes from the live runtime exit. New flows skip unhealthy exits; an existing flow is never rerouted mid-stream. The policy always selects a pool and a node; pool membership is validated at load time.

## Policy and rules

| Field | Rules |
| :--- | :--- |
| `defaultPool` | Required; must name an existing pool. Unmatched traffic is sent here. |
| `ruleSetIds` | Optional; 0–64 rule-set IDs used by rules. |
| `rulesVersion` | Required and must be `1` when `rules` is non-empty. |
| `rules` | Optional; 1–128 rules. Each has a unique `id`, a non-empty `match`, and an `action`. |

`action` is `block`, `reject`, or `route`. `route` requires `pool`; `block` and `reject` must not have one. Rules are evaluated in order and the first match wins. Missing or unknown facts cause a rule to be skipped, not to match.

`match` contains one or more fields. Values inside a list are ORed; different fields are ANDed:

| Match field | Values |
| :--- | :--- |
| `domainExact` | Up to 64 exact domain names. |
| `domainSuffix` | Up to 64 domain suffixes. |
| `destinationCidr` | Up to 64 CIDR prefixes. |
| `destinationPorts` | Up to 64 ports, each 1–65535. |
| `transport` | `tcp` or `udp`. |
| `ruleSet` | A rule-set ID declared in `ruleSetIds`; optional `ruleSetVersion`. |

Each list must be non-empty with distinct values. Built-in protections keep loopback, link-local, multicast, broadcast, the source/local address, and platform-reserved ranges protected or direct-only. Private ranges (`10.0.0.0/8`, `100.64.0.0/10`, `172.16.0.0/12`, `192.168.0.0/16`, `fc00::/7`) are direct by default unless an earlier explicit `route` rule covers them. The CLI host dispatches only a `route` decision to a selected exit; protected, `block`, and `reject` decisions are never a direct bypass.

Example policy using an embedded rule set (insert into the top-level object):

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

The embedded catalog is release `v20261227` with 16 sets: `airlane-cn`, `airlane-ads`, `airlane-gfw`, `airlane-google`, `airlane-microsoft`, `airlane-apple`, `airlane-ai`, `airlane-streaming`, `airlane-gaming`, `airlane-social`, `airlane-dev`, `airlane-private`, `airlane-iran`, `airlane-iran-blocked`, `airlane-russia`, `airlane-ru-blocked`. The feed uses GitHub HTTPS and digests; it has no offline publisher signature or pinned signing key. Matching is evidence-based and skips rules with missing facts.

- `lingran rule-sets-bootstrap --store <dir>` initializes a local store offline from the embedded catalog.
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

Encrypted DNS (`doh` and `dot`) requires `--dns-trust-root <file>`. That bundle replaces platform trust roots for encrypted DNS and must validate the DNS endpoint's TLS certificate; the QUIC `--trust-root` is separate. The CLI schema has no DNS bootstrap address field, so hostname-based DoH/DoT endpoints fail closed with `bootstrap_required`; use an IP literal in the `doh` URL or `dot.host`. `fakeIp` exists in the schema only and is rejected with `cli.dns_fakeip_unsupported`.

Custom DNS example using IP-literal upstreams. Pass a separate PEM trust bundle for the DoT server with `--dns-trust-root <file>`; for `1.1.1.1:853` it must trust Cloudflare's DoT certificate. Do not pass the private server CA from Quick start unless it actually issued the DNS server's certificate.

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

| Field | Default | Rules |
| :--- | :--- | :--- |
| `profile` | `legacyV0` | `legacyV0`, `http3Exit`, `streamCoreV1` or `tlsTcpV1`. Must match the server profile; there is no fallback except the explicit `legacyV0` + `tcpFallback` composite. |
| `tcpFallback` | `false` | LegacyV0 only. With a server that also sets `tcpFallback: true`, QUIC remains primary; only new flows switch to T1/TLS-TCP when QUIC startup fails/times out or an open fails before the session is connected. Existing flows are never migrated or replayed; both carriers down fails closed, never DIRECT. |
| `tlsTcpFlowWindowBytes` | 4194304 (4 MiB) | Per-flow T1 receive window, 4096–16777216 bytes; valid for `tlsTcpV1` or `legacyV0` + `tcpFallback`. This is not a QUIC stream window. |
| `lookProfile` | omitted | `u2Look` is accepted only with `profile: http3Exit`. It selects the managed client-only look stack with no silent fallback, fixes receive-window, buffer, and connection-window values, allows only `cubic`, and rejects `enableDatagrams`. Loopback throughput remains about 2× slower than native MsQuic on large transfers; anti-detection qualification has not passed. |
| `enableDatagrams` | `false` | Enables client DATAGRAM negotiation for the LegacyV0 UDP exit and is required when `fec.enabled` or `udpFec.enabled` is true. UDP still needs server `udpExit.allow`. Rejected with `http3Exit`. |
| `fec` | omitted; `enabled: false` | QUIC-FEC/1 TCP profile. `enabled: true` requires `enableDatagrams: true` and a server with `fec.enabled: true`. `tcpFec` must stay `true` and `udpFec` must stay `false`. Client-only `allowPlainFallback` retries plain v1 only when the server refuses the FEC ALPN before bearer. Tuning: [QUIC-FEC/1](quic-fec.md). |
| `udpFec` | omitted; `enabled: false` | QUIC-UDP-FEC/1 repair. `enabled: true` requires `enableDatagrams: true`, a server with `udpFec.enabled: true` and `udpExit.allow`, and is rejected with `http3Exit`. Cannot be combined with `fec.enabled`. Tuning: [QUIC-UDP-FEC/1](quic-udp-fec.md). |
| `streamReceiveWindowBytes` | 16777216 | Power of two from 1 MiB to 64 MiB. |
| `streamReceiveBufferBytes` | 65536 | 4 KiB to 1 MiB; QUIC only. A non-default value is rejected for `tlsTcpV1`; use `tlsTcpFlowWindowBytes`. |
| `connectionFlowControlWindowBytes` | 67108864 | Power of two from 4 KiB to 256 MiB; at least the stream window. |
| `congestionControl` | `bbr` on `legacyV0`; `cubic` on `http3Exit`/`u2Look`/`streamCoreV1` | `cubic` or `bbr`. The MsQuic `legacyV0`/FEC paths default to BBR; set `cubic` explicitly to opt out (`bbr` is not negotiated and has no automatic fallback). With `http3Exit`, only `cubic` is accepted (omitted resolves to `cubic`), and explicit `bbr` or non-default receive-window/buffer values are rejected (`config.option_not_allowed`) because the platform HTTP/3 client owns its transport parameters. `streamCoreV1` keeps its own CUBIC default and does not consume this knob. |
| `bbrInflightGain` | omitted (automatic) | Optional `double?` gain for the sender-side BBR inflight guard. Omitted/null resolves to 1.5 only when the effective profile is `legacyV0` and `congestionControl` is `bbr`; otherwise the guard is off. `0` explicitly disables it (accepted on any profile as a no-op). An explicit finite gain must be in `[1.0, 2.0]`; non-finite or out-of-range values fail with `config.out_of_range`, wrong JSON types with `config.invalid_type`, and nonzero values outside `legacyV0` + `bbr` with `config.option_not_allowed`. The guard reads only native statistics (target = gain × estimated BDP, activates at BDP ≥ 512 KiB, clamps 256 KiB–256 MiB, fails open) and never changes wire format or native CC. It is not created for `http3Exit`, CUBIC, FEC or UDP-FEC flows; a nonzero LegacyV0+BBR value alongside FEC/UDP-FEC is inert. |

`streamCoreV1` requires `--trust-root <file>` with explicit PEM anchors, an HTTPS node endpoint and a valid `serverName` (defaults to the endpoint host). The CLI composes `StreamCoreClientHostComposer` per plan node; each TCP exit flow opens a fresh connected UDP socket and one StreamCore + TLS 1.3 + TS1Q session (ALPN `ts1-streamcore/1`) to the selected server address, then sends the existing TcpExit open header. It rejects `lookProfile`, `enableDatagrams`, `fec`, `udpFec` and any QUIC-FEC CLI override. Runtime requires a TLS 1.3-capable platform provider; Windows 10 Schannel cannot negotiate TLS 1.3, so client `run` over TLS is not verified there (offline composition, credential checks and endpoint resolution are).

`tlsTcpV1` is a TCP-exit-only carrier: real TCP + TLS 1.3 with ALPN `ts1-tls-tcp/1`, TS1Q bearer admission inside TLS, and a length-framed credit-windowed flow mux (no custom TCP header or per-frame ACK/SACK/retransmission). It requires explicit `--trust-root` anchors, an HTTPS node endpoint and strict `serverName` validation; Windows 10 uses the C# portable TLS 1.3 backend. Defaults are a 4 MiB per-flow window and 64 concurrent flows; it rejects UDP exits, DATAGRAM, FEC, HTTP/3 cover co-binding and QUIC-only tuning. See [T1/TLS-TCP carrier](tls-tcp.md).

See [Protocols and modes](protocols.md) for profile behavior. `run` and `check-config` accept `--quic-fec`/`--no-quic-fec`, `--quic-udp-fec`/`--no-quic-udp-fec`, and their tuning flags to override `quicStream.fec` and `quicStream.udpFec` for that run. Unknown or unsupported FEC switches fail closed. No throughput or anti-detection superiority is claimed.

## QUIC-L3/1 raw-IP opt-in

An `l3` section is a separate raw-IP host path; it does not use the legacy `tun` section. Configuring `l3` requires `--l3 --l3-state-dir <absolute-directory>` on `check-config` and `run`, and `run` also requires `--trust-root <file>`. The flags without an `l3` section are rejected. `l3` conflicts with a configured `tun`, `systemProxy.enabled`, non-system DNS, and Fake-IP; it does not conflict with `quicStream`.

```json
"l3": {
  "nodeId": "edge-a",
  "port": 9443,
  "capture": { "mode": "split", "routes": ["203.0.113.0/24"] },
  "interfaceName": "tsl3c0"
}
```

`capture.mode` is `split` (default; 1–128 canonical unique routes) or `full` (no `routes`; captures `0.0.0.0/0` and `::/0`). `requestedMtu` defaults to 1500 (1280–1500); `captureTable` defaults to 51820; `bypassRuleBasePriority` defaults to 16000 and `dispatchRulePriority` to 17000. Linux, Windows, and macOS client route/address backends exist, with different test evidence and limits; see [QUIC-L3/1 host opt-in](l3-host.md).

## Windows TUN opt-in

The schema accepts a `tun` section, but plain `run` and `check-config` reject it (`client_host.unsupported_capability`). Legacy TUN runs only on Windows with explicit `run --tun-adapter <name> --tun-state-dir <dir>` flags, optional `--tun-create` and `--tun-wintun-dll <file>`, a numeric IPv4 split or full configuration with `includeIpv6: false`, Wintun 0.14.1, and elevation. TUN rejects custom DNS, `systemProxy.enabled`, and `--rule-set-store`. It carries numeric IPv4 TCP only. Automated tests use injected doubles only; no live Wintun or route mutation is verified. See [Windows TUN opt-in](windows-tun.md).

```json
"tun": {
  "mode": "split",
  "includeIpv6": false,
  "routes": ["203.0.113.0/24"]
}
```

## System proxy

Setting `systemProxy.enabled: true` requires per-run consent flags: `--system-proxy-consent <windows|linux-gnome|macos>` and `--system-proxy-app-data <existing-absolute-directory>`, plus `--system-proxy-service <name>` on macOS. Supplying the flags while `systemProxy.enabled` is false is rejected. Normal exit restores the previous settings; `system-proxy-restore` and `system-proxy-recover` are explicit maintenance commands. Real OS proxy mutation is not verified. See [System proxy](protocols.md#system-proxy).

## Command reference

```text
lingran help
lingran check-config --config <file> [options]
lingran run --config <file> [options]
lingran simulate-policy --config <file> --facts <file> [--rule-set-store <dir>]
lingran rule-sets-bootstrap --store <dir>
lingran network-tuning status
lingran network-tuning apply --consent [--persist]
lingran network-tuning restore --consent
lingran system-proxy-restore --system-proxy-consent <mode> --system-proxy-app-data <dir> [--system-proxy-service <name>]
lingran system-proxy-recover --system-proxy-consent <mode> --system-proxy-app-data <dir> [--system-proxy-service <name>]
```

| Command | Behaviour |
| :--- | :--- |
| `check-config` | Validates the config without binding sockets. Plain mode does not resolve credentials or check the TLS connection. `--check-secrets` resolves the credential and composes the real host, so it requires `--trust-root <file>`; encrypted DNS also needs `--dns-trust-root <file>`. |
| `run` | Starts the loopback proxy, or an explicit TUN/L3 path. Requires `--trust-root <file>`. The trust-root file is UTF-8 PEM with 1–64 `CERTIFICATE` blocks, at most 1 MiB, and replaces platform trust. |
| `simulate-policy` | Offline what-if evaluation of synthetic flow facts; opens no socket, performs no DNS or secret access, and does not run the rule-set feed. |
| `rule-sets-bootstrap` | Initializes a rule-set store from the embedded catalog without network access. |
| `network-tuning` | Linux-only status, apply, and restore; see [Linux network tuning](protocols.md#linux-network-tuning). |
| `system-proxy-restore` / `system-proxy-recover` | Restores normal or interrupted OS proxy transactions with explicit consent arguments. |

Exit codes: `0` for success or clean shutdown, `1` for configuration/runtime failures, `2` for usage errors. Errors go to stderr as `error: <code> [<json-path>]: <message>`. Full option list: [CLI reference](cli.md). On Ctrl+C the client stops and releases its listener. See [Troubleshooting](troubleshooting.md) for common failures.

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

The report lists decisions, selector results, and rule explanations. It assumes synthetic healthy exits with unknown measurements and fresh sticky state per flow. A simulated `route` is not authorization to connect; only real runtime dispatch uses live exit health.

## Not available on this client

- LAN sharing: `lanShare.enabled` is rejected.
- Fake-IP on the CLI: the schema field exists but is rejected.
- A system-wide default VPN or transparent proxy: only the loopback proxy runs by default; TUN, L3, and system-proxy modes are explicit opt-ins.
- Relay hops and a complete mobile VPN app: see [Status and limits](status.md).
- A claim that Windows/macOS full-tunnel L3 or Windows client-to-Windows L3 is proven: those paths remain unqualified. See [QUIC-L3/1 host opt-in](l3-host.md).

---

**English** | [简体中文](../zh-CN/client.md) · [Documentation index](index.md)
