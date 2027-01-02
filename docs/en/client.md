# Client configuration and use

**English** | [简体中文](../zh-CN/client.md) · [Documentation index](index.md) · [Quick start](quick-start.md)

`lingran` is the foreground proxy client. By default it listens on loopback and offers HTTP CONNECT and SOCKS5 CONNECT. Allowed flows go to a selected single node over the default three-carrier chain — StreamCore UDP, FastTCP raw on the next port, and TLS-TCP fallback for new flows — or direct `tlsTcp`. All three carriers carry TCP, UDP and ICMPv4/ICMPv6 echo. The FastTCP raw tier requires the shared admission key and a raw device; when either is unavailable it is skipped with a warning and traffic continues over StreamCore and TLS-TCP. There is no direct fallback. Setting `tun.mode` to `split` or `full` starts the cross-platform TUN global/split VPN host automatically on `run`; system proxy and system DNS takeover remain explicit opt-ins. See the [CLI reference](cli.md) and [TUN and VPN](tun.md).

## Configuration file rules

- UTF-8, `version: 1` JSON, at most 262,144 bytes and nesting depth 32.
- Unknown fields, duplicate fields, wrong-case names, comments, trailing commas and non-integer values where integers are required are rejected.
- Every path must be absolute. On Windows write backslashes as `\\` in JSON.
- Credentials use references, never raw tokens in the document.
- Validation is static unless noted. Restart the client after editing the configuration.

## Importing configuration in the desktop app

The Settings page has an **Import configuration** section in addition to the manual JSON editor:

- **Choose JSON file…** opens the system file picker for a `.json` file; **Paste from clipboard** reads text from the system clipboard. Input is limited to 262,144 bytes of strict UTF-8 and is read locally.
- The existing client parser validates the document before any change: unknown fields, malformed JSON, invalid references and other schema errors appear as diagnostics in the import preview, and rejected input never replaces the editor content.
- Credentials must remain references; raw tokens and private keys are not accepted into the configuration JSON. Importing replaces the editor content only and writes nothing to disk. Trust roots are not imported here and remain under the explicit runtime options.
- **Replace editor with this configuration** replaces the editor content with the validated text and validates it again automatically. **Discard preview** leaves the editor unchanged. You can still edit the JSON manually and load it into the runtime with the usual controls.

## Default client configuration

Omitting `quicStream` selects `streamCore`, `tcpFallback: true`, and the FastTCP raw middle tier with `lossyWan`. For one node, the endpoint host and numeric port serve StreamCore UDP and same-port TLS-TCP fallback; FastTCP raw derives its raw port one above the endpoint port, its bootstrap URI from the endpoint authority, its server address from the endpoint host/IP, and its local source address from a route probe. It reads the admission key from `LINGRAN_FASTTCP_ADMISSION_KEY`, auto-detects an existing Linux TUN interface, and auto-discovers the bundled WinDivert 2.2.2 x64 DLL and driver on Windows (or uses an explicit `winDivertDllPath`). If the key or device/permission is unavailable, the client warns and continues over StreamCore → TLS-TCP. Adjust paths and the endpoint to your server, and pass explicit PEM trust roots.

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
| `dns` | No | Explicit DNS settings. Default mode is `system`; system-wide takeover requires explicit opt-in flags or the desktop toggle. |
| `tun` | No | Cross-platform TUN capture settings. `mode: split` or `full` makes the CLI TUN host start automatically; see [TUN and VPN](tun.md). |
| `systemProxy` | No | Explicit OS proxy integration switch. See the [CLI reference](cli.md). |
| `lanShare` | No | Present in the schema only. Enabling it is rejected and it is not supported. |
| `quicStream` | No | Carrier settings for StreamCore (default, with FastTCP raw middle tier and TLS-TCP fallback) or direct TLS-TCP. Every carrier carries TCP, UDP and ICMPv4/ICMPv6 echo. |

## Local proxy

`localProxy.bind` must be a loopback IP literal (default `127.0.0.1`); `localProxy.port` defaults to 7890. The client is not a LAN-sharing proxy. Applications can use it as an HTTP proxy (CONNECT) or SOCKS5 proxy. SOCKS5 UDP ASSOCIATE is carried over the active carrier's UDP path: StreamCore and FastTCP raw use native unreliable datagrams, while TLS-TCP carries each association as a bounded FIFO message stream inside a TLS-TCP flow with best-effort per-association ordering. StreamCore UDP associations use an authenticated TLS 1.3 + StreamCore admission control session and dedicated connected UDP sockets. On the native datagram paths one datagram carries at most 65468 payload bytes (65507 on the wire): there is no IP fragmentation and larger datagrams are dropped. The exit applies the configured numeric allow-list and performs no DNS lookup. Domain targets are resolved only by the client's configured custom DNS (no OS resolver); the SOCKS5 UDP reply header preserves the original domain name. Switching the active carrier closes existing UDP and ICMP associations and never migrates them. TCP is unaffected.

## Desktop traffic metrics

The desktop runtime measures TCP flows that pass through its loopback proxy entry. Dashboard and Insights show these counters; the CLI, TUN, VPN and mobile hosts do not report them.

- **Uploaded** counts TCP payload bytes written to the selected exit (client → exit). **Downloaded** counts TCP payload bytes read from the exit (exit → client). The counters exclude proxy handshakes, carrier framing, TLS records and other wire overhead, and they do not include UDP.
- **Active flows** is the number of TCP flows returned by the local host that have not been disposed yet. **Total connections** is the number of flows opened during the current connection. A flow that fails to open is not counted.
- **Current speed** averages the change in byte counters over a 3-second sliding window. The desktop UI refreshes it about once per second; after 3 seconds without new bytes it drops to zero. Disconnecting clears speed, totals and node rows, and a new connection starts from zero.
- **Per-node totals** attribute each flow to the exit node selected when that flow opened. Changing nodes does not move an open flow, and later health or selector changes do not rewrite earlier bytes.
- Counters live in memory for the active ClientHost instance and cover only the desktop runtime's own loopback entry, not traffic sent directly to another proxy or an OS-level capture. Latency, per-host or per-process attribution, and carrier connection counts are not measured.

Values use binary units (1 KiB = 1024 B). Zero means no measured TCP payload, not missing data.

## Nodes

| Field | Rules |
| :--- | :--- |
| `id` | Unique node identifier referenced by pools. |
| `name` | Optional display name. |
| `endpoint` | HTTPS URL with no userinfo, query or fragment. Its port depends on the profile. |
| `serverName` | Optional hostname override for certificate validation and SNI. Defaults to the endpoint host. Use it when the endpoint is an IP literal but the certificate names a host. |
| `credential` | Secret reference `{ "kind": "environment\|file", "name": "..." }` holding a bearer token issued by the server. The CLI host requires a credential reference on every configured node. |

| Profile | Node `endpoint` |
| :--- | :--- |
| `streamCore` (default) | The server `quicStream` shared UDP endpoint and same-port TLS-TCP fallback, for example `https://edge.example.com:8443/`. Only host and port are used. |
| `tlsTcp` | The server `quicStream` TCP endpoint, for example `https://edge.example.com:8443/`. This is a real TLS/TCP endpoint carrying TCP, UDP and ICMPv4/ICMPv6 echo. |

The CLI supports `environment` and `file` credential references. `kind: "file"` requires `--secret-file-root <dir>`; the named file must be a single owner-only file of at most 4096 bytes under that root. The `store` kind is rejected. Never put a raw token in the configuration.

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

`action` is `block`, `reject` or `route`. `route` requires `pool`; `block` and `reject` must not have one. Rules are evaluated in order and the first match wins. Missing or unknown facts cause a rule to be skipped, not to match.

`match` contains one or more fields. Values inside a list are ORed; different fields are ANDed:

| Match field | Values |
| :--- | :--- |
| `domainExact` | Up to 64 exact domain names. |
| `domainSuffix` | Up to 64 domain suffixes. |
| `destinationCidr` | Up to 64 CIDR prefixes. |
| `destinationPorts` | Up to 64 ports, each 1–65535. |
| `transport` | `tcp` or `udp`. |
| `ruleSet` | A rule-set ID declared in `ruleSetIds`; optional `ruleSetVersion`. |

Each list must be non-empty with distinct values. Built-in protections keep loopback, link-local, multicast, broadcast, the source/local address and platform-reserved ranges protected or direct-only. Private ranges (`10.0.0.0/8`, `100.64.0.0/10`, `172.16.0.0/12`, `192.168.0.0/16`, `fc00::/7`) are direct by default unless an earlier explicit `route` rule covers them. The CLI host dispatches only a `route` decision to a selected exit; protected, `block` and `reject` decisions are never a direct bypass. TUN capture applies additional route-plan protection and still has no direct transport: a route captured by TUN is dispatched only through the selected carrier, or fails closed.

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

The embedded catalog is release `v20261227` with 16 sets: `airlane-cn`, `airlane-ads`, `airlane-gfw`, `airlane-google`, `airlane-microsoft`, `airlane-apple`, `airlane-ai`, `airlane-streaming`, `airlane-gaming`, `airlane-social`, `airlane-dev`, `airlane-private`, `airlane-iran`, `airlane-iran-blocked`, `airlane-russia`, `airlane-ru-blocked`. The feed uses GitHub HTTPS and digests; it has no publisher signature or pinned signing key. Matching skips rules with missing facts.

- `lingran rule-sets-bootstrap --store <dir>` initializes a local store offline from the embedded catalog.
- `--rule-set-store <dir>` loads a persisted store read-only for `check-config` and `simulate-policy`, and at startup for `run`.
- During `run`, the feed scheduler checks the configured GitHub feed when due. An adopted update takes effect on the next start; there is no hot reload. Keep one writer per store (there is no OS lock).

## DNS

`dns.mode` is `system` (default) or `custom`. Domain targets require custom DNS in the CLI; with `system` mode, use IP literals. The client never falls back to the OS resolver for an explicit custom DNS setup, and every resolved A/AAAA address is re-evaluated by policy. Resolution for proxy policy is in-process; plain `run` starts no DNS listener. A loopback forwarding listener starts only when `--system-dns` or the desktop System DNS toggle is enabled, as described under [System DNS takeover](#system-dns-takeover).

`custom` mode requires 1–16 `pools`, a `defaultPool`, and 1–8 `upstreams` per pool:

| Upstream `type` | Fields |
| :--- | :--- |
| `doh` | `url`: HTTPS URL. |
| `dot` | `host`: hostname or IP literal; optional `port` (default 853). |
| `udp` / `tcp` | `address`: IP literal; optional `port` (default 53). |

Encrypted DNS (`doh` and `dot`) requires `--dns-trust-root <file>`. That bundle replaces platform trust roots for encrypted DNS and must validate the DNS endpoint's TLS certificate; the `quicStream` `--trust-root` is separate. The schema has no DNS bootstrap address field, so hostname-based DoH/DoT endpoints fail closed with `bootstrap_required`; use an IP literal in the `doh` URL or `dot.host`. `fakeIp` exists in the schema only and is rejected with `cli.dns_fakeip_unsupported`.

Example custom DNS using IP-literal upstreams. Pass a separate PEM trust bundle for the DoT server with `--dns-trust-root <file>`; for `1.1.1.1:853` it must trust that server's DoT certificate. Do not pass the private server CA from Quick start unless it actually issued the DNS server's certificate.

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

## quicStream settings

| Field | Default | Rules |
| :--- | :--- | :--- |
| `profile` | `streamCore` | `streamCore` or `tlsTcp`; must match the server. Unknown or removed values fail validation. The default single-node `streamCore` profile enables StreamCore → FastTCP raw → TLS-TCP. |
| `tlsBackend` | `auto` | `auto`, `platform` or `portable`; only valid for `streamCore`. `auto` uses platform TLS 1.3 when available and the portable backend on Windows 10; `platform` fails closed without TLS 1.3; `portable` forces pure C# TLS 1.3 with explicit roots. |
| `tcpFallback` | `true` on `streamCore` | Omitted/null means `true`; `false` disables fallback; `true` is valid only for `streamCore`. The server must enable its same-port TLS-TCP listener. Existing flows are never migrated or replayed; when all configured tiers are down, new flows fail closed with no DIRECT path. |
| `tlsTcpFlowWindowBytes` | 4194304 (4 MiB) | Per-flow TLS-TCP receive window, 4096–16777216 bytes; valid for `tlsTcp` or `streamCore` fallback. This is the TLS-TCP flow window, not a native datagram limit. |
| `fastTcpFallback` | omitted (enabled for one StreamCore node with `tcpFallback`) | Omitted/null enables the FastTCP raw middle tier when `profile` is `streamCore` and TLS-TCP fallback is enabled. `false` skips the raw tier while retaining StreamCore/TLS-TCP; `true` requires `tcpFallback` enabled. A raw block with `tcpFallback: false` and no `fastTcpFallback` value selects legacy raw-only mode. |
| `fastTcpRaw` | omitted (derived defaults) | Optional overrides for `serverPort`, `protocolProfile`, `admissionKeyEnv`, bootstrap URI, addresses and device. The default three-tier chain skips the raw tier with a warning when the key or device is unavailable. See the FastTCP raw section below. |

`streamCore` requires `--trust-root <file>` with explicit PEM anchors, an HTTPS node endpoint and a valid `serverName` (defaults to the endpoint host). Each TCP exit flow uses one StreamCore + TLS 1.3 + admission session (standard ALPN `h3`) to the selected server address. UDP associations and ICMPv4/ICMPv6 echo use native unreliable encrypted datagrams with their own authenticated control sessions. A real UDP readiness probe runs first; failure or loss of UDP moves only new flows to TLS-TCP on the same endpoint host and numeric port with bounded backoff and a circuit breaker, without replaying an Open failure. New UDP associations then use TLS-TCP's bounded FIFO streams; existing flows never migrate. StreamCore rate control defaults to `fate`; `--streamcore-rate-control fate|brutal|bbr` and `--streamcore-rate-mbps` (Brutal only) are valid only with `streamCore`.

`tlsTcp` is the direct TLS-TCP carrier: real TCP + TLS 1.3 with standard HTTPS ALPN `h2`, StreamCore bearer admission inside TLS, and a length-framed credit-windowed flow mux for TCP. It also carries UDP associations in bounded FIFO message streams inside TLS-TCP flows and serializes ICMPv4/ICMPv6 echo inside one flow, so it is slower than the native datagram paths but remains available when only TCP works. It requires explicit `--trust-root` anchors, an HTTPS endpoint and strict `serverName` validation; Windows 10 uses the C# portable TLS 1.3 backend. Defaults are a 4 MiB per-flow window and 64 concurrent flows; it rejects FastTCP raw fields and options that apply only to other profiles. See [Protocols and modes](protocols.md).

**FastTCP raw middle tier (default).** On a single-node `streamCore` configuration, omitting `quicStream` or its raw fields enables the three-tier chain StreamCore → FastTCP raw → TLS-TCP. FastTCP raw carries TCP, UDP and ICMPv4/ICMPv6 echo; UDP and ICMP echo use its native unreliable appearance datagram channel rather than the reliable TCP stream. The raw port defaults to the node endpoint port + 1 (for example 8443 → 8444), the bootstrap URI derives from the endpoint authority (`https://<host>:8443/`), the raw server address comes from the endpoint host/IP, the local source address comes from a route probe to the raw port, and `protocolProfile` defaults to `lossyWan` (BBR with 100 Mbps initial pacing and the validated lossy-WAN tuning) on both peers. The admission key is read from `LINGRAN_FASTTCP_ADMISSION_KEY` (at least 16 bytes, base64, base64url or hex); `admissionKeyEnv` selects another environment variable. `serverPort`, `coverBaseUri`, `serverAddress`, `localAddress`, `linuxTunInterface`, `winDivertDllPath`, `winDivertFilter`, `mtuBytes`, `enableTcpTimestamps` and `protocolProfile: default` override the derived defaults. Linux auto-detects an existing TUN interface and needs CAP_NET_ADMIN or root; Windows auto-discovers the bundled WinDivert 2.2.2 x64 DLL and driver beside the application (or uses `winDivertDllPath`); Windows x64 archives include the pinned files, and an omitted `winDivertFilter` derives a narrow filter from `localAddress`, `serverAddress` and `serverPort`.

With the default three-tier chain, if the admission key or raw device is unavailable (or raw permission fails at runtime), the client reports `cli.fasttcp_raw_skipped` (Desktop: `desktop_runtime.fasttcp_raw_skipped`) and runs StreamCore → TLS-TCP instead; trust roots, certificate hostname checks and bearer admission are unchanged. `fastTcpFallback: false` skips the raw tier while keeping StreamCore/TLS-TCP. For legacy raw-only operation, set a `fastTcpRaw` block with `tcpFallback: false` and omit `fastTcpFallback`; raw-only fails closed if raw is unavailable. Explicit `fastTcpFallback: true` keeps the three-tier semantics and requires `tcpFallback` enabled. A server enables the matching raw listener by default on `quicStream.port + 1`; set `serverPort` and the server `fastTcpRaw.port` together when changing it.

**On-demand elevation.** When an interactive CLI `run` (including a run with TUN enabled) or a required maintenance command lacks privilege, Lingran requests Windows UAC or Unix `sudo`; Desktop requests UAC on Windows and shows a localized administrator/sudo hint on other platforms. CLI-required privilege denial exits `126`; optional FastTCP raw elevation in the default three-tier chain falls back to StreamCore → TLS-TCP with a warning. Desktop shows a retryable error when elevation is unavailable and closes the original window after starting an elevated instance, which reloads the configuration and connects; explicit in-memory secret environments are not handed off. Set `LINGRAN_NO_ELEVATION=1` to disable automatic CLI requests and print a copyable command. See the [CLI reference](cli.md).

**Quality-triggered fallback opt-in.** Omitting `quicStream.qualityFallback` keeps the default state-only switching. Adding the block is explicit opt-in (only `profile: streamCore` with `tcpFallback` enabled) and applies to the default three-tier StreamCore → FastTCP → TLS-TCP composition and to the two-tier StreamCore → TLS-TCP composition when raw is disabled; it never adds raw FastTCP to a two-tier configuration and does not change the default profile. Each measurement window uses real StreamCore runtime telemetry from the active flows: loss EWMA, receiver-reported wire delivery rate and application goodput from delivered-byte deltas. A window is degraded only when smoothed loss is at or above `lossThreshold` and either reported smoothed delivery is at or below `minDeliveryMbps` or smoothed goodput is at or below `minGoodputMbps`. Idle windows, missing/invalid telemetry and resetting counters never count as degradation. After `degradedWindows` consecutive degraded active windows, only new flows move to the next healthy lower tier (FastTCP raw when the three-tier composition is configured, otherwise TLS-TCP); if no lower tier is healthy the composite fails closed (Unavailable/Faulted with no DIRECT path) and never keeps dispatching to the degraded tier. Established flows remain on their original carrier and are never migrated or disposed by a quality switch. A demoted tier is retried after `initialCooldownSeconds`, doubling after each failed trial up to `maxCooldownSeconds`; a restarted tier is a trial that completes recovery only after `healthyWindows` consecutive healthy active windows, and only then receives new flows again. Every carrier still enforces its own policy, authentication, allow-list and SSRF checks. Fields and defaults: `windowMs` 1000 (100–60000), `lossThreshold` 0.10 (0–1), `minGoodputMbps` 2.0, `minDeliveryMbps` 1.0 (0 means not reported), `ewmaAlpha` 0.35 ((0,1]), `degradedWindows` 3 and `healthyWindows` 3 (1–100), `initialCooldownSeconds` 30 (1–86400), `cooldownBackoffMultiplier` 2.0 (1–10), `maxCooldownSeconds` 300 (not less than `initialCooldownSeconds`). Quality state, last reason and smoothed metrics are exposed on the composite snapshot, and quality transitions are emitted to an optional observer; the desktop carrier editor preserves the block verbatim.

## TUN global and split VPN

A `tun` section configures cross-platform TUN capture. There is no separate legacy raw-IP host: CLI, Desktop, Android and iOS all use the same TUN pipeline and the same three-carrier ClientHost composition.

- `mode`: `disabled` (default; no `routes` and `includeIpv6` must be false), `split` (1–128 canonical unique CIDR `routes`), or `full` (no custom `routes`; captures all IPv4 and, when `includeIpv6` is true, IPv6). For an enabled `tun` section, `includeIpv6` defaults to `true`; IPv6 routes require it.
- `bypassLan`: boolean, default `true`. Private LAN ranges (RFC1918 `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, CGNAT `100.64.0.0/10`, IPv6 ULA `fc00::/7`) stay outside capture in full and split mode; loopback, link-local, multicast, broadcast, local hosts and relay endpoints are always excluded. `false` is the explicit opt-in for the previous remote-private capture behaviour. A split configuration whose only routes are private fails closed with `tun.no_effective_capture`.
- `mtu`: integer `1280`–`1500`, default `1400`; applied to the TUN adapter and used as the packet boundary.
- **CLI:** setting `mode` to `split` or `full` enters the TUN path automatically on `run` and does not require a separate opt-in flag. `check-config` validates the TUN configuration without opening a device, creating the state directory, changing routes or elevating. `run` still requires `--trust-root` and at least one connected direct relay endpoint (`cli.tun_relay_unavailable` otherwise). `--tun-state-dir` is optional on every platform and defaults to LocalApplicationData/Lingran/tun with a temporary fallback; `--tun-adapter` (default `Lingran`), `--tun-create` and `--tun-wintun-dll` are Windows-only optional controls, and Linux/macOS select the platform TUN device automatically. TUN rejects `systemProxy.enabled`, custom DNS, `--rule-set-store` and `--system-dns`; DNS sent to UDP/53 is ordinary tunneled UDP payload.
- **Desktop, Android and iOS:** Desktop edits and runs the same full/split TUN path. Android and iOS load the standard client JSON from app-private storage or the iOS App Group and run a full-tunnel VPN over ProxyTunClient; both reject `tun.mode: split` with `mobile.config.tun_split_unsupported`.

```json
"tun": {
  "mode": "split",
  "includeIpv6": false,
  "routes": ["203.0.113.0/24"],
  "bypassLan": true,
  "mtu": 1400
}
```

In full mode all public IPv4 is captured and public IPv6 is captured whenever `includeIpv6` is true; split mode captures only the listed CIDRs. With the default `bypassLan: true`, private LAN ranges, link-local and multicast traffic stay on the physical network; setting `bypassLan: false` explicitly opts RFC1918, CGNAT and IPv6 ULA ranges back into capture. Protected destinations stay bypassed and resolved relay endpoints are protected. TCP, UDP and ICMPv4/ICMPv6 echo captured by TUN are dispatched through `ClientHost` with the same policy, fresh health and selected carrier as proxy flows; there is no direct fallback. See [TUN and VPN](tun.md) for the shared data path, platform permissions, journals and validation status.

## System proxy

Setting `systemProxy.enabled: true` requires per-run consent flags: `--system-proxy-consent <windows|linux-gnome|macos>` and `--system-proxy-app-data <existing-absolute-directory>`, plus `--system-proxy-service <name>` on macOS. Supplying the flags while `systemProxy.enabled` is false is rejected. Normal exit restores the previous settings; `system-proxy-restore` and `system-proxy-recover` are explicit maintenance commands. See the [CLI reference](cli.md).

## System DNS takeover

System DNS takeover is off by default. Enable it per run with `--system-dns --system-dns-state-dir <existing-absolute-directory>` on `run`, or switch on **System DNS** in desktop settings; `check-config` only validates and reports the target. It requires `dns.mode: custom` and accepts only encrypted `doh`/`dot` upstreams with IP-literal endpoints protected by `--dns-trust-root`, or `udp`/`tcp` upstreams on loopback addresses. System and Fake-IP modes, hostname endpoints and remote plaintext resolvers are rejected. TUN mode (`tun.mode` split or full) and `--tun-*` options cannot be combined with `--system-dns`; with TUN enabled, DNS sent to UDP/53 is ordinary tunneled UDP payload instead.

The client binds both `127.0.0.1:53` and `[::1]:53` for UDP and TCP, then points the system resolver at those loopback addresses. Both listeners must bind successfully before any OS resolver setting is changed. Queries are forwarded to the configured upstreams over direct connections; **DNS queries do not travel through the proxy tunnel**, and the DNS upstream sees the query. The listener is loopback-only and is not a LAN DNS server.

Platform targets and restoration:

- **Windows:** selects the active IPv4 default-route adapter, or the adapter named by `--system-dns-interface <name>`. It captures the IPv4 and IPv6 static or DHCP resolver lists through the registry and applies/restores them with `netsh`; elevation is required.
- **Linux:** atomically replaces `/etc/resolv.conf`, preserving a regular file, symbolic link or missing file in the journal, and restores the exact original form. Effective root permission is required.
- **macOS:** requires `--system-dns-service <networksetup-service-name>` (desktop: the service field). It reads, sets and restores the IPv4/IPv6 DNS servers of that one network service with `networksetup`; confirmation dialogs or elevation may be required.

Before changing the OS, the client writes an integrity-checked journal under the state directory and refuses to overwrite an unresolved journal (`cli.system_dns_recovery_required`). If applying a step fails or is cancelled, completed changes are rolled back; if rollback cannot be verified, the journal is kept and the failure is reported. Normal exit, connection failure, cancellation and desktop disconnect restore the original resolver settings; the listener stops even if restoration fails, in which case the process or cleanup reports an error and the journal is kept. After a crash, a later start refuses to proceed until you recover explicitly with `lingran system-dns-recover` (or `system-dns-restore`) using the same state directory and target options (`--system-dns-interface` or `--system-dns-service`); there is no automatic crash recovery or watchdog. In the desktop client, a policy, listener or journal failure after elevation is reported as a warning while the proxy connection continues and system DNS is left unchanged or restored; if restore fails on disconnect, cleanup fails and the journal remains for explicit recovery. When the process is not elevated, Connect requests Windows UAC (or shows the administrator/sudo hint on other platforms) before starting; the CLI requests UAC/sudo for interactive `--system-dns` runs. Administrator rights are needed only when system DNS, FastTCP raw or TUN is enabled on a platform where those operations require elevation.

## Simulating policy offline

`simulate-policy` uses strict flow facts, version 1, 1–256 flows, at most 262,144 bytes. A flow may contain `domain`, `destinationAddress`, `sourceAddress`, `destinationPort`, `sourcePort` and `transport` (`tcp` or `udp`); no other fields are accepted.

```json
{
  "version": 1,
  "flows": [
    { "domain": "example.com", "destinationPort": 443, "transport": "tcp" },
    { "destinationAddress": "1.1.1.1", "destinationPort": 443, "transport": "tcp" }
  ]
}
```

The report lists decisions, selector results and rule explanations. It assumes synthetic healthy exits with unknown measurements and fresh sticky state per flow. A simulated `route` is not authorization to connect; only real runtime dispatch uses live exit health.

## Not available on this client

- LAN sharing: `lanShare.enabled` is rejected.
- Fake-IP on the CLI: the schema field exists but is rejected.
- A system-wide default VPN or transparent proxy without configuration: only the loopback proxy runs by default. Adding `tun` with `mode: split` or `full` enables the CLI/Desktop TUN host automatically on the next run, and Android/iOS run a full-tunnel VPN; system DNS takeover and system-proxy modes remain explicit opt-ins. System DNS takeover changes resolver settings but does not tunnel DNS queries; TUN carries DNS to UDP/53 as ordinary tunneled UDP payload.
- Relay hops are not implemented. Mobile clients load configuration from app-private storage or the iOS App Group and provide in-app import from a JSON file or clipboard; see [Android client](android-client.md) and [iOS client](ios-client.md).
- TUN split capture is not available on Android or iOS, and real-device TUN/VPN paths and platform elevation have not been validated end to end; platform backends are covered by fake-backend tests. See [TUN and VPN](tun.md).

---

**English** | [简体中文](../zh-CN/client.md) · [Documentation index](index.md)
