# Lingran.Config

**The strict, versioned configuration contract for Lingran hosts and clients.**

`Lingran.Config` owns JSON parsing, semantic validation, deterministic serialization, safe display output, and pure local-data path planning. It is a contract library: it does not read files, touch the network, resolve secrets, load certificates, create directories, or implement any runtime feature a configuration value describes.

## Overview

The schema deliberately stays above transport implementations. It does carry the bounded `quicStream` sections described below (`profile`, client receive-window/congestion-control tuning, and the optional server listener/allowlist/limits) and the explicit opt-in `l3` client/server sections described below; legacy HTTP-lane records were removed. There is no FEC, third-party proxy protocols, cloud identity, sync or telemetry settings, and no raw credentials. A node endpoint and a secret reference are inputs for a host adapter, not a working tunnel by themselves.

| Property | Contract |
| --- | --- |
| Schema version | `1` only; version `0` is reported as `config.legacy_version` and is never migrated |
| Server document | Domains, listeners, certificate, cover, optional QUIC-STREAM/1 `quicStream` thin listener, and optional explicit QUIC-L3/1 `l3` listener/gateway |
| Client document | Local proxy, nodes, exit pools, policy, DNS, TUN intent, system-proxy intent, LAN sharing, optional QUIC-STREAM/1 `quicStream` tuning, and optional explicit QUIC-L3/1 `l3` host settings |
| I/O | None; parsing, validation, serialization, and path planning are pure functions |
| Target | `net11.0`, C# 15, nullable enabled, warnings as errors; no runtime package dependencies |

> [!NOTE]
> The carrier is selected explicitly by `quicStream.profile`: `legacyV0` (default; frozen QUIC-STREAM/1 over TLS 1.3, ALPN `ts1-quic-stream/1`, on native MsQuic, with optional `udpExit`/`enableDatagrams` UDP DATAGRAM) or `http3Exit` (opt-in HTTP/3 exit profile on a configured public cover listener/port, with `udpExit` and `enableDatagrams` rejected). Omission defaults to LegacyV0 and unknown profile names fail closed. There is no legacy TS1 or HTTP-lane fallback, and old HTTP-lane branches were removed in v1.

## Usage

```csharp
using Lingran.Config;

ConfigResult<ClientConfig> result = ConfigCodec.ParseClient(json);
if (!result.IsValid)
{
    foreach (ConfigDiagnostic diagnostic in result.Diagnostics)
        Console.Error.WriteLine($"{diagnostic.Code} {diagnostic.Path}");
    return;
}

ClientConfig config = result.GetDocumentOrThrow();
var canonical = ConfigCodec.Serialize(config);            // round-trips; includes secret handle names
var safeForLogs = ConfigCodec.SerializeRedacted(config);  // masks every secret handle name

var serverResult = ConfigCodec.ParseServer(serverJson);
var plan = LocalDataPathPlanner.Plan(ConfigPlatform.Linux, "/home/example");
```

`ParseServer` and `ParseClient` never throw for invalid input. They return a `ConfigResult<T>` whose `Document` is non-null only when `IsValid` is true, and whose ordered `Diagnostics` contain a machine-readable `Code`, JSON-style `Path`, and generic English fallback `Message`. `GetDocumentOrThrow()` on an invalid result throws `ConfigValidationException` carrying the same diagnostics. `ConfigValidator.Validate` applies the same semantic checks to an in-memory model. `Serialize` and `SerializeRedacted` validate first and throw that exception for an invalid model.

## Server document (version 1)

Top-level fields in canonical order: `version`, `domains`, `listeners`, `certificate`, `cover`, optional `quicStream`, and optional `l3`. Unknown, duplicate, and missing required fields are errors.

| Field | Shape and rules |
| --- | --- |
| `version` | JSON integer `1`. `0` is `config.legacy_version`; other numbers are `config.unsupported_version`. |
| `domains` | 1–32 unique lowercase ASCII hostnames, each at most 253 characters. This is publication identity, not a DNS resolver setting. |
| `listeners` | 1–8 unique IDs, each with a `bind` IPv4/IPv6 literal and `port` in 1–65535. Wildcard and identical binds on the same port conflict. Any valid port is accepted; 80 and 443 are not hard-coded. |
| `certificate` | Discriminated by `kind`: `manualPem`, `manualPfx`, `selfSigned`, or `acme`. |
| `cover` | Discriminated by `mode`: `welcome`, `static`, or `mirror`; only the matching section may be present. |
| `quicStream` | Optional QUIC-STREAM/1 thin TCP-exit listener with optional UDP DATAGRAM exit; described below. |

### Certificate sources

- **`manualPem`** — `certificate` and `privateKey` external references, plus an optional `privateKeyPassword` secret reference.
- **`manualPfx`** — a `file` external reference and an optional `password` secret reference.
- **`selfSigned`** — no generated key material is stored. `acknowledgeRisk` must be `true`, otherwise `config.self_signed_risk_not_acknowledged` is reported. This is an explicit placeholder warning, not an automatic certificate generator.
- **`acme`** — explicit ACME v2 settings with no implicit public CA or network action. Required: `account` (a `SecretReference` to an ES256/P-256 PKCS#8 private key as PEM or base64 text), `directoryUrl` (absolute HTTPS), `stateDirectory` (absolute private path for persisted pending orders and certificate/key material), `termsOfServiceAgreed: true`, `allowIssuance: true`, `challenges`, and `renewal`. Optional: `contactEmail`. `challenges` requires at least one of `http01` or `tlsAlpn01` (each with literal `bind` and `port` 1–65535) or `dns01` (`provider: "manual"` without a credential, or `"cloudflare"` plus a `credential` secret reference). `renewal` has `checkIntervalSeconds` (1–86400) and optional `renewBeforeFraction` (0.05–0.9; default one third). This project validates syntax only: it never resolves the account secret, reads the state directory, contacts a CA, or binds a challenge port.

An **external reference** has exactly one of `path` (an absolute path string; existence is not checked) or `secret` (a handle reference). Paths may be Unix absolute, drive-letter absolute, or UNC. They are only values in the document; the host decides how to read them. A secret reference only names a location: `{ "kind": "environment" | "file" | "store", "name": "..." }`. It never contains the credential itself. Secret names are validated as bounded, un-padded text and treated as sensitive in display output.

### Cover modes

- **`welcome`** — optional `brandName`, `tagline`, `description` (bounded plain text), `contactEmail`, and `language` (a BCP-47-like tag).
- **`static`** — an absolute `rootDirectory` path.
- **`mirror`** — `upstreamUrl`, which must be an HTTPS URL without userinfo, query, or fragment and must not target a loopback, private, link-local, documentation, multicast, or cloud-metadata-style host. This is an allow-list check on the literal URL, not DNS resolution or a fetch at validation time. The host must still enforce egress protections when it connects.

### Optional QUIC-STREAM/1 thin TCP/UDP listener

After `cover`, a server document may include an optional `quicStream` section. When present, its non-tuning members are required:

- `profile` — optional `legacyV0` (default; separate native MsQuic listener, ALPN `ts1-quic-stream/1`) or `http3Exit` (opt-in HTTP/3 exit profile on the configured public cover endpoint). In `http3Exit`, `bind` and `port` must match one entry of `listeners[]`; the matching cover listener serves HTTP/1.1+HTTP/2 over TCP and HTTP/3 over UDP on the same port and the separate listener is not started. `udpExit` is rejected under `http3Exit`.
- `bind` — required IP literal for the separate QUIC UDP listener in LegacyV0, or for the matching cover listener in Http3Exit; `port` — required integer 1–65535.
- `tokenStoreDirectory` — required absolute path to the host-local bearer token store. Config validates syntax only and never reads or creates the directory; ServerHost checks that it exists and is readable when `serve` or `check-config` runs.
- `allow` — required 1–32 rules, each with a canonical numeric `cidr` (no host bits, not `/0`) and a non-empty list of up to 64 distinct TCP ports in 1–65535. It is explicit and default-deny with no wildcard; only numeric TCP destinations are authorized.
- `udpExit` — optional object enabling the QUIC-STREAM/1 RFC 9221 DATAGRAM UDP exit. It contains only a required `allow` list (same rule shape and bounds as `allow`, but ports are UDP destination ports 1–65535). Omitting `udpExit` leaves DATAGRAM and UDP exit disabled; the TCP `allow` list never authorizes UDP, and the UDP allowlist never authorizes TCP. `udpExit` is valid only for `legacyV0`; `profile: http3Exit` with `udpExit` fails validation (`config.option_not_allowed` at `$.quicStream.udpExit`).
- `fec` — optional QUIC-FEC/1 settings inside `quicStream` (default `enabled: false`). `enabled: true` offers ALPN `ts1-quic-fec/1` and makes the listener enable DATAGRAM itself; `tcpFec` defaults `true` and must stay `true`, `udpFec` defaults `false` and must stay `false` (UDP CDF is not implemented). When FEC is enabled, `maxConcurrentSessions × fec.connectionWindowBytes` must not exceed `receiveWindowBudgetBytes`. Other field names and ranges match the client `quicStream.fec` fields listed below; `allowPlainFallback` is client-only. Enabling FEC is rejected with `http3Exit` (which rejects DATAGRAM).
- Optional `streamReceiveWindowBytes` (default `16777216`; power of two, 1–64 MiB), `streamReceiveBufferBytes` (default `65536`; 4 KiB–1 MiB), `connectionFlowControlWindowBytes` (default `67108864`; power of two, 4 KiB–256 MiB, at least the stream window), `receiveWindowBudgetBytes` (default `268435456`; 64 MiB to `long.MaxValue / 2`; `maxConcurrentSessions × connectionFlowControlWindowBytes` must not exceed it), `congestionControl` (`bbr` default for `legacyV0`, explicit `cubic` opt-out; `cubic` default for `http3Exit`/`streamCoreV1`), `maxConcurrentSessions` (default `4`; 1–32), `maxConcurrentFlowsPerConnection` (default `64`; 1–256) and `maxConcurrentFlows` (default `64`; 1–4096). The three receive-window/buffer fields and `congestionControl` tune the separate MsQuic listener; with `profile: http3Exit` the cover Kestrel HTTP/3 listener owns the QUIC transport, so a non-default value for any of them fails validation (`config.option_not_allowed` at that field path) instead of being silently ignored. `receiveWindowBudgetBytes` remains a validation budget for `maxConcurrentSessions` and is not rejected for `http3Exit`. An omitted `congestionControl` resolves to `cubic` under `http3Exit`/`streamCoreV1` and to `bbr` under `legacyV0`; explicit `bbr` under `http3Exit` is rejected instead of being silently ignored. Optional `bbrInflightGain` (`double?`): omitted/null resolves to 1.5 only when the effective profile is `legacyV0` and congestion control is `bbr`, otherwise the guard is off; `0` explicitly disables it and is accepted on any profile as a no-op; an explicit finite value in `[1.0, 2.0]` enables the sender-side guard only with `legacyV0` + `bbr`, while nonzero values on CUBIC, `http3Exit`, `streamCoreV1`, u2Look or TlsTcp fail validation (`config.option_not_allowed`). Non-finite/out-of-range values are `config.out_of_range`, wrong JSON types `config.invalid_type`. FEC/UDP-FEC flows do not create the guard, so an accepted LegacyV0+BBR gain is inert alongside FEC. The guard itself reads read-only native MsQuic statistics and does not alter wire format or native congestion control.

An absent `quicStream` leaves a cover-only server (no exit listener). Config does not read the token store; `Lingran.ServerHost` rejects `quicStream` combined with TLS 1.2 compatibility, validates the Http3Exit listener match and runtime availability, and reads/enforces the allowlist when the host runs. The native runtime requirement and listener lifecycle belong to the host and `Lingran.QuicStreams`.

### Optional QUIC-L3/1 sections (explicit opt-in)

Both documents may include an optional `l3` section after `quicStream`; omission leaves existing proxy paths unchanged. Config validates syntax and cross-field rules only and performs no network, TUN, route, gateway, credential or filesystem operations. See [QUIC-L3/1 host opt-in](../../docs/en/l3-host.md) for the full field tables and evidence boundaries.

- **Server `l3`**: required `bind` (IP literal), `port` (1–65535), `tokenStoreDirectory`, `egressInterface`, `stateDirectory`, canonical `ipv4Pool`/`ipv4Gateway`, and `allow` (1–256 explicit rules with canonical CIDRs, protocols `tcp`/`udp`/`icmp`/`icmpv6`; TCP/UDP rules require `anyPorts: true` XOR non-empty `ports` 1–65535; ICMP rules carry no ports). `includeIpv6` defaults true and then requires canonical `ipv6Pool`/`ipv6Gateway`; false forbids both. Bounds: `maxSessions` 1–32, `mtu` 1280–1500, `ttlSeconds` 1–300. Optional platform fields: `tunName` (nullable; host default: Linux `tsl3s0`, macOS `auto` or canonical `utunN`), `pfAnchorName` (macOS-only IPv4-only gateway selector, 1–19 chars `[a-z][a-z0-9_]*`; `includeIpv6: true` together with `pfAnchorName` is rejected as `OptionNotAllowed` at `$.l3.includeIpv6`), Linux-only `nftTableName`, `routeTable` (not 253/254/255), `rulePriority`, `ipCommandPath`, `nftCommandPath`. `l3` and `quicStream` conflict in one server document.
- **Client `l3`**: required `nodeId` (must reference a configured node), `port` (1–65535), `capture` (`mode: split` with 1–128 canonical unique `routes`, or `mode: full` with no routes), optional `interfaceName`, `requestedMtu` (1280–1500, default 1500), `captureTable` (1–2,000,000,000 excluding 253/254/255, default 51820), `bypassRuleBasePriority` (default 16000) and `dispatchRulePriority` (default 17000; both 1–32765 and bypass \< dispatch). Client `l3` conflicts with an enabled legacy `tun` section, custom DNS/Fake-IP, and `systemProxy.enabled`.
- `l3` is platform-neutral in the schema; host adapters apply platform defaults and reject cross-platform overrides (`ServerHost` selects Linux vs macOS backend options; it rejects `includeIpv6: true` for the IPv4-only macOS gateway with `host.l3_options_invalid` at `$.l3.includeIpv6` while Linux keeps IPv4+IPv6 dual-stack). `ServerL3Config.TunName` and `PfAnchorName` are nullable in the parsed model so the platform default is applied by the host, not silently baked into the shared schema.

## Client document (version 1)

Top-level fields in canonical order: `version`, `localProxy`, `nodes`, `pools`, `policy`, `dns`, `tun`, `systemProxy`, `lanShare`, optional `quicStream`, and optional `l3`. `nodes`, `pools`, and `policy` are required on the wire; the other sections use the defaults below when omitted.

### Local proxy, nodes, pools, and policy

- **`localProxy`** — `bind` defaults to `127.0.0.1` and must be a loopback IP literal; `port` defaults to `7890` and accepts 1–65535. A LAN or wildcard address is rejected. LAN sharing is the separate opt-in section.
- **`nodes`** (1–256) — unique `id`; optional `name`; `endpoint` must be a safe `https` URL without userinfo, query, or fragment; optional TLS `serverName` hostname; optional `credential` secret reference. These are high-level TS1 node candidates only. The credential is never a raw token field.
- **`pools`** (1–64) — unique `id`; 1–64 unique member node IDs that must exist; `selector` is `auto` (default), `smart`, `manual`, `failover`, or `loadBalance`. A manual selector requires `manualNodeId` naming a member; another selector must not set it. Weights, health probing, and sticky keys are deliberately not configuration fields here.
- **`policy`** — required `defaultPool` naming an existing pool; optional `ruleSetIds` (0–64 unique valid identifiers); optional ordered `rules`. Rule-set contents live in the built-in catalog; only references are stored here.
  - A non-empty `rules` array requires `rulesVersion: 1` and contains 1–128 rules. Each rule has a unique `id`, a non-empty `match` object, and an `action` of `block`, `reject`, or `route`. A `route` rule requires `pool` naming an existing pool; `block` and `reject` must omit `pool`. Other actions are rejected.
  - `match` accepts `domainExact` and `domainSuffix` (hostnames without wildcards; a suffix matches that name and its subdomains), `destinationCidr` (canonical CIDR without host bits), `destinationPorts` (1–65535), `transport` (`tcp` or `udp`), and `ruleSet` (an ID declared in `ruleSetIds`) with optional `ruleSetVersion` (the exact catalog release name). Each present list holds 1–64 distinct values. Values within one list are alternatives (OR); different fields must all match (AND). At least one field is required. Unknown or duplicate fields, an undeclared rule set, an invalid value, and an unsupported version are rejected rather than guessed.
  - Rules keep their written order. Evaluation stops at the first match; missing or unknown facts never satisfy a condition and skip rules that depend on them. If no explicit rule matches, the compiled client policy has a terminal route to `defaultPool`; built-in policy protection can still take precedence, as described in [Lingran.Policy](../Lingran.Policy/README.md).

### DNS

- **`mode`** — `system` (default) or `custom`. System mode rejects DNS pools, a default pool, or Fake-IP settings instead of silently ignoring them.
- **Custom mode** requires 1–16 uniquely named `pools`, a `defaultPool` reference, and 1–8 upstreams per pool. Upstream `type` determines the allowed fields exactly:
  - `doh`: required `url` (safe HTTPS); no host, address, or port override fields.
  - `dot`: required `host` (hostname or IP literal), optional `port` (default product constant 853).
  - `udp` / `tcp`: required literal `address`, optional `port` (default product constant 53).
- **`fakeIp`** — `enabled` plus 0–8 non-overlapping CIDR prefixes. Enabled requires at least one prefix; disabled forbids prefixes. Prefix allocation, TTLs, and OS capture are host concerns. The section is allowed only in custom DNS mode.

### TUN, system proxy, and LAN sharing

- **`tun`** — `mode` is `disabled` (default), `split`, or `full`. Split requires 1–128 unique CIDR `routes`. Full and Disabled forbid routes. Disabled also forbids `includeIpv6`; IPv6 routes require `includeIpv6: true`. No device name, stack, or low-level engine option is exposed.
- **`systemProxy`** — `{ "enabled": false }` by default. Enabling it records intent only; this library changes no OS proxy or PAC setting.
- **`lanShare`** — disabled by default with loopback bind `127.0.0.1` and port `7891`. When enabled, `authentication` defaults to `required`. `authentication: "none"` additionally requires `acknowledgeUnauthenticatedRisk: true`; a non-loopback bind additionally requires non-empty `allowedSources` CIDRs. `port`, `maxConnections` (1–4096, default 64), and optional `maxBytesPerSecond` (1–1,000,000,000) are bounded. A LAN bind that overlaps the local proxy on the same port is rejected. WAN-wide or firewall-opening behaviour is not implied or implemented.

### QUIC-STREAM/1 tuning

- **`quicStream`** — optional carrier selection and tuning for the client. `profile` is `legacyV0` (default; ALPN `ts1-quic-stream/1`, separate MsQuic listener semantics, optional `enableDatagrams`) or `http3Exit` (opt-in standard HTTP/3 with ALPN `h3` and TLS 1.3 over the configured node cover endpoint, no TCP/HTTP fallback, `enableDatagrams` rejected). The CLI composes the selected profile through `QuicStreamClientHostComposer.CreateHost`; omitting the section or a field keeps the defaults. Trust anchors are never stored in config: the CLI requires `--trust-root <file>` for `run` and `check-config --check-secrets`.
  - `streamReceiveWindowBytes` — default `16777216`; power of two in 1–64 MiB.
  - `streamReceiveBufferBytes` — default `65536`; 4 KiB–1 MiB.
  - `connectionFlowControlWindowBytes` — default `67108864`; power of two in 4 KiB–256 MiB and at least `streamReceiveWindowBytes`.
  - `congestionControl` — `bbr` (default for the MsQuic LegacyV0/FEC paths) or explicit `cubic` opt-out; no automatic fallback. Under `profile: http3Exit`, `u2Look` or `streamCoreV1` the omitted default is `cubic`; `http3Exit` rejects explicit `bbr` and non-default `streamReceiveWindowBytes`, `streamReceiveBufferBytes`, `connectionFlowControlWindowBytes` with `config.option_not_allowed` because the platform HTTP/3 client does not consume them.
  - `bbrInflightGain` — optional `double?`. Omitted/null is automatic: 1.5 only when the effective profile is `legacyV0` and `congestionControl` is `bbr`, otherwise the sender-side guard is off. `0` explicitly disables it (accepted on any profile as a no-op). An explicit finite value must be within `[1.0, 2.0]`; nonzero values outside `legacyV0` + `bbr` fail with `config.option_not_allowed`, non-finite/out-of-range with `config.out_of_range`, and wrong JSON types with `config.invalid_type`. The JSON writer preserves an explicit value (including `0`) and leaves omission omitted. FEC/UDP-FEC flows do not create the guard, so an accepted LegacyV0+BBR value is inert alongside FEC.
  - `profile` — default `legacyV0`; accepted values `legacyV0` and `http3Exit`. Unknown names fail closed.
  - `enableDatagrams` — default `false`; opt in to RFC 9221 DATAGRAM for the optional LegacyV0 UDP exit. It never enables UDP by itself: both peers must negotiate DATAGRAM and the server must expose `udpExit`. `http3Exit` with `enableDatagrams: true` fails validation (`config.option_not_allowed` at `$.quicStream.enableDatagrams`); HTTP/3 datagrams are not supported.
  - `fec` — optional QUIC-FEC/1 settings (default `enabled: false`). `enabled: true` opts the client into ALPN `ts1-quic-fec/1` and requires `enableDatagrams: true` and a server with `fec.enabled: true`. `tcpFec` must stay `true` and `udpFec` must stay `false` (rejected otherwise; UDP CDF is not implemented). Bounds: `maxBlockK` 8–64 (default 64), `maxParityR` 0–96 (96), `maxSymbolBytes` 64–1400 (1400), `blockFlushMs` 1–50 (10), `targetResidual` 0.0001–0.05 (0.002), `maxOverheadRatio` 0–1.5 (1.25), `reportIntervalMs` 5–100 (20), `flowWindowBytes` 1–64 MiB (32 MiB), `connectionWindowBytes` at least the flow window and at most 256 MiB (64 MiB), `maxBlocksAhead` 1–512 (512); `harqEnabled` and `directRetransmitEnabled` default `true`. Client-only `allowPlainFallback` (default `false`) retries plain v1 only on ALPN `0x178` before bearer. Enabling FEC is rejected with `http3Exit` (which rejects DATAGRAM).

### Defaults and limits

`ConfigDefaults` exports product defaults: `SchemaVersion` 1, local proxy `127.0.0.1:7890`, LAN share `127.0.0.1:7891`, ports 853 and 53, LAN connections 64, and the QUIC-STREAM/1 defaults (16 MiB stream window, 64 KiB stream buffer, 64 MiB connection window, 256 MiB server receive budget, BBR for `legacyV0` (CUBIC for other profiles), 4 concurrent sessions, 64 flows per connection and 64 flows overall). They are defaults only and are not substituted for range checks on explicitly supplied values.

`ConfigLimits` fixes parser and schema bounds: 262,144 UTF-8 bytes; JSON depth 32; text 1,024 characters; URLs 2,048; paths 1,024; hostnames 253; IDs 64; secret names 256; 32 domains; 8 listeners; 256 nodes; 64 pools and members per pool; 64 rule-set references; 128 client rules; 64 values per match field; 16 DNS pools; 8 upstreams per pool; 8 Fake-IP prefixes; 128 TUN routes; 32 LAN source CIDRs. List lower and upper bounds report `config.list_too_short` and `config.list_too_long`; value bounds use specific codes such as `config.invalid_port`, `config.out_of_range`, or `config.invalid_cidr`.

## Strict JSON and canonical output

- Input is UTF-8 (an optional UTF-8 BOM is accepted). JSON comments, trailing commas, duplicate keys (including nested keys), unknown fields, and wrong-case field names are rejected. Top-level shape must be an object. Missing required fields are `config.missing_field`; semantically empty required properties are `config.required_field`.
- Field names and enum values are case-sensitive. Numbers must be JSON integers where the schema says integer; fractions, exponents, and numeric overflow are rejected. Unknown enum strings produce `config.invalid_enum`, never a guessed fallback.
- Parsing is bounded before and during parsing, and invalid documents never expose a partial `Document`. All diagnostics are returned together in deterministic order; duplicate identical diagnostics are collapsed.
- `Serialize` writes UTF-8-compatible text with no BOM, two-space indentation, LF line endings, one trailing LF, and the field order shown by the schema. All collections and boolean/model defaults are explicit; nullable optional fields are omitted so parse → write → parse is stable and idempotent. Non-default whitespace, field order, or accepted JSON escapes do not affect canonical output.
- Errors are identified by `ConfigErrorCodes` dotted constants such as `config.unknown_field`, `config.duplicate_field`, `config.unsupported_version`, `config.legacy_version`, or `config.listen_port_conflict`. `Code` is also the localization key; `Message` is an English fallback from a static table. Paths point at the failing JSON property (for example `$.listeners[0].port`) and never contain input values or exception text.

## Secrets, redaction, and logging

- `SecretValue` wraps a value and returns `***` from `ToString()`. The value is available only through explicit `Reveal()`; an empty struct throws from `Reveal()`. `SecretReference.ToString()` always masks its name.
- `Serialize` is the round-trip form. It writes secret reference names because a reloadable document must keep its handles; it is not the safe display form and must not be sent to logs or issue reports. Actual secret payloads never exist in a configuration model.
- `SerializeRedacted` writes a document marked `"redacted": true` and replaces every secret reference name with `"***"`. It keeps non-secret settings such as paths, endpoints, and IDs. A redacted document is intentionally not importable: parsing reports `config.redacted_document` and returns no document.
- `ServerConfig.ToString()` and `ClientConfig.ToString()` use the redacted writer (falling back to a constant safe string if a malformed in-memory graph cannot be written), so they are log-safe. Other model records are value records whose secret-bearing members use masked types. Diagnostics and validation exceptions are generated from static schema information only and never echo an offending value.
- Redaction covers secret-reference names, including ACME account handles, certificate passwords, and node credentials. It is not a general-purpose scrubber for arbitrary text a user deliberately places in optional `name`, description, or path fields; do not put secrets there.

## Local data path planning

`LocalDataPathPlanner.Plan` is pure. It accepts an explicit target platform and absolute home directory plus optional platform overrides, and returns a `LocalDataPathPlan`. It never inspects `Environment`, calls filesystem APIs, probes directories, or creates anything. Results use the target platform's separators regardless of the machine running the code. Relative, traversal (`.` or `..`), control-character, and foreign-format paths are rejected; invalid platform enums throw `ArgumentOutOfRangeException`. Linux relative or unsafe XDG overrides are ignored per the XDG rule and fall back individually. An empty Windows local-app-data override falls back to `%USERPROFILE%\AppData\Local`. No default points at a public or shared directory or the repository.

| Platform | Config file / snapshots and rule sets | Cache | Logs |
| --- | --- | --- | --- |
| Windows | `%LOCALAPPDATA%\Lingran\config.json`, `snapshots`, `rulesets` | `...\cache` | `...\logs` |
| macOS | `~/Library/Application Support/Lingran/...` | `~/Library/Caches/Lingran` | `~/Library/Logs/Lingran` |
| Linux | `$XDG_CONFIG_HOME/Lingran/config.json`; `$XDG_DATA_HOME/Lingran/{snapshots,rulesets}` | `$XDG_CACHE_HOME/Lingran` | `$XDG_STATE_HOME/Lingran/logs` |

Linux defaults are `~/.config`, `~/.local/share`, `~/.cache`, and `~/.local/state` when the corresponding XDG variable is absent, empty, relative, or unsafe. The caller still must create directories with appropriate permissions and protect secrets resolved from handles.

## Public API map

| Type | Purpose |
| --- | --- |
| `ConfigCodec` | `ParseServer` / `ParseClient` (string or UTF-8 bytes), `Serialize`, `SerializeRedacted`. |
| `ConfigValidator` | In-memory `Validate(ServerConfig)` / `Validate(ClientConfig)` returning diagnostics. |
| `ConfigResult<T>`, `ConfigDiagnostic`, `ConfigValidationException` | Parse outcome, stable diagnostic triple, and thrown validation failure. |
| `ServerConfig`, `ListenerConfig`, `CertificateConfig` and its concrete records, `ExternalReference`, `CoverConfig` and its concrete records, `ServerQuicStreamConfig`, `ExitAllowRuleConfig`, `QuicStreamCongestionControl` | Server schema. |
| `ClientConfig`, `LocalProxyConfig`, `NodeConfig`, `ExitPoolConfig`, `ClientPolicyConfig`, `DnsConfig`, `DnsPoolConfig`, `DnsUpstreamConfig`, `FakeIpConfig`, `TunConfig`, `SystemProxyConfig`, `LanShareConfig`, `ClientQuicStreamConfig` | Client schema; records are immutable with `init` properties. |
| `SecretValue`, `SecretReference`, `SecretReferenceKind` | Masked secret marker and external handle. |
| `ConfigDefaults`, `ConfigLimits`, `ConfigErrorCodes` | Product defaults, explicit schema bounds, and stable codes/localization keys. |
| `LocalDataPathPlanner`, `LocalDataPathEnvironment`, `LocalDataPathPlan`, `ConfigPlatform` | Pure per-OS path planning. |

## Security and boundaries

- No file, environment, secret-manager, OS keychain, or certificate loading; no TLS, ACME, DNS, Fake-IP, TUN, system-proxy, or LAN-server implementation. No bind, listen, probe, or network operation is performed.
- No host, CLI, or GUI binding, persistence, migration, import from legacy documents, process supervision, firewall rules, privilege escalation, or rollback. Those belong to separate bounded adapters.
- Bounded `quicStream` fields are part of this contract (receive windows, stream buffer, connection window, server receive-window budget, `cubic`/`bbr`, and server session/flow caps). No other lower-level transport tuning or engine choice — carrier selector, FEC, DNS bootstrap strictness, Fake-IP TTLs, per-worker limits, or telemetry — is exposed. The contract itself reads no token store, trust root, or native runtime.
- Desktop path policy covers Windows, macOS, and Linux only. Mobile, container-sandbox, and external-storage policies are not modelled; no filesystem permissions or symlink policy is enforced by the planner.
- Schema validation is not a security enforcement point for resolved secrets, certificates, post-DNS URLs, or a running host. The host must resolve handles only at point of use, keep them out of logs, enforce egress restrictions, and fail closed when enforcement is unavailable.

## Verification and current status

```bash
dotnet build src/Lingran.Config/Lingran.Config.csproj --nologo
dotnet test tests/Lingran.Config.Tests/Lingran.Config.Tests.csproj -c Release --nologo
```

The xUnit suite covers required and optional fields, type, range, string, and list boundaries, unknown and duplicate fields, wrong versions, invalid JSON and depth/size limits, certificate and cover variants, DNS, TUN, selector and `quicStream` variants (bounds, budget and allowlist shape), strict client/server `l3` variants (capture/protocol/port rules, platform-neutral `tunName`/`pfAnchorName`, cross-field conflicts and unknown fields), reference and port conflicts, redaction and log-safe `ToString` canaries, diagnostics that do not echo input, canonical round-trips and determinism, and Windows, macOS, and Linux path planning including overrides, traversal, and separator normalization. All tests are pure: no real servers, credentials, or filesystem writes. On 2026-12-30 a local Windows x64 Debug full-solution run on this branch recorded **325 passed** Config tests (including 13 `L3ConfigTests`); this is bounded local evidence, not production qualification.

## Related documentation

- [Lingran.ClientHost](../Lingran.ClientHost/README.md) — consumes the client contract at runtime.
- [Lingran.Policy](../Lingran.Policy/README.md) and [Lingran.Policy.RuleSets](../Lingran.Policy.RuleSets/README.md) — policy rules and rule-set references.
- [Lingran.Cli](../Lingran.Cli/README.md) — the bounded foreground host and its capability checks.
- [Security model](../../docs/en/security.md) and [development guide](../../docs/en/development.md).
