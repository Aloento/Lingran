# TsubasaSharp Config

`TsubasaSharp.Config` is the versioned, high-level configuration contract consumed through bounded loaders by the development TsubasaSharp.ServerHost and TsubasaSharp.ClientHost slices. It owns strict JSON parsing, validation, deterministic serialization, safe display output and pure local-data path planning. It does not read files, touch the network, resolve secrets, load certificates, create directories or implement any runtime feature described by a configuration value.

The configuration deliberately stays above transports and engines. There are no carrier/FEC/congestion-control fields, no third-party proxy protocols, no cloud identity, sync or telemetry settings, and no raw credentials. A node endpoint and a secret reference are configuration inputs for a host adapter, not a working tunnel themselves.

## Projects and verification

```text
src/TsubasaSharp.Config/
tests/TsubasaSharp.Config.Tests/
```

The library targets `net11.0` with C# `LangVersion 15`, nullable enabled and warnings treated as errors. Its only dependencies are the base class libraries. Tests use xUnit and reference the library directly. The library and test project are included in the repository solution and the core solution filter. The bounded development hosts consume this contract through their own loaders; the contract library itself remains pure.

```sh
dotnet build src/TsubasaSharp.Config/TsubasaSharp.Config.csproj --nologo
dotnet test tests/TsubasaSharp.Config.Tests/TsubasaSharp.Config.Tests.csproj -c Release --nologo
```

## Quick start

```csharp
using TsubasaSharp.Config;

ConfigResult<ClientConfig> result = ConfigCodec.ParseClient(json);
if (!result.IsValid)
{
    foreach (ConfigDiagnostic diagnostic in result.Diagnostics)
        Console.Error.WriteLine($"{diagnostic.Code} {diagnostic.Path}");
    return;
}

ClientConfig config = result.GetDocumentOrThrow();
var canonical = ConfigCodec.Serialize(config);      // round-trips; includes secret handle names
var safeForLogs = ConfigCodec.SerializeRedacted(config); // masks every secret handle name

var serverResult = ConfigCodec.ParseServer(serverJson);
var plan = LocalDataPathPlanner.Plan(ConfigPlatform.Linux, "/home/example");
```

`ParseServer`/`ParseClient` never throw for invalid input. They return a `ConfigResult<T>` whose `Document` is non-null only when `IsValid` is true, and whose ordered `Diagnostics` contain machine-readable `Code`, JSON-style `Path` and a generic English fallback `Message`. Calling `GetDocumentOrThrow()` on an invalid result throws `ConfigValidationException` carrying the same diagnostics. `ConfigValidator.Validate` applies the same semantic checks to an in-memory model. `Serialize` and `SerializeRedacted` validate first and throw that same exception for an invalid model.

## Server document (`version: 1`)

Top-level fields, in canonical order: `version`, `domains`, `listeners`, `certificate`, `cover`. Unknown, duplicate and missing required fields are errors.

| Field | Shape and rules |
|---|---|
| `version` | Must be the JSON integer `1`. `0` is reported as `config.legacy_version`; other numbers as `config.unsupported_version`; no legacy document is imported or silently migrated. |
| `domains` | 1–32 unique lowercase ASCII hostnames, each at most 253 characters. This is a publication identity list, not a DNS resolver setting. |
| `listeners` | 1–8 unique IDs with `bind` as an IPv4/IPv6 literal and `port` in 1–65535. Wildcard and identical binds on the same port are conflicts. Any valid port is accepted; 80/443 are not hard-coded. |
| `certificate` | Discriminated by `kind`: `manualPem`, `manualPfx`, `selfSigned` or `acme` (see below). |
| `cover` | Discriminated by `mode`: `welcome`, `static` or `mirror`; only the matching section may be present (see below). |

### Certificate sources

- `manualPem`: `certificate` and `privateKey` external references, plus optional `privateKeyPassword` secret reference.
- `manualPfx`: `file` external reference and optional `password` secret reference.
- `selfSigned`: no generated key material is stored. `acknowledgeRisk` must be `true`; otherwise `config.self_signed_risk_not_acknowledged` is reported. This is an explicit "placeholder certificate" warning, not an automatic certificate generator.
- `acme`: explicit ACME v2 settings, with no implicit public CA or network action. Required: `account` (a `SecretReference` to an ES256/P-256 PKCS#8 private key, PEM or base64 text), `directoryUrl` (absolute HTTPS), `stateDirectory` (absolute private path for persisted pending orders and certificate/key material), `termsOfServiceAgreed: true`, `allowIssuance: true`, `challenges` and `renewal`. Optional: `contactEmail`. `challenges` requires at least one of `http01` or `tlsAlpn01` (each with literal `bind` and `port` 1–65535) or `dns01` (`provider: "manual"` with no credential, or `"cloudflare"` plus a `credential` secret reference). `renewal` has `checkIntervalSeconds` (1–86400) and optional `renewBeforeFraction` (0.05–0.9; default one third). This project validates syntax only: it never resolves the account secret, reads the state directory, contacts a CA or binds a challenge port.

An **external reference** has exactly one of `path` (an absolute path string; file existence is not checked) or `secret` (a handle reference). Paths can be Unix absolute, drive-letter absolute or UNC. They are only values in the document; the host decides how to read them. Secret references only name a location: `{ "kind": "environment" | "file" | "store", "name": "..." }`. They never contain the credential itself. The secret name is validated as bounded, un-padded text and is treated as sensitive in display output.

### Cover modes

- `welcome`: optional `brandName`, `tagline`, `description` (bounded plain text), `contactEmail` and `language` (BCP-47-like tag).
- `static`: absolute `rootDirectory` path.
- `mirror`: `upstreamUrl`, which must be an HTTPS URL without userinfo, query or fragment and must not target a loopback, private, link-local, documentation, multicast or cloud-metadata-style host. It is an allow-list check on the literal URL, not DNS resolution or a fetch at validation time. The host must still enforce egress protections when it connects.


### Optional server lane sections

After `cover`, a server document may include optional `httpLane` and `h3` sections. Each may include an optional nested `udpExit` object with a required `allow` list, independently default-deny and using the same rule shape as the TCP allowlist; its ports select UDP destination ports. TCP entries never authorize UDP, and omitting `udpExit` preserves TCP-only behavior. Their absence leaves the default cover-only behavior. Config validates their shape and references only; it does not bind listeners, read token stores, start helpers, contact nodes or authorize destinations.

- `httpLane`: optional `path` (default `/api/stream`, must start with `/`), required `tokenStoreDirectory` (absolute path) and required `allow`. Each `allow` rule has a canonical numeric `cidr` and a non-empty `ports` list of distinct TCP ports. The allowlist is required and default-deny, with no wildcard, hostname or implicit permit.
- `h3`: required absolute `edgeExecutablePath`, required `listenerId` referencing a configured listener, optional `port` (0 reuses the listener TCP port; otherwise 1–65535), required `tokenStoreDirectory` and required `allow` with the same shape as `httpLane`. `httpLane.udpExit` and `h3.udpExit` respectively are optional nested `{ allow: [...] }` objects with the same default-deny rule shape.

Both sections are opt-in server configuration, not CLI flags; configured `httpLane` and `h3` can coexist. At run time their host-side rules and conflicts are enforced by TsubasaSharp.ServerHost.

## Client document (`version: 1`)

Top-level fields, in canonical order: `version`, `localProxy`, `nodes`, `pools`, `policy`, `dns`, `tun`, `systemProxy`, `lanShare`. `nodes`, `pools` and `policy` are required on the wire; the other sections use the defaults below when omitted.

### Local proxy, nodes, pools and policy

- `localProxy`: `bind` defaults to `127.0.0.1` and **must be a loopback IP literal**; `port` defaults to `7890` and accepts 1–65535. Putting the local proxy on a LAN or wildcard address is rejected. LAN sharing is the separate opt-in section.
- `nodes` (1–256): unique `id`; optional `name`; `endpoint` must be a safe `https` URL (no userinfo, query or fragment); optional TLS `serverName` hostname; optional `credential` secret reference. These are high-level TS1 node candidates only. The credential is never a raw token field.
- `pools` (1–64): unique `id`; 1–64 unique member node IDs that must exist; `selector` is `auto` (default), `smart`, `manual`, `failover` or `loadBalance`. A manual selector requires `manualNodeId` naming a member; another selector must not set it. Weights, health probing and sticky keys are deliberately not configuration fields here.
- `policy`: required `defaultPool` naming an existing pool, optional `ruleSetIds` (0–64 unique valid identifiers) and optional ordered `rules`. Rule-set contents live in the built-in catalog; only references are stored.
  - A non-empty `rules` array requires `rulesVersion: 1` and contains 1–128 rules. Each rule has a unique `id`, a non-empty `match` object and an `action` of `block`, `reject` or `route`. A `route` rule requires `pool` naming an existing pool; `block` and `reject` must omit `pool`. Other actions are rejected.
  - `match` accepts `domainExact` and `domainSuffix` (hostnames, no wildcards; a suffix matches that name and its subdomains), `destinationCidr` (canonical CIDR without host bits), `destinationPorts` (1–65535), `transport` (`tcp` or `udp`), and `ruleSet` (an id declared in `ruleSetIds`) with optional `ruleSetVersion` (the exact catalog release name). Each present list holds 1–64 distinct values. Values within one list are alternatives (OR); different fields must all match (AND). At least one field is required. Unknown or duplicate fields, an undeclared rule set, an invalid value and an unsupported version are rejected rather than guessed.
  - Rules are kept in their written order. The evaluator stops at the first match; missing or unknown facts never satisfy a condition and skip the rules that depend on them. If no explicit rule matches, the compiled client policy has a terminal route to `defaultPool`; built-in policy protection can still take precedence, as the CLI README describes.

### DNS

- `mode`: `system` (default) or `custom`. System mode rejects DNS pools, a default pool or Fake-IP settings instead of silently ignoring them.
- Custom mode requires 1–16 uniquely named `pools`, a `defaultPool` reference and 1–8 upstreams per pool. Upstream `type` determines the allowed fields exactly:
  - `doh`: required `url` (safe HTTPS); no host/address/port override fields.
  - `dot`: required `host` (hostname or IP literal), optional `port` (default product constant 853).
  - `udp` / `tcp`: required literal `address`, optional `port` (default product constant 53).
- `fakeIp`: `enabled` plus 0–8 non-overlapping CIDR prefixes. Enabled requires at least one prefix; disabled forbids prefixes. Prefix allocation, TTLs and OS capture are host concerns. The section is allowed only in custom DNS mode.

### TUN, system proxy and LAN sharing

- `tun`: `mode` is `disabled` (default), `split` or `full`. Split requires 1–128 unique CIDR `routes`. Full and Disabled forbid routes. Disabled also forbids `includeIpv6`; IPv6 routes require `includeIpv6: true`. No device name, stack or low-level engine option is exposed.
- `systemProxy`: `{ "enabled": false }` by default. Enabling it records intent only; no OS proxy or PAC is changed by this library.
- `lanShare`: disabled by default with loopback bind `127.0.0.1` and port `7891`. When enabled, `authentication` defaults to `required`. `authentication: "none"` additionally requires `acknowledgeUnauthenticatedRisk: true`; a non-loopback bind additionally requires non-empty `allowedSources` CIDRs. `port`, `maxConnections` (1–4096, default 64) and optional `maxBytesPerSecond` (1–1,000,000,000) are bounded. A LAN bind that overlaps the local proxy on the same port is rejected. WAN-wide or firewall-opening behavior is not implied or implemented.

### Defaults and limits

`ConfigDefaults` exports product defaults (`SchemaVersion` 1, local proxy `127.0.0.1:7890`, LAN share `127.0.0.1:7891`, ports 853/53, LAN connections 64). They are only defaults and are not substituted for range checks on explicitly supplied values.

`ConfigLimits` fixes parser and schema bounds: 262,144 UTF-8 bytes; JSON depth 32; text 1,024 characters; URLs 2,048; paths 1,024; hostnames 253; IDs 64; secret names 256; 32 domains; 8 listeners; 256 nodes; 64 pools/members per pool and rule-set references; 128 client rules; 64 values per rule match field; 16 DNS pools; 8 upstreams per pool; 8 Fake-IP prefixes; 128 TUN routes; 32 LAN source CIDRs. List lower and upper bounds are reported as `config.list_too_short` and `config.list_too_long`; value bounds use specific codes such as `config.invalid_port`, `config.out_of_range` or `config.invalid_cidr`.

## Strict JSON and canonical output

- Input is UTF-8 (an optional UTF-8 BOM is accepted). JSON comments, trailing commas, duplicate keys (including nested keys), unknown fields and wrong-case field names are rejected. Top-level shape must be an object. Missing required fields are `config.missing_field`; semantically empty required properties are `config.required_field`.
- Field names and enum values are case-sensitive. Numbers must be JSON integers where the schema says integer; fractions/exponents and numeric overflow are rejected. Unknown enum strings produce `config.invalid_enum`, never a guessed fallback.
- Parsing is bounded before and during parsing, and invalid documents never expose a partial `Document`. All diagnostics for a document are returned together in deterministic order; duplicate identical diagnostics are collapsed.
- `Serialize` writes UTF-8-compatible text with no BOM, two-space indentation, LF line endings and one trailing LF, in the field order shown by the schema. All collections and boolean/model defaults are explicit; nullable optional fields are omitted so parse → write → parse is stable and idempotent. Non-default whitespace, field order or accepted JSON escapes do not affect the canonical output.
- Errors are identified by `ConfigErrorCodes` dotted constants such as `config.unknown_field`, `config.duplicate_field`, `config.unsupported_version`, `config.legacy_version` or `config.listen_port_conflict` (see `ConfigErrorCodes` for the complete list). `Code` is also the localization key; `Message` is an English fallback built from a static table. Paths point at the failing JSON property (for example `$.listeners[0].port`) and never contain input values or exception text.

## Secrets, redaction and logging

- `SecretValue` wraps a value and returns `***` from `ToString()`. The value is available only through explicit `Reveal()`, and an empty struct throws from `Reveal()`. `SecretReference.ToString()` always masks its name.
- `Serialize` is the round-trip form. It writes secret reference *names* because a reloadable document must keep its handles; it is **not** the safe display form and must not be sent to logs or issue reports. Actual secret payloads never exist in a configuration model.
- `SerializeRedacted` writes a document marked `"redacted": true` and replaces every secret reference name with `"***"`. It keeps non-secret settings such as paths, endpoints and IDs. A redacted document is intentionally not importable: parsing reports `config.redacted_document` and returns no document.
- `ServerConfig.ToString()` and `ClientConfig.ToString()` use the redacted writer (falling back to a constant safe string if a malformed in-memory graph cannot be written), so they are log-safe. Other model records are value records whose secret-bearing members use the masked types. Diagnostics and validation exceptions are generated only from static schema information and never echo an offending value.
- Redaction covers secret-reference names, including ACME account handles, certificate passwords and node credentials. It is not a general-purpose scrubber for arbitrary text a user deliberately places in optional `name`/description fields or file paths; do not put secrets there.

## Local data path planning

`LocalDataPathPlanner.Plan` is a pure function. It accepts an explicit target platform and absolute home directory plus optional platform overrides, and returns a `LocalDataPathPlan`; it never inspects `Environment`, calls filesystem APIs, probes directories or creates anything. Results use the target platform's separators regardless of the machine running the code. Relative, traversal (`.`/`..`), control-character and foreign-format paths are rejected; invalid platform enums throw `ArgumentOutOfRangeException`. Linux relative or unsafe XDG overrides are ignored per the XDG rule and fall back individually. Windows local app data empty override falls back to `%USERPROFILE%\AppData\Local`. No default points at a public/shared or repository directory.

| Platform | Config file / snapshots & rule sets | Cache | Logs |
|---|---|---|---|
| Windows | `%LOCALAPPDATA%\TsubasaSharp\config.json`, `snapshots`, `rulesets` | `...\cache` | `...\logs` |
| macOS | `~/Library/Application Support/TsubasaSharp/...` | `~/Library/Caches/TsubasaSharp` | `~/Library/Logs/TsubasaSharp` |
| Linux | `$XDG_CONFIG_HOME/TsubasaSharp/config.json`; `$XDG_DATA_HOME/TsubasaSharp/{snapshots,rulesets}` | `$XDG_CACHE_HOME/TsubasaSharp` | `$XDG_STATE_HOME/TsubasaSharp/logs` |

Defaults on Linux are `~/.config`, `~/.local/share`, `~/.cache`, `~/.local/state` when the corresponding XDG variable is absent, empty, relative or unsafe. The caller still must create directories with appropriate permissions and protect secrets resolved from handles.

## Public API map

| Type | Purpose |
|---|---|
| `ConfigCodec` | `ParseServer`/`ParseClient` (string or UTF-8 bytes), `Serialize`, `SerializeRedacted`. |
| `ConfigValidator` | In-memory `Validate(ServerConfig)` / `Validate(ClientConfig)` returning diagnostics. |
| `ConfigResult<T>`, `ConfigDiagnostic`, `ConfigValidationException` | Parse outcome, stable diagnostic triple and thrown validation failure. |
| `ServerConfig`, `ListenerConfig`, `CertificateConfig` (`ManualPemCertificateConfig`, `ManualPfxCertificateConfig`, `SelfSignedCertificateConfig`, `AcmeCertificateConfig`), `ExternalReference`, `CoverConfig` and the welcome/static/mirror cover records | Server schema. |
| `ClientConfig`, `LocalProxyConfig`, `NodeConfig`, `ExitPoolConfig`, `ClientPolicyConfig`, `DnsConfig`, `DnsPoolConfig`, `DnsUpstreamConfig`, `FakeIpConfig`, `TunConfig`, `SystemProxyConfig`, `LanShareConfig` | Client schema; all records are immutable with `init` properties. |
| `SecretValue`, `SecretReference`, `SecretReferenceKind` | Masked secret marker and external handle. |
| `ConfigDefaults`, `ConfigLimits`, `ConfigErrorCodes` | Product defaults, explicit schema bounds and stable codes/localization keys. |
| `LocalDataPathPlanner`, `LocalDataPathEnvironment`, `LocalDataPathPlan`, `ConfigPlatform` | Pure per-OS path planning. |

## Deliberate non-goals and host integration boundaries

- No file, environment, secret manager, OS keychain or certificate loading; no TLS, ACME, DNS, fake-IP, TUN, system proxy or LAN server implementation. No bind/listen/probe operation is performed.
- No general host/CLI/GUI binding, persistence, migration, import from legacy documents, process supervision, firewall rules, privilege escalation or rollback; the bounded development hosts are separate consumers. Those belong to the adapters that consume this contract.
- No lower-level transport tuning or engine choice (carrier, FEC, congestion control, DNS bootstrap/strictness, fake-IP TTLs, per-worker limits, telemetry). Those need separate validated module contracts and must not leak into this high-level document.
- Desktop path policies cover Windows, macOS and Linux only. Mobile/container bundle sandbox or external-storage policies are not modelled yet; no filesystem permissions or symlink policy is enforced by the planner.
- Schema validation is not a security enforcement point for resolved secrets, certificates, URLs after DNS resolution, or a running host. The host must resolve handles only at point of use, keep them out of logs, enforce egress restrictions and fail closed when enforcement is unavailable.

## Test coverage

The xUnit project covers required and optional fields, type/range/string/list boundaries, unknown/duplicate fields and wrong versions, invalid JSON and depth/size limits, all certificate/cover/DNS/TUN/selector variants, reference and port conflicts, redaction/log-safe `ToString` canaries, diagnostics without echoed inputs, canonical round-trips and determinism, plus Windows/macOS/Linux path policy including overrides, traversal and separator normalization. All tests are pure (no real servers, credentials or filesystem writes).
