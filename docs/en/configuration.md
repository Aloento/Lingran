# Configuration

**English** | [简体中文](../zh-CN/configuration.md) · [Project README](../../README.md)

v0.7.0 reads a strict server configuration (current version 6; versions 4 and 5 are accepted for migration) and current v1 client profiles. Missing, unknown or duplicate fields are rejected. Generate a server file with `setup server`; let the GUI or `profile create` create a profile. Version 6 adds an optional `tuning` object; generated files include it, while older schemas without it load defaults. The only other optional top-level member is `firewall` (default `true` when absent).

## Server configuration (versions 4–6)

`serve --config PATH` accepts one UTF-8 JSON object of at most 64 KiB, nesting depth 16, without comments or trailing commas. Required top-level fields are `schema`, `version`, `mode`, `transport`, `streams`, `listen`, `advertise`, `name`, `password`, `peers`, `fecGeneration`, `fecRepairs`, `harq`, `reorder` and `gateway`; `firewall` and `tuning` are optional. `firewall` defaults to `true` when omitted; `tuning` defaults to the previous behaviour when omitted. `setup server` currently writes version 6 and a `tuning` object. The version 4 example below remains accepted for migration; credentials are intentionally omitted to keep this page secret-free, so the shape is **not runnable until a password or peers are populated**.

```json
{
  "schema": "tsubasa-sharp.server.config",
  "version": 4,
  "mode": "server",
  "transport": "udp",
  "streams": true,
  "firewall": true,
  "listen": { "host": "0.0.0.0", "port": 443 },
  "advertise": { "host": "vpn.example.com", "port": 443 },
  "name": "latest-v1",
  "password": null,
  "peers": [],
  "fecGeneration": 16,
  "fecRepairs": 2,
  "harq": true,
  "reorder": true,
  "gateway": {
    "allowedNetworks": ["0.0.0.0/0", "::/0"],
    "clientNetworks": ["10.111.222.0/24", "fd74:7375:6261::/64"],
    "localAddresses": ["10.111.222.2", "fd74:7375:6261::2"],
    "dnsUpstream": ["1.1.1.1", "9.9.9.9"],
    "maxPacketBytes": 65575,
    "maxSessions": 64,
    "maxDeclaredPrefixesPerClient": 8,
    "enableIpv6": true,
    "clientToClient": false
  }
}
```

### Top-level fields

| Field | Type and rules |
| --- | --- |
| `schema` | Exactly `tsubasa-sharp.server.config`. |
| `version` | `4`, `5` or `6` (migration is accepted); setup writes `6`. Version 5 allows `listen` port ranges; version 6 adds the optional `tuning` object. Fields unknown to the declared version are rejected. |
| `mode` | Exactly `server` (unified server mode). |
| `transport` | `udp` (default from setup), `faketcp`, or `auto`. `auto` attaches fake-TCP where available while always keeping UDP. |
| `streams` | Boolean. `true` offers CapStream/CapDatagram/Cap310 stream relay on the same session admission; `false` leaves only the raw-IP gateway. |
| `firewall` | Optional boolean, default `true` when absent; non-boolean values are rejected. On Linux, `serve` installs and removes its own marked nftables anti-flood table for the listen port when effective `CAP_NET_ADMIN` and `nft` are available; `false` (or `serve --firewall off`) disables this. Missing capability or nft is logged and skipped. Non-Linux hosts are unaffected. `setup server --firewall on|off` writes this field. See [Server](server.md#linux-nftables-anti-flood-protection). |
| `listen` | `{ "host": IP-literal, "port": 1..65535 }`. Wildcards bind both address families. A hostname is rejected here; resolve it before configuring. |
| `advertise` | `{ "host": share-host, "port": port }` used by setup and share metadata. The advertise host must be a valid share host. |
| `name` | Share/profile name. |
| `password` | Shared server password string, or `null` in named-peer mode. It is secret material. |
| `peers` | Array of 0–64 named peer credentials. Each entry has `name`, `password` and `allowedClientPrefixes`. |
| `fecGeneration` | Outer FEC generation sources, 1–256. |
| `fecRepairs` | Outer FEC repair symbols, 0–64. `harq: true` requires at least one repair. |
| `harq` | Boolean; enables NACK-driven retransmission when FEC is enabled. |
| `reorder` | Boolean; enables the receive reorder buffer for raw-IP transport packets. |
| `tuning` | Optional object present in version 6 (defaults apply when omitted; unknown members are rejected). It carries transport and stream tuning. For stream controls see [Stream tuning](#stream-tuning-version-6). |

### Stream tuning (version 6)

`tuning.maxRateBitsPerSecond` is an optional positive integer from 1 to 1,000,000,000,000: the server-wide cap in bits per second on outgoing STREAM UDP datagrams, shared by all clients. `null` or absent means no cap. `tuning.tailRepairEnabled` is an optional boolean controlling stream FEC tail repair; effective default is `true`. `serve --max-rate RATE` and `--tail-repair on|off` override these values for one run. A client profile can also store `tuning.tailRepairEnabled`. Both fields are omitted when unset (preserving the existing version 6 serialization shape) and are rejected with `E_SERVER_CONFIG_INVALID` when they have the wrong type or out-of-range value. See [Server](server.md#serve) for the wire-byte accounting, queue bounds and carrier scope of the rate cap.

At least one credential must be usable: a non-empty shared `password`, or a non-empty `peers` array with peer passwords. Every password in the file must be distinct. Peer names are 1–64 characters of letters, digits, `_` and `-`, are unique, and each peer has 1–64 CIDR prefixes inside `gateway.clientNetworks`; peer prefix sets must not overlap. A client declared from the shared credential cannot claim an address reserved by any peer. Each peer can have an independent `allowedClientPrefixes` list. The keyring is reloadable at runtime (see [Server](server.md#management-control)).

### Gateway

| Field | Rules and behaviour |
| --- | --- |
| `allowedNetworks` | 1–256 CIDRs; destinations to which the gateway may forward. Setup uses both default routes `0.0.0.0/0` and `::/0`; narrow them to limit egress. |
| `clientNetworks` | 1–256 CIDRs from which admitted clients may declare addresses. Setup uses `10.111.222.0/24` and `fd74:7375:6261::/64`. |
| `localAddresses` | 1–256 unique gateway-owned addresses. The gateway answers ICMP echo for them and uses them as local DNS sinks. Setup uses `.2` in each of the two client networks. Clients must use matching local addresses and peer addresses when they change the client network. |
| `dnsUpstream` | 1–8 unique unicast DNS server addresses, used by the gateway's DNS sink. Setup uses `1.1.1.1` and `9.9.9.9`. |
| `maxPacketBytes` | Maximum accepted IP packet size, 576–65575. Default/setup value 65575. The client TUN MTU is independent and defaults to 1380. |
| `maxSessions` | Maximum admitted sessions; `0` means unbounded. Setup writes 64. |
| `maxDeclaredPrefixesPerClient` | 1–8 source prefixes a client may declare (for example `/32` or `/128`). |
| `enableIpv6` | Boolean. When false, IPv6 packets are refused; setup writes true. |
| `clientToClient` | Boolean. Allows traffic between admitted clients; setup writes false. In userspace mode this is transport-level relay; in kernel mode it admits client destination networks in the kernel forward policy and relies on source ownership for delivery. |
| `mode` | Optional. `userspace` (default), `kernel`, or `auto`. See [Linux kernel gateway](kernel-gateway.md). |
| `kernel` | Optional object: `interfaceName` (default `tsubasa0`), `routeTable` (default `65000`), `rulePriority` (default `100`), `journalPath` (default `/var/lib/tsubasa-sharp/kernel-gateway.journal.json`), `udpFullCone` (default false). Used only when kernel mode is selected. |

The default userspace gateway validates source ownership, uniqueness of live addresses, destination allowlists, TTL, packet size and return paths. It terminates TCP and UDP NAT in user space, forwards TCP/UDP flows and answers only gateway-local ICMP echo. It does not act as a general ICMP relay and does not install firewall rules; the separate, opt-out Linux anti-flood table managed by `serve` is described in [Server](server.md#linux-nftables-anti-flood-protection). Opting into the Linux-only [kernel gateway](kernel-gateway.md) instead writes admitted raw-IP packets to a real TUN device and transactionally configures forwarding, dedicated routes/rules, nftables NAT and narrowly scoped iptables compatibility rules; other platforms and `auto` without capabilities fall back to userspace with a reported reason.

### Generated server defaults

`setup server` produces the shape above plus one generated credential mode. Its defaults: name `latest-v1`, transport `udp`, streams `on`, firewall on, FEC generation 16, FEC repairs 2, HARQ on, reorder on; no obfuscation opt-in is required because the server auto-detects it. `--peer` switches to the named keyring; `--streams off` disables the stream service; `--firewall off` records `firewall: false`; `--transport auto` adds fake-TCP opportunistically. A server always requires hybrid PQ.

## Client profile v1

Profiles live in the per-user `TsubasaSharp/profiles` directory as `{id}.profile.json`; the active pointer is `active-profile`. Files are UTF-8 JSON up to 16 KiB. Up to 64 profiles can be listed. IDs match `[a-z0-9][a-z0-9-]{0,39}`, cannot be reserved Windows device names, and are unique.

```json
{
  "schema": "tsubasa-sharp.client-profile",
  "version": 1,
  "profile": {
    "name": "office",
    "serverHost": "vpn.example.com",
    "serverPort": 443,
    "passwordEnvironmentVariable": "TSUBASA_PASSWORD",
    "fecGeneration": 16,
    "fecRepairs": 0,
    "harq": false,
    "reorder": false,
    "obfsPrefix": "tls",
    "carrier": "auto"
  }
}
```

| Field | Meaning |
| --- | --- |
| `name` | Display name, 1–64 trimmed characters. |
| `serverHost`, `serverPort` | Server endpoint. The host is resolved once by the client, preferring IPv4; port 1–65535. |
| `passwordEnvironmentVariable` | Name of the environment variable containing the connection password. Must match `[A-Z][A-Z0-9_]{0,127}`. No password or password hash is stored. |
| `fecGeneration` | 1–256. |
| `fecRepairs` | Profile validation accepts 0–256; the current `tun` command and GUI accept at most 64. |
| `harq`, `reorder` | Booleans. `harq` requires at least one repair. |
| `obfsPrefix` | `off`, `random` (five random decorative bytes) or `tls` (TLS application-data-record header). This is PSK-obfuscated UDP, not TLS. |
| `carrier` | `auto`, `udp` or `fake-tcp`. Omitted defaults to `auto` when reading; the GUI writes it. |
| `lookName` | Optional DNS hostname for QUIC Look over UDP or, with explicit fake-TCP, TLS-record Look. Cannot coexist with obfuscation. May be omitted/null. |

This v1 document accepts only the listed fields. `obfsPrefix` and `lookName` are not server settings.

### Starting presets

Presets are constructors for a **new** profile; the resulting file contains the explicit fields above. Editing an existing profile never silently reapplies a preset.

| Preset | Name written | obfsPrefix | carrier | FEC generation / repairs | HARQ / reorder |
| --- | --- | --- | --- | --- | --- |
| `recommended` (default) | `recommended-v1` | `tls` | `auto` | 16 / 0 | off / off |
| `upstream-compatible` (alias `basic`) | `basic-v1` | `off` | `auto` | 16 / 0 | off / off |

Neither preset turns on Look. Supplying `--look-name` to a recommended profile switches obfuscation to `off` and must use a non-fake-TCP carrier; a Look profile is valid only for a server/relay offering that Look front. The built-in lossy candidate (`lossy-v1`, generation 16, repairs 8, HARQ/reorder off) exists as a library preset, is not selected automatically, and is not a promise of better lossy-network performance.

Server `setup` is separate: it always writes FEC 16/2, HARQ/reorder on, and the server auto-detects plain or obfuscated UDP. Client and server FEC settings need not be identical; each side decodes with its own configured scheme, and the transport negotiates its working mode. Stream sessions do not use FEC/HARQ/reorder controls.

## Share and export documents

A share URI has the form `tsubasa-sharp://v1/share?host=…&port=…&name=…&fecGeneration=…&fecRepairs=…&harq=…&reorder=…&obfsPrefix=…&carrier=…&lookName=…&env=…&secret=…`. Unknown or duplicate query keys, fragments and invalid values are rejected. `secret` is the connection password embedded in plaintext; share URIs, terminal QRs and QR PNGs are secret material. A secret is 32–1024 bytes without control characters. Treat any saved URI or QR as a credential.

A secret-free export uses schema `tsubasa-sharp.share.export` version 2 with a checksum. The checksum is unkeyed SHA-256: it detects accidental corruption, not tampering or disclosure, and the document is not encrypted. `profile export`, `share export` and the GUI export never contain the password and cannot be imported as a working connection. Use `share inspect` or `profile import --uri/--file` for full share material.

## Desktop capture preferences

The desktop app stores capture settings in the per-user application data directory under `TsubasaSharp/capture.json`. Password fields are never persisted. The document has version 1 and fields: `mode`, `proxyProtocol`, `mtu`, `paths`, `interfaceName` and `wintunDllPath`.

```json
{
  "version": 1,
  "mode": "tun",
  "proxyProtocol": "mixed",
  "mtu": 1380,
  "paths": 1,
  "interfaceName": "tsubasa0",
  "wintunDllPath": null
}
```

- `mode`: `tun` (UI label **TUN (Layer 3 VPN)**, default), `systemProxy` (**System proxy**) or `none` (**Local proxy only**).
- `proxyProtocol`: `mixed` (default), `http` or `socks5`. TUN ignores it; Windows System proxy accepts Mixed or HTTP; Linux/macOS require Mixed; Local proxy only accepts all three.
- `mtu`: 1280–1380, default 1380. `paths`: 1–16, default 1.
- `interfaceName`: TUN adapter name; `wintunDllPath`: optional Windows DLL path.

An existing unreadable, malformed or invalid capture file is fail-closed: the app warns and refuses to start until you save valid preferences. It does not fall back to another capture mode. Related UI state is kept in sibling files `shell-theme.txt`, `shell-language.txt` and the `profiles/` catalog. On Windows an elevated TUN child receives the invoking user's data directory through the approved launch path, so settings and the recovery journal belong to the user who started the app.

## Environment and paths

- `TSUBASA_PASSWORD` is the default environment-variable name used by new profiles, but the actual name is whatever `passwordEnvironmentVariable` says. Set it in the environment of the process that starts the GUI/CLI. The CLI `--password` option overrides the lookup for one process; avoid literal secrets in shell history.
- `TSUBASA_CARRY_PASSWORD`, `TSUBASA_VIA_PASSWORD`, `TSUBASA_ELEVATION_DATA_DIR` are internal/compatibility variable names used by the CLI and elevation path where applicable. Prefer documented options.
- Server default config on Linux: `/etc/tsubasa-sharp/server.json`. The packaged unit keeps this file root-owned mode 0600. `serve` state and `serve.log` default to platform paths and can be overridden with `--state-file`.
- TUN restore journals and system-proxy ledgers use platform paths. `--journal`, `--data-dir` and `doctor --recovery --data-dir` select/inspect them. Never edit or delete these while state is pending.

Only the schemas and fields above are recognized.
