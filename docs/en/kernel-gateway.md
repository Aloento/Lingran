# Linux kernel gateway

**English** | [简体中文](../zh-CN/kernel-gateway.md) · [Project README](../../README.md)

The default `serve` Layer 3 gateway is the portable userspace forwarder: it terminates and relays TCP/UDP, answers local ICMP echo and DNS, and installs no host forwarding state. The opt-in Linux kernel gateway keeps the same authenticated transport, source-ownership checks and virtual gateway addresses, but hands admitted raw IP packets to a real Linux TUN device. The Linux routing, forwarding and conntrack/NAT stack then handles arbitrary IPv4/IPv6 protocols, including ICMP errors and other IP protocols, without a user-space per-flow TCP state machine or per-protocol allowlist.

This mode is Linux-only. It is not a FreeBSD, macOS or Windows feature; those platforms use the userspace gateway with an explicit fallback reason.

## Requirements

- Linux with `/dev/net/tun`, the `tun` driver, `CAP_NET_ADMIN` (normally root), `ip`, `nft`, `iptables` and `ip6tables` on `PATH`.
- Kernel nftables support for the `inet` family including NAT (`nf_nat`), conntrack, IPv4/IPv6 forwarding, and masquerading. UDP full-cone additionally uses dynamic nftables maps and a `fib daddr type local` prerouting lookup.
- Free choices for a TUN interface name, routing table and rule priority that do not exist yet. Defaults are `tsubasa0`, table `65000` and priority `100`.
- The daemon must run long enough to journal and clean up. Keep `/var/lib/tsubasa-sharp` (or the configured journal directory) writable and durable. The TUN itself disappears when the process closes it; routes, rules, nftables tables, sysctls and compatibility iptables rules are restored by the journal.

## Configuration

`gateway.mode` selects the backend: `userspace` (default), `kernel`, or `auto`. Both `gateway.mode` and `gateway.kernel` are optional; omitted fields take these defaults:

```json
"gateway": {
  "mode": "auto",
  "allowedNetworks": ["10.0.0.0/8"],
  "clientNetworks": ["10.111.222.0/24", "fd74:7375:6261::/64"],
  "localAddresses": ["10.111.222.2", "fd74:7375:6261::2"],
  "enableIpv6": true,
  "clientToClient": false,
  "kernel": {
    "interfaceName": "tsubasa0",
    "routeTable": 65000,
    "rulePriority": 100,
    "journalPath": "/var/lib/tsubasa-sharp/kernel-gateway.journal.json",
    "udpFullCone": false
  }
}
```

`interfaceName` is 1–15 ASCII characters, starts with a letter or digit, and otherwise uses letters, digits, `.`, `_` or `-`. `routeTable` must be 1–2,000,000,000 excluding Linux's reserved 253–255; `rulePriority` is 1–32,765. Both namespace selectors must be unused. The journal path is resolved relative to the process working directory when not absolute; its directory must exist and be writable. `udpFullCone` requires at least one IPv4 client network and is ignored otherwise. Unknown keys, duplicate keys, wrong types and out-of-range values are rejected by strict config parsing.

`serve --gateway userspace|kernel|auto` overrides `gateway.mode` for that invocation without rewriting the file. `setup server` does not emit a kernel-mode config by default; edit the file or pass the CLI override. `gateway.mode` and `gateway.kernel` are part of the runtime settings compared on management reload; changing them requires a restart. Credential reload is unchanged.

### Selection and fallback

| Requested | Linux host with all capabilities | Linux host missing a capability | Non-Linux |
| --- | --- | --- | --- |
| `userspace` | userspace | userspace | userspace |
| `kernel` | kernel; startup fails if privileged setup fails | explicit startup error | explicit startup error |
| `auto` | kernel | userspace, with the missing capability reason | userspace, with the OS reason |

The selection and capability result is logged at `serve` startup and is exposed in `GET /v1/status` under `gatewayRuntime` (requested mode, backend, fallback reason, and capability booleans/reason) and as top-level fields in the serve state/status JSON (`gatewayRuntime`, plus `kernelPacketsWritten` and `kernelPacketsRead`). Explicit `kernel` never silently falls back: failing to open TUN, preflight conflicts or a failed nftables/ip command stops startup and rolls back the partially applied transaction.

## Packet path and policy

1. The transport authenticates the session. For each outbound raw-IP datagram the server checks declared prefix ownership, unique source ownership, unicast addresses, IPv6 enablement, destination allowlists and packet size before writing to the TUN.
2. Only admitted client source prefixes can enter the kernel through the TUN. The kernel gateway table's `guard_input` drops traffic arriving from the TUN to host-local input sockets; only forwarded and gateway-local handled paths remain. Gateway `localAddresses` are *not* assigned to the host interface: local ICMP echo and the local DNS sink remain with the userspace gateway, so local traffic never enters the TUN.
3. `forward_in` accepts traffic from configured `clientNetworks` to `allowedNetworks`. When `clientToClient` is false, client-to-client destination networks are dropped in the kernel regardless of whether they also appear in `allowedNetworks`. When true, client destinations are accepted and the return packet is written back to the TUN, where the server delivers it only to the unique established owner of the destination inner address.
4. `return_in` accepts traffic routed back to the TUN only when its destination is a `clientNetworks` prefix; everything else reaching that interface is dropped. Stateful conntrack lets replies to masqueraded flows return.
5. `postrouting` masquerades client IPv4/IPv6 source addresses when leaving via any interface other than the TUN or loopback. Client return traffic is routed to the TUN by dedicated rules; no default route or global `FORWARD` policy is changed.

The gateway does not override the host's existing routing policy priority chain. It inserts only its own `ip rule` priorities and fills only its dedicated routing table with client-network routes via the TUN. Other tables, rules and WARP/s-ui rules are left untouched. Existing host firewall tables are not edited. Because many hosts ship an `iptables` `FORWARD DROP` policy (including WARP hosts), the runtime adds four narrowly matched compatibility rules (IPv4 and IPv6, input and output of the TUN interface) to `filter FORWARD` using `-I ... 1` and an ownership comment; cleanup removes exactly those rules first. If a host uses nftables with its own `forward` drop chain at an earlier priority, that existing policy still applies and can block forwarded traffic; this mode intentionally does not flush or rewrite unrelated firewall policy.

ICMP echo to remote allowed destinations, traceroute TTL-expired/time-exceeded ICMP, fragmentation/reassembly, SCTP, GRE and other IP protocols are forwarded by the kernel rather than classified by the userspace proxy. Local ICMP echo for `gateway.localAddresses` and DNS interception for the gateway's local sink still use the existing userspace handlers. IPv6 forwarding is enabled only when `enableIpv6` is true and the host exposes its sysctl.

## UDP full-cone and hairpin

Set `gateway.kernel.udpFullCone: true` to add an nftables dynamic map for IPv4 UDP. When an outbound UDP flow from a client is masqueraded, the postrouting hook learns `(mapped_port -> client_address, original_source_port)` with a two-hour timeout. A later UDP packet addressed to a *local host address* and that mapped port is DNATed to the owning client, even if it comes from a different remote endpoint (full-cone behavior, not just endpoint-dependent conntrack). Return traffic keeps working through conntrack.

This is Linux nftables NAT only. It requires IPv4 client networks; IPv6 keeps normal masquerading without the full-cone map. The map is part of the gateway's own table and is removed with it. Hairpinning a client's traffic back through a mapped host-facing port works when routing and the host firewall admit that path; do not expose the mapped port beyond the intended host firewall policy.

## Transaction, crash recovery and cleanup

Before changing the host the runtime probes capabilities, acquires an exclusive journal lock, and refuses to proceed if a stale transaction exists until it has been cleaned. It then preflights the selected interfaces, tables and rule priorities and rejects already-used names or owned rules to avoid adopting another process's state.

After the TUN is opened, the runtime writes a versioned journal atomically (temporary file, flush to disk and rename) containing the transaction identity, interface/table/priority, every route, rule, sysctl previous/applied value, firewall compatibility rule and whether full-cone was planned. Setup then:

1. saves/applies IPv4 and (when enabled) IPv6 forwarding sysctls, rechecking the previous value before writing and reading it back;
2. brings the TUN link up, loads the generated nftables script and adds dedicated routes and source rules;
3. inserts and verifies the `iptables`/`ip6tables` forward compatibility rules.

On a normal stop, SIGTERM cancellation, startup failure or management runtime failure the runtime disposes the TUN and removes, in order, its iptables compatibility rules, its source rules, its dedicated routes (flushing only its table), its nftables table and then restores sysctl values. Cleanup checks rule/table ownership before deleting. Missing state is treated as already cleaned; a genuine error keeps the journal and reports `Kernel gateway cleanup is incomplete`, so a subsequent start can retry cleanup rather than silently losing state. If the process crashes or is killed hard, the next `serve` with the same journal cleans the leftover transaction before applying a new one. Do not manually delete the journal while its artifacts still exist.

Recovery is scoped to the journal recorded resources and uses exact ownership checks; it does not restore unrelated firewall state. The runtime never runs a blanket flush, does not touch host default routing policy or enable IP forwarding outside the listed sysctls, and leaves the existing host's nftables and iptables rules in place except for these owned additions. Journal/lock files are excluded from the repo and should live in a root-only directory in production.

## Limitations and verification

- This is a Layer 3 forwarder, not a general NAT/firewall manager for other host services. Existing firewall policies can still deny forwarded packets; add rules only through your host's policy mechanism if needed.
- Capability probing checks presence and effective `CAP_NET_ADMIN`; the kernel may still reject a feature (missing nftables NAT modules, disabled netfilter, read-only sysctls). Such errors abort and roll back the transaction; they are not silently converted into userspace fallback except in `auto` mode before activation.
- TUN is single-queue via the existing `LinuxTunDevice`; performance is bounded by the managed read/write loop and transport crypto. There is no FreeBSD kernel backend.
- The unit test project covers planners, nftables/ip/iptables argument generation, JSON parsers, journal/crash semantic validation, compatibility selectors and strict config. Real Linux validation must use a disposable netns or host and verify host state before/after (sysctls, ip rules/routes, nftables, iptables, TUN and journal), including graceful stop and stale-journal recovery. The recorded userspace TUN lab covers terminal and DNS-sink paths, not kernel-gateway activation.
