# QUIC-L3/1 host opt-in (IPv4, IPv6, kernel ICMP)

<!-- privacy-scan: allow-file secret.assignment reason="Configuration example contains the tokenStoreDirectory schema key with a directory path; not a credential" -->

**English** | [简体中文](../zh-CN/l3-host.md)

> [!IMPORTANT]
> The QUIC-L3/1 host path is **explicit opt-in and off by default**. It does not replace or alter the existing QUIC-STREAM/1, HTTP/3 exit, or UDP DATAGRAM proxy paths. Configuring `l3` requires both `--l3` and `--l3-state-dir`; without them the config is rejected rather than falling back to another transport. The kernel gateways handle forwarding, NAT and ICMP; there is no user-space NAT or ICMP synthesis. This is a bounded host slice, not a claim of platform completeness: see [Evidence and remaining gaps](#evidence-and-remaining-gaps).

## Scope of this host integration

- **Config**: strict `l3` sections for client and server, unknown fields rejected, no silent defaults for platform-specific fields. `l3` conflicts with `quicStream` in one server document and with legacy TUN, custom DNS, Fake-IP and `systemProxy.enabled` in a client document.
- **Client CLI**: `check-config` and foreground `run` with `--l3 --l3-state-dir <directory>`. The CLI composes the shared `L3TunHost` with the real `L3QuicClientSession` (TLS 1.3, ALPN `ts1-quic-l3/1`, TS1Q bearer admission).
- **ServerHost**: `check-config` and `serve` validate and start an explicit QUIC-L3/1 listener beside the cover host and compose the **Linux** or **macOS 14+** kernel gateway backend. Linux keeps dual-stack IPv4+IPv6; the macOS backend is an explicitly **partial IPv4-only** slice (review fixes merged; still not accepted M2-M). ServerHost rejects `includeIpv6: true` for the macOS gateway fail-closed at `$.l3.includeIpv6`, and the schema rejects `pfAnchorName` together with `includeIpv6: true`. Unsupported platforms fail closed with `host.l3_platform_unsupported`.
- **Client platform**: the shared `L3ClientTunPlatform.Create` selects the Linux, Windows or macOS client route/address backend for the current platform. The Windows Wintun backend passed its elevated real-Wintun gate for the address/route transaction: dual-stack lease addresses, IPv4 capture and bypass routes, rollback and crash-recovery tests (`L3.Hosts` 131/131 in that slice). The macOS backend passed its privileged real-utun address/route gate: CI run `52734662828` (job `163212601790`) recorded 157/157 unprivileged `L3.Hosts` tests and 3/3 privileged `MacOsL3ClientIntegrationTests` for dual-stack non-default capture prefixes, kernel-reported utun readback, existing-route collision failure-closed, and partial-apply compensation/journaled rollback; privacy run `52734662893` succeeded. For both Windows and macOS, full-tunnel routes and IPv6 bypass routes are plan/fake-system coverage only, neither backend is a live `L3TunHost` + QUIC tunnel traffic run, and no signing is added. DNS and OS proxy settings are never touched.
- **Desktop UI**: not wired to `l3` in this slice.

## Server configuration

Add an `l3` section to an otherwise valid version-1 server document. A complete minimal QUIC-L3/1 section looks like this (documentation address ranges are used):

```json
{
  "l3": {
    "bind": "0.0.0.0",
    "port": 4433,
    "tokenStoreDirectory": "/var/lib/tsubasa/tokens",
    "allow": [
      { "cidr": "0.0.0.0/0", "protocols": ["tcp", "udp"], "ports": [443] },
      { "cidr": "0.0.0.0/0", "protocols": ["icmp"] },
      { "cidr": "::/0", "protocols": ["icmpv6"] }
    ],
    "egressInterface": "eth0",
    "stateDirectory": "/var/lib/tsubasa/l3",
    "includeIpv6": true,
    "ipv4Pool": "203.0.113.0/24",
    "ipv4Gateway": "203.0.113.1",
    "ipv6Pool": "2001:db8:10::/64",
    "ipv6Gateway": "2001:db8:10::1",
    "maxSessions": 8,
    "mtu": 1500,
    "ttlSeconds": 60
  }
}
```

| Field | Rule |
| :--- | :--- |
| `bind`, `port` | Canonical IP literal and UDP port 1–65535 for the dedicated QUIC-L3/1 listener. `--ephemeral-ports-for-testing` binds port 0 only for tests. |
| `tokenStoreDirectory` | Existing readable host bearer-token store. Tokens are checked by TS1Q admission and lease cleanup runs per session. The path is never printed. |
| `allow` | 1–256 explicit destination rules shared by the kernel gateway and the QUIC server as the same policy instance. `protocols` is a non-empty subset of `tcp`, `udp`, `icmp`, `icmpv6`; TCP/UDP rules require either `anyPorts: true` or explicit `ports` 1–65535 (not both). Canonical CIDRs only. Special, local, pool and gateway destinations are dropped before allow rules. |
| `egressInterface` | Existing host egress interface used for kernel forwarding/NAT. It must differ from the TUN. |
| `stateDirectory` | Dedicated host state directory for the gateway lock and durable journal/recovery data. |
| `includeIpv6` | Default `true`. When true both `ipv6Pool` and `ipv6Gateway` are required; when false both must be absent. Disabling IPv6 also disables IPv6 leases/NAT and accepts only IPv4-family clients. On the macOS gateway `includeIpv6: true` is rejected fail-closed (`host.l3_options_invalid` at `$.l3.includeIpv6`); `pfAnchorName` plus `includeIpv6: true` is also rejected by strict schema validation (`OptionNotAllowed` at `$.l3.includeIpv6`). Linux supports IPv4+IPv6. |
| `ipv4Pool`, `ipv4Gateway` | Required canonical IPv4 pool (no host bits) and gateway address. When IPv6 is included, `ipv6Pool` and `ipv6Gateway` are required canonical IPv6 values. Pools must not overlap host/egress subnets. |
| `maxSessions`, `mtu`, `ttlSeconds` | 1–32 sessions, MTU 1280–1500, TTL 1–300 seconds. |
| `tunName` | Optional. Linux default `tsl3s0`; macOS default `auto` (kernel-assigned `utunN`) or an explicit canonical `utun0`–`utun65534`. Must be valid for the selected platform. |
| `pfAnchorName` | macOS 14+ only; optional PF filter anchor, default `tsl3gw` (`[a-z][a-z0-9_]{0,18}`; the NAT anchor is `<name>_nat`). Requires the document to be IPv4-only (`includeIpv6: false`). Rejected on Linux. |
| `nftTableName`, `routeTable`, `rulePriority`, `ipCommandPath`, `nftCommandPath` | Linux-only gateway overrides. Defaults: `tsl3`, `4242`, `4240`, `/usr/sbin/ip`, `/usr/sbin/nft`. Under the macOS gateway any non-default value is rejected as `host.l3_options_invalid`. |

Notes:

- `l3` and `quicStream` cannot both appear in one server document; TLS 1.2 compatibility (`--tls12-compatibility`) is rejected with `l3` (`host.l3_tls12_conflict`).
- `check-config` validates the document and maps platform backend options before binding anything; it does not construct the gateway backend. `serve` starts the real cover host, then the owned gateway and QUIC-L3/1 server through `L3GatewayHost`. Startup failure rolls back owned state; shutdown disposes the QUIC server before gateway rollback and releases leases through the backend cleaner. A lease cleanup failure quarantines the lease; it is not silently forgotten.
- Linux backend: `L3LinuxGatewayBackend` (root; nftables/conntrack/iproute2; IPv4+IPv6). macOS 14+ backend: `L3MacOsGatewayBackend` (root/LaunchDaemon; utun, PF anchors, `sysctlbyname`; explicitly **partial IPv4-only**, IPv6/NAT66 rejected before any plan/kernel state). Both fail closed on preflight conflicts or unverifiable rollback and keep their durable journal for recovery. Windows has no server gateway backend in this slice.

Server commands:

```text
TsubasaSharp.ServerHost check-config --config server.json
TsubasaSharp.ServerHost serve --config server.json
```

On Linux or macOS 14+ these use the platform backend. On other hosts `check-config`/`serve` report `host.l3_platform_unsupported` unless an embedding caller supplies the documented test/embedding factory seam (`ServerHostOptions.L3GatewayBackendFactory` or `L3MacOsGatewayBackendFactory`). The selected backend exposes its exact `LeaseOptions` and `Policy`; `L3GatewayHost` validates them against the QUIC server options before starting the backend, so an embedding factory cannot substitute a mismatched lease pool or policy.

## Client configuration and CLI

Add an `l3` section to an otherwise valid client document. The referenced node supplies the relay endpoint host, optional `serverName` (defaults to the endpoint host) and the bearer-token credential. A full-tunnel example (both address families):

```json
{
  "l3": {
    "nodeId": "edge-a",
    "port": 4433,
    "capture": { "mode": "full" },
    "requestedMtu": 1500,
    "captureTable": 51820,
    "bypassRuleBasePriority": 16000,
    "dispatchRulePriority": 17000
  }
}
```

For split capture replace `capture` with an explicit non-empty list (1–128 canonical, unique IPv4/IPv6 CIDRs; `/0` is allowed):

```json
"capture": { "mode": "split", "routes": ["203.0.113.0/24", "2001:db8:10::/64"] }
```

| Field | Rule |
| :--- | :--- |
| `nodeId`, `port` | `nodeId` must reference a configured node; `port` is 1–65535 and is used with the node endpoint host for the dedicated QUIC-L3/1 UDP endpoint. |
| `capture.mode` | `split` (default) captures only listed `routes`; `full` captures both `0.0.0.0/0` and `::/0` and forbids `routes`. The required lease family mask is derived from the capture: split families from route families, full requires both IPv4 and IPv6. |
| `capture.routes` | Split only: 1–128 canonical unique CIDRs. Full: must be omitted/empty. |
| `interfaceName` | Optional TUN name (non-empty, at most 127 characters, no control characters or `|`). Linux default `tsl3c0`. |
| `requestedMtu` | 1280–1500, default 1500. The server OFFER must not exceed the requested MTU and must be at least 1280; the accepted OFFER MTU, not the requested value, is bound to the TUN and used for interface/route setup and writes. |
| `captureTable`, `bypassRuleBasePriority`, `dispatchRulePriority` | Linux policy-routing inputs for the capture/protection transaction. Table default `51820` (1–2,000,000,000, excluding 253/254/255); bypass base default `16000`, dispatch default `17000`; both 1–32765 with bypass strictly below dispatch. |

Client ownership and fail-closed boundaries:

- The host never edits OS DNS, `/etc/resolv.conf`, system-proxy settings, or a default proxy path. Custom DNS (`dns.mode` other than `system`), Fake-IP, an enabled legacy `tun` section, `systemProxy.enabled`, legacy `--tun-*` flags and `--rule-set-store` are rejected together with `l3` (`cli.l3_conflict` / `l3` config diagnostics). There is no fallback to QUIC-STREAM/1, HTTP/3 or UDP exit.
- Only explicit split CIDRs, or both default prefixes for explicit full mode, enter the capture plan. `ProtectionPolicy` adds bypasses for the relay endpoint, local interfaces and platform-reserved prefixes before dispatch rules; owned routes/rules are applied transactionally. There is no implicit catch-all and no DNS/proxy takeover.
- The TUN device is opened first, but addresses and MTU come only from the accepted lease (never from local guesses). Inside `L3TunHost` the pre-CONFIRM hook verifies the offered family mask, unicast addresses and MTU range, builds the platform plan, applies the TUN/platform transaction (with a durable journal) and only then binds the offered MTU and confirms. Any validation/apply failure rolls back owned state before reporting an error.
- On unexpected session closure the host enters `Faulted` and retains the TUN and routes until an explicit stop so traffic cannot silently leak outside the tunnel. `StopAsync` sends BYE/Close, disposes the session, then rolls back the platform transaction while the TUN is still open. Rollback failure retains the journal/TUN and reports `l3.rollback_failed`; an incomplete prior transaction is refused at startup (`l3.recovery_failed`).
- Any `ApplyAsync` failure is followed by a rollback attempt because the platform may have partially mutated state before throwing. If startup rollback still cannot complete after the host retry, `StartAsync` throws `L3TunHostStartException` (a subclass of `L3TunHostException`, code `l3.rollback_failed` with an aggregate of the start and rollback failures). Its caller-reachable `RetainedHost` is the live `Faulted` host with `PlatformApplied == true`; the TUN, platform and durable journal stay open. Callers can call `RetainedHost.StopAsync()` to retry rollback and disposal. The CLI handles this exception: it retries `StopAsync(CancellationToken.None)` and prints `run: cleanup-completed` on success or `run: cleanup-retained` when rollback still fails, always returning exit code 1 without claiming the tunnel started.

CLI flags (accepted only on `run` and `check-config`):

```text
tsubasa check-config --config client.json --l3 --l3-state-dir <directory> [--trust-root <pem>] [--check-secrets]
tsubasa run --config client.json --l3 --l3-state-dir <directory> --trust-root <pem>
```

- `--l3` and `--l3-state-dir` must be supplied together; an `l3` config without them is rejected (`cli.l3_opt_in_required` / `cli.l3_config_required`), and `--l3` without an `l3` section is rejected. They are mutually exclusive with legacy `--tun-*` flags.
- `--l3-state-dir` must be an absolute, non-root directory path of at most 1024 characters without control characters. The host owns its lock and journal there; use a dedicated directory and do not share it with legacy TUN state.
- `run` requires at least one `--trust-root <file>` PEM CA anchor (at most 32), resolves the referenced node credential through the existing CLI secret loader (canonical 43-character 256-bit bearer token), resolves the node endpoint host (IPv4 preferred, then IPv6; unicast only) and starts `L3TunHost`. `check-config` is offline and opens no sockets/TUN; with `--check-secrets` it also resolves the token and validates the offline L3 host options and trust roots.
- `run` prints the L3 summary, waits for Ctrl+C or session completion. If the session closes unexpectedly it reports the fault and keeps the TUN/routes applied while waiting for explicit Ctrl+C, then stops and rolls back. On `L3TunHostStartException` during startup it prints the retained-host failure, retries `RetainedHost.StopAsync`, and reports `run: cleanup-completed` or `run: cleanup-retained` followed by `run: rejected`. Clean stop returns 0; startup rejection, session fault or failed rollback returns 1. There is no automatic restart or fallback.

## Architecture summary

- **Client**: `CliCommandLine` → `CliL3` plan → `L3TunHost` → real `L3QuicClientSession` + `L3OfferedTunDevice` over `TunDeviceFactory` → `IL3ClientTunPlatform` (`LinuxL3ClientTunPlatform` on Linux, `WindowsL3ClientTunPlatform` on Windows, `MacOsL3ClientTunPlatform` on macOS; unsupported platforms fail closed). The Linux platform wraps the existing `PlatformTunTransactionManager` / `LinuxTunPlatformBackend` / file journal; the Windows platform drives the opened Wintun adapter through its address/route transaction and durable journal; the macOS platform drives the opened utun through its MTU/address/bypass/capture route transaction with a durable journal, rollback and crash recovery, without replacing the default route. DNS and OS proxy remain outside the contract.
- **Server**: `ServerHostCommandLine` → `L3ServerConfiguration` (strict mapping, macOS IPv4-only fail-closed check and shared lease/policy validation) → `L3ServerHost` (cover host + MsQuic QUIC-L3/1 listener via `L3GatewayHost`) → `IL3GatewayBackend` (`L3LinuxGatewayBackend` on Linux, partial IPv4-only `L3MacOsGatewayBackend` on macOS 14+, or injected factory for embedding/tests; the generic host validates the backend lease/policy and rejects mismatches before start).
- **Protocol**: ALPN `ts1-quic-l3/1`, TLS 1.3, TS1Q bearer admission, OFFER/ACCEPT/DECLINE/REJECT lease exchange, RFC 9221 DATAGRAM carrying raw IP with fragmentation/control, leases/expiry, and kernel-handled IPv4/IPv6 forwarding, NAT and ICMP/ICMPv6 errors. No userspace NAT or ICMP generation exists in the host or gateways.

## Evidence and remaining gaps

### Automated tests in this branch

- Local run on 2026-12-30 (Windows x64 Debug, `TSUBASHARP_MSQUIC_INTEGRATION=1` with the staged MsQuic 2.6.5 DLL, after merging main `79bdb9de` and adding the retained-host start contract): the sequential (`-m:1`) full solution recorded **4,064 passed, 12 skipped, 0 failed of 4,076** across 44 assemblies; representative results include Config **328/328**, CLI **134 passed / 0 skipped** (13 `CliL3Tests` + 2 native `CliL3EndToEndTests`), L3.Hosts **95/95**, L3.Quic **46/46**, QuicStreams **102/102**, QuicFec **72/72**, ServerHost **146 passed / 1 skipped** (12/12 native `ServerHostL3Tests`), and Desktop.Tests **84/84**. Full-parallel runs of the same tree hit unrelated load-sensitive flakes (ACME ALPN handshake timeout, DNS-host DoH timeout, diagnostics TLS probe timeout, ServerHost fixed-port bind, and the known `L3QuicSmokeTests` handshake timeout); affected tests passed in targeted/isolated reruns and the sequential full run was green. The 12 skipped tests are platform/environment-gated non-L3 checks; skipped tests are not passes, and this is bounded local evidence, not production qualification.
- `tests/TsubasaSharp.Config.Tests/L3ConfigTests.cs`: strict client/server L3 parse, defaults, round-trip, invalid rules/cross-field conflicts/unknown fields, platform-neutral `tunName`/`pfAnchorName` validation.
- `tests/TsubasaSharp.Cli.Tests/CliL3Tests.cs`: offline `check-config`, opt-in/state-dir/usage/conflict gates, secret and trust-root checks, no socket/TUN in validation.
- `tests/TsubasaSharp.ServerHost.Tests/ServerHostL3Tests.cs`: Linux (dual-stack) and macOS (IPv4-only) gateway option mapping, macOS `includeIpv6` fail-closed rejection, platform/default selection, rejects both factories and cross-platform overrides, generic backend lease/policy mismatch rejection before start (including through the ServerHost factory seam), TLS 1.2 and token-store fail-closed checks, native-gated MsQuic loopback composition, concurrent `StopAsync` waiting for full rollback, and the production `L3TunHost.StartAsync` retained-host path after a partial apply and two failed rollbacks followed by retry through `RetainedHost.StopAsync`.
- `tests/TsubasaSharp.Cli.Tests/CliL3EndToEndTests.cs`: native-gated real CLI/ServerHost composition over loopback MsQuic. It runs actual `ServerHostCommandLine serve --ephemeral-ports-for-testing` and actual `CliCommandLine run --l3 --l3-state-dir --trust-root`, with real config parsing, real token store, real TLS certificate chain, real `L3ServerHost`/`L3TunHost`/`L3QuicClientSession`, and **injected** gateway backend, certificate source, TUN device and client platform. It proves CLI/ServerHost composition, OFFER/MTU/address handling, session fault retention and stop/rollback ordering, plus CLI retry/disposal of a retained host after double rollback failure (`run: cleanup-completed`); it does **not** prove real OS TUN/route/address changes on a client or real kernel NAT/ICMP through this CLI.
- `tests/TsubasaSharp.L3.Hosts.Tests`: cross-platform fake-kernel tests for the Linux/macOS gateway backends and Linux/Windows/macOS client platform validation/recovery paths (including `MacOsL3ClientTunPlatformTests` and `L3TunHostMacOsLifetimeTests`), plus `L3TunHostFailedStartTests` covering the retained-host exception, rollback retry, cleanup/disposal and dispose-failure retry through the production pre-CONFIRM hook with an injected session seam. The native MsQuic tests are skipped unless `TSUBASHARP_MSQUIC_INTEGRATION=1`, the approved MsQuic 2.6.5 DLL path is supplied, and the test project is built with `-p:MsQuicNativeDll=<path>`; skipped native tests are not passes. The privileged `MacOsL3ClientIntegrationTests` run only when `TSUBASA_MACOS_L3_GATE=1` as root on macOS.
- The Linux client E2E/boundary tests use injected TUN/platform doubles where administrator privileges and a real TUN are unavailable on the Windows development workstation. A separate gated real Linux E2E suite (`tests/TsubasaSharp.L3.Hosts.Tests/L3LinuxEndToEndIntegrationTests.cs`, launched by `scripts/v1/l3-linux-e2e-test.sh`) uses the real `L3TunHost` with `/dev/net/tun` and the client route/address platform, the real `L3GatewayHost`/kernel gateway over MsQuic, and real TCP/UDP/ICMP targets in three fresh network namespaces. It has been attempted four times on A1: the first stopped on missing app-local MsQuic test staging (fixed in `579f1a09`); the second reached client TUN configuration and exposed a real Linux TUN IPv6 link-local state bug (fixed in `06ba1418`); the third (`06ba1418`) passed the real traffic assertions but failed at client `StopAsync` rollback because Linux prints host rule selectors without `/32` or `/128`; the fourth and final run at reviewed tip `0b99e044` **PASSED** in one bounded run (2026-12-30, 19:51:16–19:51:47Z; A1 Ubuntu aarch64 kernel 7.0.0-1013-oracle, 4 cores). Both role tests passed: `ClientRole_real_client_tun_quic_gateway_traffic_and_blackhole` (26.73 s) and `GatewayRole_real_gateway_quic_server_and_target_complete_cleanup` (28.93 s). Real traffic covered IPv4/IPv6 ICMP echo including 1400-byte fragmentation, TCP/UDP through kernel NAT44/NAT66 (the target observed NAT peers `203.0.113.1` and `fd00:300::1`), ICMP/ICMPv6 port-unreachable delivery, policy-denied silence, gateway cleanup, client fault blackhole retention, and clean `StopAsync` rollback (client journal `RolledBack`, 265 entries, `needsRecovery=False`; gateway retained no journal). Evidence: `C:\Codes\Tsubasa-Sharp\tmp\l3-e2e-0b99e044-evidence` (`notes.md`, `run-gate.log`, role logs, `target.jsonl`, state archive). The Linux client route adapter treats only a fresh capture table's exact `FIB table does not exist` result as empty; every other route-read error remains fail-closed. Windows and macOS still have no full real `L3TunHost` + QUIC + real OS TUN/gateway/target E2E run: their Wintun/utun backends have only separate real address/route transaction gates, full-tunnel/IPv6 bypass routing on those platforms remains plan/fake-system coverage, the Windows server gateway is not delivered, and the macOS server gateway remains partial IPv4-only. The Linux PASS does not establish cross-platform v1 completion, an OS kill switch, DNS/proxy takeover or signing.

### Kernel-level evidence owned by the gateway backends

See [TsubasaSharp.L3.Hosts README](../../src/TsubasaSharp.L3.Hosts/README.md) for exact commands and the dated results:

- **Linux netns real-kernel gate**: the gateway integration test creates fresh `tsl3gw`/`tsl3peer` namespaces and passed on A1 (Ubuntu aarch64 kernel 7.0.0-1013-oracle, root) on 2026-12-30 against the Linux backend branch slice. It exercises real TUN + nftables + conntrack traffic: IPv4/IPv6 ICMP echo, NAT44/NAT66, ICMP/ICMPv6 port-unreachable delivery, allowlist denial, mandatory special/pool/local drops, per-lease conntrack cleanup, MSS clamp at egress MTUs 1280/1400/1500, clean rollback, and crash recovery. It was not run on this Windows workstation and does not by itself prove the CLI/client host or v1 completion.
- **Linux client full-path E2E gate (PASS at reviewed tip `0b99e044`)**: one bounded A1 run on 2026-12-30 (19:51:16–19:51:47Z; Ubuntu aarch64 kernel 7.0.0-1013-oracle, 4 cores) passed both `L3LinuxEndToEndIntegrationTests` roles: `ClientRole_real_client_tun_quic_gateway_traffic_and_blackhole` (26.73 s) and `GatewayRole_real_gateway_quic_server_and_target_complete_cleanup` (28.93 s). Real client `/dev/net/tun` + Linux client route platform + `L3TunHost`/`L3QuicClientSession` -> QUIC-L3/1 -> `L3QuicServer`/`L3GatewayHost`/`L3LinuxGatewayBackend` -> real TCP/UDP/ICMP target traffic covered IPv4/IPv6 ICMP echo including 1400-byte fragmentation, TCP/UDP through kernel NAT44/NAT66 (target-observed peers `203.0.113.1`/`fd00:300::1`), ICMP/ICMPv6 port-unreachable delivery, denied-target silence, client statistics, gateway cleanup, client fault blackhole retention and clean `StopAsync` rollback (client journal `RolledBack`, 265 entries, `needsRecovery=False`; no gateway journal retained). Prebuild with the exact staged MsQuic path was 0 warnings/0 errors in 31.64 s and the app-local `libmsquic.so.2` hash matched; post-run A1 checks found no owned namespaces/links/tables/rules/routes/processes and baseline sysctls restored. Evidence: `C:\Codes\Tsubasa-Sharp\tmp\l3-e2e-0b99e044-evidence` (`notes.md`, `final-summary.md`, `run-gate.log`, role logs, `target.jsonl`, source/state archives). Windows and macOS full real client-TUN E2E remains unproven; the Windows server gateway is not delivered and the macOS gateway remains partial IPv4-only.
- **macOS gateway (review fixes merged; explicit partial IPv4-only slice, not accepted M2-M)**: the backend branch review fixes (`be3c02a7`, merged here) addressed overlapping lease-pool route detection, PF floating-state egress pinning (if-bound state plus readback), and fail-closed rollback route readback, and explicitly rescoped the backend to IPv4-only. The backend README records guarded `macos-latest` gate run `52708919781` (2026-12-30): 89/89 unit tests and 3/3 real-kernel tests passed for IPv4 NAT44/filter state, kernel ICMPv4 echo/port-unreachable translation, raw TCP SYN translation, egress if-bound state isolation, and cleanup/rollback. The workflow also succeeded on main `650bcc98` in run `52740443989`. **Still unproven/out of scope:** IPv6/NAT66/ICMPv6 (rejected fail-closed), IPv4 Fragmentation Needed / Time Exceeded / IPv6 Packet Too Big translation, TCP MSS clamping, and LaunchDaemon packaging. Linux and partial macOS gates are not by themselves v1 completion; the integrated host tip was independently reviewed and passed at `070340d3` (merged into main `5246d0d1`).
- **macOS client real-utun gate**: CI run `52734662828` (job `163212601790`) passed **157/157** unprivileged `L3.Hosts` tests and **3/3** privileged `MacOsL3ClientIntegrationTests` at reviewed tip `8aceea46` (merged as `d666f6e5`, now part of main `650bcc98`). The gate opened a kernel-assigned utun and proved the production `MacOsL3ClientTunPlatform` address/route transaction with dual-stack non-default capture prefixes, kernel-reported utun readback, existing-route collision fail-closed, partial-apply compensation and journaled rollback. The separate `v1 privacy gate` run `52734662893` succeeded. The same gate passed again on main `650bcc98` in run `52740444092` (job `163232047944`): 157/157 unprivileged tests and all three privileged markers passed; same-SHA `v1 privacy gate` run `52740443994` succeeded. It never installs a default route or a live full-tunnel plan; full-tunnel and IPv6 bypass routing are fake-system/plan coverage only, no live `L3TunHost` + QUIC traffic run is claimed on macOS (the separate Linux full-path E2E gate passed at `0b99e044`; see above), the macOS server gateway remains partial IPv4-only, and the client slice adds no signing or DNS takeover.

### Remaining gaps / blockers (honest list)

- **Client real OS TUN/route backends**: Linux, Windows and macOS client route/address backends are wired. Linux has passed the full real E2E gate at reviewed tip `0b99e044` (real client TUN + QUIC + kernel gateway + target with clean `StopAsync` rollback; see above). The Windows backend has an elevated real-Wintun address/route transaction gate, and the macOS backend has a privileged real-utun address/route transaction gate; Windows and macOS still have no completed live `L3TunHost` + QUIC + real OS TUN traffic run, and their full-tunnel routes and IPv6 bypass routes are plan/fake-system coverage only. The Windows server gateway is not delivered and the macOS gateway remains partial IPv4-only. Real Windows and macOS end-to-end gates are still required before claiming cross-platform full client L3 support.
- **Windows server gateway**: not implemented; Phase 1 is not mergeable for IPv6 and no Windows kernel gateway evidence is claimed.
- **macOS server gateway**: partial IPv4-only slice with review fixes merged; IPv6/NAT66 is rejected fail-closed, real ICMPv6/Packet Too Big/Fragmentation Needed/Time Exceeded and MSS clamping are not proven/implemented, and it is not accepted M2-M. LaunchDaemon packaging is not included.
- **Real client host evidence**: the Linux client-TUN -> QUIC -> kernel gateway -> target E2E gate passed at reviewed tip `0b99e044` (see above), including clean `StopAsync` rollback and post-run host cleanup. Windows and macOS still have no live `L3TunHost` + QUIC + production TUN/route traffic run; their backends have real Wintun/utun address/route transaction gates, while the Linux unit/boundary tests use injected TUN/platform doubles + loopback MsQuic. Privilege/admin requirements (root/CAP_NET_ADMIN on Linux, root for the macOS client utun and LaunchDaemon for the macOS gateway, elevated Windows for Wintun/routes) are not automated in general CI; the Linux PASS used a dedicated A1 host and disposable namespaces. No OS-level kill switch is implemented on any platform, and the macOS client slice adds no signing, installer, or service manager.
- **DNS/proxy**: the L3 host deliberately does not manage DNS or OS proxy settings; full-mode DNS packets are captured as normal IP traffic but there is no DNS proxy/DoH integration, and split-mode capture excludes DNS unless its destinations are listed. There is no catch-all fallback to the legacy proxy path.
- **Other unlocked items**: no OS-level kill switch (D1 open), no Desktop UI wiring for `l3`, no signing/LaunchDaemon packaging or installer/service manager, no production/performance/anti-detection qualification. macOS kernel-window recovery guidance in the gateway README applies.

## Related documentation

- [TsubasaSharp.L3.Hosts README](../../src/TsubasaSharp.L3.Hosts/README.md) — gateway backends, real-kernel gates and exact limitations.
- [TsubasaSharp.Cli README](../../src/TsubasaSharp.Cli/README.md) — CLI entry points and existing proxy carriers.
- [TsubasaSharp.ServerHost README](../../src/TsubasaSharp.ServerHost/README.md) — server host and listener composition.
- [Windows TUN opt-in](windows-tun.md) — the separate legacy IPv4 TCP TUN path.
- [Status and limits](status.md) · [Module map](modules.md) · [Development and testing](development.md)
