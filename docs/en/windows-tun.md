# Windows TUN host slice (explicit opt-in)

**English** | [简体中文](../zh-CN/windows-tun.md) · [Documentation index](index.md)

> [!IMPORTANT]
> This is a foreground, opt-in development slice, not a Windows service, installer, VPN client or complete host. All automated TUN tests use injected platform, device and TCP-flow doubles. No live Wintun adapter, elevated Windows route mutation, system TUN capture or real remote-node run is claimed.

## What is wired

`TsubasaSharp.Tun.Host` composes the existing Wintun device wrapper (`TsubasaSharp.Tun`), the bounded IPv4 NetTCPIP route transaction backend (`TsubasaSharp.Tun.Windows`), split-TUN capture/protection planning and journal state machine (`TsubasaSharp.SplitTun`), the real `Client.Net.TunPipeline`, the real `TcpStack.VpnHoodTcpTerminator`, and an injected TCP-flow opener. The CLI supplies one opener: `ClientHost.DispatchTunTcpAsync`.

```text
IPv4 TCP packet in Wintun
  → TunPipeline (IPv4 only; checksums checked; fragments/IPv6/protected destinations dropped)
  → VpnHoodTcpTerminator (bounded TCP state machine)
  → WindowsTunHostOptions.OpenTcpFlow
  → CLI: ClientHost.DispatchTunTcpAsync(source, destination)
  → existing policy evaluation + fresh exit health + selected connected direct exit
  → QUIC-STREAM/1 (QuicStreamExitSession)
```

- The TUN path does not add a carrier or a second policy engine. Each accepted TCP flow uses the same `ClientHost` dispatch seam as TCP entry flows, including fail-closed policy and no direct fallback.
- `QuicStreamExitSession` reports its actual connected relay endpoint through `IClientHostDirectExitEndpoint`. The CLI collects only currently connected exits with `ClientHost.GetConnectedDirectExitEndPoints()` and protects those relay addresses. If no connected relay address exists, it refuses to start the TUN host (`cli.tun_relay_unavailable`).
- `WindowsTunPlatformBackend.ReadLocalInterfacesAsync` adds active-store IPv4 addresses to the local-interface protection input. The host also protects the tunnel address as a `/32`.

## Prerequisites and opt-in usage

1. Run on Windows with the official Wintun 0.14.1 `wintun.dll` for the process architecture next to the executable, or pass its absolute path with `--tun-wintun-dll <file>`. The repository does not install a driver.
2. Supply an existing valid client configuration (QUIC-STREAM/1 endpoint, token reference, trust root for `run`) with a `tun` section, for example:

   ```json
   "tun": {
     "mode": "split",
     "includeIpv6": false,
     "routes": ["203.0.113.0/24"]
   }
   ```

   `split` requires at least one IPv4 CIDR route; `full` is mapped to the explicit IPv4 capture `0.0.0.0/0`. In this slice `includeIpv6` must be `false`. The configuration schema limits split routes to 128 entries.
3. Choose an absolute, non-root state directory for the exclusive host lock and durable route-transaction journals. The host creates it if needed and rejects a filesystem root, a file, or a reparse-point journal directory.
4. Run from an elevated terminal when creating the adapter or changing adapter/route state; the CLI does not self-elevate or request UAC. Creating a Wintun adapter requires elevation, and the route backend uses the Windows NetTCPIP cmdlets through the existing absolute PowerShell runner.

```powershell
tsubasa run --config client.json --trust-root ./pki/ca.pem `
  --tun-adapter ts-tun0 --tun-state-dir C:\ProgramData\Tsubasa\tun `
  --tun-create --tun-wintun-dll C:\path\to\wintun.dll
```

Omit `--tun-create` to open an existing Wintun adapter with that name. `--tun-adapter` and `--tun-state-dir` must be supplied together and are accepted only by `run`; duplicates or unpaired options are usage errors (exit 2). A plain `run` and `check-config` still reject a configuration containing `tun` (the default client path is unchanged).

On success the CLI prints the existing listening/carrier lines plus `tun: starting ...`, `tun: ready adapter=... mtu=... capture-routes=... bypass-routes=...` and `tun-data-path: IPv4 TCP only; UDP and DNS rejected; IPv6 not captured`. It is a foreground process; stop it with Ctrl+C.

## Capture, protection and exclusions

- The host builds a `ProtectionPolicy` from the actual connected relay addresses, explicit/injected local interfaces, the Windows backend snapshot, the tunnel `/32`, and an empty-by-default platform-reserved list. Private ranges (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `100.64.0.0/10`) are bypassed by default and become private opt-ins only where an explicit capture route covers them. `full` maps to `0.0.0.0/0`, so it explicitly opts in all four private ranges and captures non-protected private IPv4 as well as public IPv4, while relay endpoints, local host addresses/broadcasts, the tunnel `/32`, platform-reserved prefixes and other mandatory protections stay bypassed.
- Local host addresses and their subnet broadcasts, relay endpoints, loopback, link-local, multicast, broadcast and configured platform-reserved prefixes are never captured. Capture routes are fragmented around protected prefixes; bypass routes are emitted for protected/private/out-of-scope destinations. If nothing effective remains after protection, startup is refused (`tun.no_effective_capture`).
- `TunPipeline` runs with IPv6 disabled, DNS interception disabled and protected destinations disabled. IPv4 packets only are accepted; UDP (including UDP/53), ICMP, fragments, unsupported protocols and pipeline-protected destinations are dropped and counted without a reply. Every UDP decision on the TUN data path is a fail-closed reject (`tun.udp_no_transport`). The TUN data path is UDP-fail-closed independently of the CLI's separate loopback entry: with merged main's opt-in `quicStream.enableDatagrams: true` and server `quicStream.udpExit.allow` negotiated, the loopback entry can still opt in to the QUIC-STREAM/1 UDP DATAGRAM exit during the same run. TUN packets are never forwarded over UDP DATAGRAM.
- No domain-name resolution, Fake-IP, local DNS listener, LAN sharing, UDP transport, firewall/WFP rules or system-proxy management is provided on this path. Combining TUN with custom DNS, `systemProxy.enabled`, or `--rule-set-store` is rejected before any host starts (`cli.tun_dns_unsupported`, `cli.tun_system_proxy_unsupported`, `cli.tun_rule_set_unsupported`).
- The path is numeric IPv4 TCP only: destinations must be numeric addresses already covered by policy; a domain has no resolver on this path and fails closed.

## Lifecycle, journal and cleanup

1. `WindowsTunHost.StartAsync` validates options (including `TcpOptions` limits) before opening anything, opens or creates Wintun, recovers stale transactions, builds the split-TUN platform plan, prepares and applies the journaled adapter/route transaction, then starts the pipeline and TCP terminator.
2. Recovery runs while the adapter exists from the durable `ITunJournalInventory` in its newest-first order. Journals are scoped to the current adapter alias when the backend supplies ownership (the built-in Windows backend does via `ITunJournalAdapterScope`); journals for another adapter with the same platform id are left untouched. Incomplete journals are restored and leftover `Applied` journals for that adapter are rolled back newest-first; `Prepared` journals, which never wrote backend state, are marked rolled back. An unresolved recovery fails startup (`tun.recovery_failed`) and retains the journal.
3. The file store keeps `<state-dir>/tun-host.lock` exclusively (`FileShare.None`) for the host lifetime, so a second host on the same state directory fails with `tun.state_locked`. Journals live under `journals/` with canonical SHA-256(transaction id) file names, validated content, bounded size (8 MiB), write-through temporary files and atomic replacement. `LoadAllAsync` rejects a file whose name is not the canonical transaction hash; malformed, oversized, non-canonical or duplicate-key journals fail closed (`tun.journal_corrupt`).
4. On normal stop, run cancellation/Ctrl+C, or an unexpected pipeline exit, the host stops the pipeline, disposes the TCP terminator, rolls the route transaction back while the adapter is still open, then disposes the pipeline/device. A clean Ctrl+C run exits 0 with no stderr; an unexpected pipeline exit reports an error and exits nonzero. A pipeline fault already captured by `RunAsync` is reported as `tun.pipeline_failed` without being mislabeled as a rollback failure when route rollback still succeeds.
5. Start failures clean up acquired resources and roll back applied routes before returning a typed `WindowsTunHostException`; the CLI maps codes to `cli.tun_*` errors and exits nonzero. If rollback fails, the host becomes `Faulted`, retains the durable journal for the next explicit run to recover, and reports `tun.rollback_failed` / `cli.tun_rollback_failed`. This includes a failure inside `ApplyAsync`'s own compensation: the host reloads the persisted `RollbackFailed` journal, records its transaction id, retries rollback during startup cleanup, and if it still fails reports `tun.rollback_failed` with `LastCleanupErrorCode=tun.rollback_failed` while retaining the journal for the next explicit run. There is no service, watchdog, crash auto-restore or background daemon: if the process is killed, routes remain until a later opt-in run with the same state directory recovers the journal while the adapter exists.

## Bounds and backpressure

- `TunPipeline` owns one read buffer (maximum IP packet length), processes one packet at a time, and serializes device writes. It does not queue unbounded packets.
- `VpnHoodTcpTerminatorOptions` defaults apply: at most 256 concurrent flows, a bounded emitted-packet queue of 512 packets / 2 MiB, 16 KiB relay buffers per direction, and a 30 s handler timeout. `WindowsTunHostOptions.TcpOptions` can override these with validated bounds; overflow and failure counters are exposed in `WindowsTunHostStatus.Tcp`.
- The TCP terminator's emit queue is a bounded drop-on-overflow queue: enqueue uses non-blocking `TryWrite` after checking the 512-packet / 2 MiB limits, and when full the new emitted packet is dropped and counted (the channel's `FullMode.Wait` is not used for writes). `WindowsTunHostStatus.Tcp` exposes drop/overflow/failure counters; host status also exposes pipeline drop/packet counters.
- `ClientHostOptions.MaxConnections` and `MaxConnectionsPerSource` govern the loopback entry listener only; TUN dispatch calls `ClientHost.DispatchTunTcpAsync` directly and does not inherit those entry limits. TUN concurrency is bounded by `VpnHoodTcpTerminatorOptions.MaxConcurrentConnections` (default 256) plus the terminator queue/relay bounds above.

## Evidence and exact gaps

- Focused host tests use an injected route backend, fake Wintun device and fake TCP flow opener with the real host, policy planner, journal state machine, `TunPipeline` and `VpnHoodTcpTerminator`. They cover capture/bypass planning (including full capture opting in non-protected private ranges while keeping mandatory protections bypassed), apply-failure rollback, apply-plus-internal-rollback failure retaining a `RollbackFailed` journal with all 12 already-mutated entries intact and reporting `tun.rollback_failed`/`LastCleanupErrorCode` plus transaction id, next-start recovery of that journal, rollback-failure retention on stop, newest-first adapter-scoped recovery leaving another adapter's journal untouched, invalid `TcpOptions` rejection before device/route access, startup recovery of a stale applied transaction, normal cancellation rollback, real TCP handshake/data relay through the terminator, and UDP/protected-destination drops.
- File-journal tests cover durable round-trip/reopen, exclusive lock, corrupt-content rejection, canonical filename validation and invalid names/directories. CLI tests cover option parsing/help, plain-run rejection, configuration gates, `cli.tun_route_apply_failed` and `cli.tun_rollback_failed` failure mappings, and an end-to-end fake-runtime wiring test with a real `ClientHost`, real `WindowsTunHost`, durable journal and cleanup of routes, device, journal and listener port. ClientHost tests cover numeric IPv4 TCP dispatch and connected-endpoint reporting.
- Not demonstrated: any live Wintun session, real Windows adapter/route/MTU/address mutation, driver installation or elevation flow, live system TUN capture, a real remote QUIC-STREAM/1 connection over TUN, throughput/performance, IPv6 capture, UDP/DNS/Fake-IP support, Desktop/ServerHost TUN UI or integration, a Windows service, installer, packaging, or automatic crash recovery. The Windows route backend itself remains fake-runner tested plus a read-only snapshot probe.
- Remaining product work includes live elevated validation on Windows, DNS/Fake-IP and UDP transport for TUN, Desktop integration, service/packaging/installer, and production hardening. This slice does not change the default TCP entry path.

## Related documentation

- [Architecture](architecture.md) — components and flow
- [Module reference](modules.md) — `TsubasaSharp.Tun.Host` and its dependencies
- [Project status](status.md) — capability matrix and verified evidence
- [Security model](security.md) — trust boundaries and mutation opt-in
- [Development and testing](development.md) — build and test workflow
- [Documentation index](index.md) · [README](../../README.md)

---

**English** | [简体中文](../zh-CN/windows-tun.md)
