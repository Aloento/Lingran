# TsubasaSharp.Tun.Host

**Explicit-opt-in Windows TUN host slice.**

`TsubasaSharp.Tun.Host` composes the existing Wintun device (`TsubasaSharp.Tun`), the bounded IPv4
NetTCPIP route backend (`TsubasaSharp.Tun.Windows`), split-TUN capture/protection planning
(`TsubasaSharp.SplitTun`), the real `TunPipeline` (`TsubasaSharp.Client.Net`), the real
`VpnHoodTcpTerminator` (`TsubasaSharp.TcpStack`), and an injected TCP-flow opener. It is a library plus
foreground host, not a service, daemon, installer or DNS/UDP proxy.

## Public surface

- `WindowsTunHostOptions`: adapter name/MTU/mode/Wintun DLL path, tunnel IPv4 address, explicit capture
  configuration, actual relay endpoints for protection, optional local interfaces/platform-reserved
  prefixes, injectable backend/device/journal store/flow opener, and optional TCP terminator limits.
- `WindowsTunHost`: `StartAsync`, `RunAsync`, `StopAsync`, `DisposeAsync`, and point-in-time `Status`
  (state, interface, transaction id, capture/bypass prefixes, pipeline/TCP counters, last cleanup error).
- `FilePlatformJournalStore`: exclusive state-directory lock, validated durable transaction journals with
  atomic replacement, corrupt-content rejection, incomplete-journal loading and `LoadAllAsync` inventory.
- `WindowsTunHostException`: typed error `Code` values prefixed `tun.`; the CLI maps them to `cli.tun_*`.

## Behaviour

- Only IPv4 TCP is served. UDP (including port 53), ICMP, fragments, IPv6 and pipeline-protected
  destinations are dropped; UDP decisions always reject. Domain names are not resolved on this path.
- Split and full IPv4 plans preserve mandatory protections: relay endpoints, local host addresses and
  subnet broadcasts, loopback, link-local, multicast, broadcast, platform-reserved prefixes, and private
  defaults unless explicitly captured as private opt-ins. `full` (`0.0.0.0/0`) explicitly opts in all
  private ranges, so it captures non-protected private IPv4 as well as public IPv4; mandatory
  protections stay bypassed and effective capture is fragmented around them.
- Every accepted TCP flow calls `OpenTcpFlow(source, destination, cancellationToken)`. The CLI passes
  `ClientHost.DispatchTunTcpAsync`, reusing the existing policy, fresh exit health and single
  QUIC-STREAM/1 direct-exit selection with no direct fallback.
- Normal stop/cancellation rolls applied routes back while the adapter is open, then disposes the TCP
  terminator, pipeline and device. Startup failure cleans up and rolls back. Rollback failure keeps the
  durable journal, marks the host `Faulted`, and surfaces an error for a later explicit run to recover.
- `TunPipeline` processes one packet at a time with a bounded buffer; `VpnHoodTcpTerminatorOptions`
  defaults bound concurrent flows and emitted packets/bytes. Emit overflows are dropped and counted
  (non-blocking `TryWrite`, not wait-based backpressure). `ClientHostOptions` entry connection limits do
  not apply to TUN dispatch; TUN concurrency is bounded by the terminator's `MaxConcurrentConnections`.
- Apply-time rollback failures retain the `RollbackFailed` journal and transaction id, are retried during
  startup cleanup, and surface `tun.rollback_failed` / `LastCleanupErrorCode=tun.rollback_failed` if still
  unresolved. Recovery uses the durable inventory newest-first and is scoped to the current adapter alias
  when the backend implements `ITunJournalAdapterScope`; noncanonical journal filenames fail closed.
- The TUN data path is UDP-fail-closed; the CLI's separate loopback entry may still opt in to the merged
  QUIC-STREAM/1 UDP DATAGRAM exit when configured, but TUN packets are never forwarded over UDP DATAGRAM.

## Evidence and limits

Tests inject the route backend, Wintun device and TCP flow opener; they exercise the real host, plan,
journal, pipeline and terminator. Some tests compose a real `ClientHost` with injected direct exits.
**No live Wintun adapter, elevated Windows route mutation, system TUN capture, driver install or real
remote-node TUN run is verified.** The Windows route backend itself remains fake-runner tested plus a
read-only snapshot probe. No Windows service, installer/package, Desktop/ServerHost TUN integration,
DNS/Fake-IP over TUN, UDP transport or automatic crash recovery is provided.

See [the Windows TUN host slice documentation](../../docs/en/windows-tun.md) for opt-in usage, config,
protection rules, lifecycle, bounds, tests and gaps.
