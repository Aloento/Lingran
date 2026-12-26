# TsubasaSharp.RelayRuntime

`TsubasaSharp.RelayRuntime` is the reusable latest-relay path runtime slice. It composes the existing `TsubasaSharp.RelayPaths` wire/control/security/carry models with `TsubasaSharp.UpstreamStreams.StreamConnection`, while leaving sockets, clocks, key agreement, discovery I/O and host lifecycle to the caller. It is new code with no dependency on the older `SessionMobility`, `MultipathSession`, `RelayLiveCarrier` or private capability implementations.

The behavioural reference is the pinned upstream `tsubasa` tree at `0fcb1e03`; this is an independently written C# implementation, not a copy of the PolyForm Noncommercial upstream. It targets the repository's `net11.0` nullable/warnings-as-errors build and has AOT/trim analyzers enabled.

## Project layout

| File | Responsibility |
| --- | --- |
| `RelayRuntimeOptions.cs` | Session identity, client/relay/server role, clock-independent policy, header/frame capabilities and liveness intervals. |
| `RelayDatagramTransport.cs` | `IRelayDatagramTransport.Send(RelayDatagram)`, delegate adapter and `RelayDatagram(Path, Local, Destination, SourceSocket, Wire)`. |
| `RelayOuterFrameCodec.cs` | Type-0 body, full `0x0F` STREAM body and Cap312 short `0x13` STREAM body, WantReport bit. |
| `RelayRuntimeEvents.cs` | Typed peer-declaration events and dead/revived path events. |
| `RelayRuntimeResults.cs` | `RelayReceiveResult`, `RelayTickResult`, `RelayReceiveError`, `RelayPathRuntimeSnapshot`. |
| `RelayPathSession.cs` | The link/path controller: keys/phases, replay admission, routes, roaming, declarations, reports, hops, probes, dead paths, sending and snapshots. |
| `StreamRelayBridge.cs` | Adapter between one `StreamConnection` and one `RelayPathSession`. |
| `PlaceProof.cs` | Creation and authentication of a latest Place/KeepaliveMoved old-session proof. |
| `tests/TsubasaSharp.RelayRuntime.Tests` | Deterministic FIFO network, crypto/runtime/liveness tests and end-to-end stream bridge tests. |

## Public API and integration hooks

All types are in `TsubasaSharp.RelayRuntime`. State is deliberately single-threaded: one owner serializes calls on a `RelayPathSession` and its bridge. Times are caller-supplied monotonic `TimeSpan` values; the library never reads a wall clock.

### Options, transport and identity

`RelayRuntimeOptions` is required for construction and must have a non-zero `SessionId`. `Role` selects `Client` (default), `Relay` or `Server`. Key options:

* `HandshakeRtt` (default 50 ms) supplies declaration retry backoff until an ack round is measured; `MaxDatagramBytes` (1200, valid 64..65535 for a session); `ShortHeaders` (false) selects the authenticated 8-byte data header instead of the 12-byte header at construction; `ShortHeaders`, path/packet counters and replay state are held by `Cipher`.
* `PathDeadAfter` (6 s), `ProbeEvery` (1 s), `ProbeIdlePaths` (true) control liveness. `ReportInterval` (null) sets periodic reports through `Controller.WantReports`/the Every declaration when supplied. `AnswerWantReport` (true) replies inline to an authenticated WantReport flag.
* `ActivePathLimit` (0 = fall back to peer Carry limit) is copied into `RelayPathSession.ActivePathLimit` (mutable, 0..63). `LearnRemoteRoutes` defaults true for Relay/Server and false for Client. `StreamToken` (0) and `UseShortStreamFrames` (false) configure STREAM body selection. When bridge stream options are not supplied, `UseShortStreamFrames` also sets the inner `Reads312`/`Reads310` stream options; a caller with different negotiated stream capabilities should pass explicit `StreamConnectionOptions`.

Implement `IRelayDatagramTransport.Send(RelayDatagram)` as a **non-reentrant queue/send**: do not call `Receive` synchronously from `Send`. A datagram names the path, bound local endpoint, destination endpoint, deduced source socket index and complete sealed wire bytes. `RelayDatagramTransport` is a delegate adapter for tests or hosts. The host owns sockets, NAT traversal, endpoint binding and clock scheduling, and passes every inbound datagram to `Receive`.

### `RelayPathSession`

Construct with `(RelayRuntimeOptions options, IRelayDatagramTransport transport)`. Public composed models are `Cipher`, `Controller`, `Paths`, `PortDirectory`, `HopChain` and `Carry`; `Options`, `SessionId`, `IsDisposed` are read-only state.

1. **Keys and paths.** `InstallKeys(phase, sendKey, receiveKey)` installs 32-byte AES-256-GCM keys for phase 0 or 1; `SendPhase` switches the installed phase. Keys/counters are never derived or reset here. `ConfigurePath(path, local, remote, now, socket = 0)` sets/revives a route; `RemovePath(path)` removes a route until a later authenticated packet learns one. Path ids are 0..15. `SourceSocket` is the fallback socket index when `PortDirectory` has no binding for the destination.
2. **Receive.** `Receive(wire, remote, local, now, sourceSocket = 0)` returns `RelayReceiveResult`. Open order is header/session/path/phase/key checks, counter reconstruction, AES-GCM authentication, then replay admission. Only after admission does it split flags/fields, update `RelayPathTable.ObserveAuthenticated`, authenticate/learn the remote endpoint when permitted and newer, update port bindings, record ledger arrivals/report policy, process fields, dispatch semantic events and extract a STREAM body if the frame carries one. A malformed plaintext frame is rejected after consuming its valid authenticated counter; failed AEAD, duplicate or too-old packets never move an endpoint, emit control events, revive a path or update arrival/report counters.
3. **Declarations.** `DeclareCarry(pathLimit, now, alone, few)`, `DeclareCarry(RelayCarryDeclaration, now)`, `DeclarePorts(ports, now)`, `DeclareAddresses(addresses, now)` (both IPv4 and IPv6 declarations), `DeclarePlace(proof, now)` and `DeclareEvery(microseconds, now)` feed the existing declaration version/retry/Seen machinery. `WantReports(interval, now)` and `AskHops(now)` expose report policy and hop questions. `SetOwnHop(HopStatus?)` configures the local hop-zero status; `SetHopsProvider(Func<IReadOnlyList<HopStatus>>?)` replaces the reply provider (null restores cached `HopChain.Snapshot(own)`). The controller truncates provider replies to 19 entries.
4. **Semantic results.** `result.ControlEvents` contains `PeerDeclarationEvent`, `HopsReportedEvent` and `PathReportReceivedEvent`. `result.Events` contains typed `PeerCarryEvent`, `PeerPortsEvent`, `PeerAddressesEvent`, `PeerPlaceEvent`, `PeerEveryEvent` or opaque `PeerOtherDeclarationEvent` (Fec/Shape), plus `RelayDeadPathEvent`/`RelayRevivedPathEvent` from `Tick`/processing. Session properties `PeerCarry`, `PeerPorts`, `PeerAddresses` and `PeerReportIntervalMicroseconds` hold the latest interpreted declarations. A fresh `Place` proof is surfaced, not automatically applied.
5. **Tick and sending.** `Tick(now)` marks used, configured paths dead after `PathDeadAfter` without authenticated progress/report, emits pending reports/control, and sends probe frames (WantReport) to dead paths every `ProbeEvery` and, when enabled, to idle live paths. It returns path events and `DatagramsSent`. `SendStreamPacket(inner, now, path?, token?)` wraps an inner `StreamConnection` packet in a full/short STREAM body and seals it on the selected or explicit path; `SendShortStreamPacket(inner, byte token, now, path?)` forces the short body. Both return false when no live route/path exists or datagram budget cannot fit fields for required control. `SelectPath()` is the public selection hook (advanced policy can use it or pass explicit paths). `Snapshot(path)` and `Snapshots()` expose routes, source socket, liveness, last authentication/transmission/report times, movement, sent packet/byte totals, latest `PathReport` and the underlying `RelayPaths` receive-ledger snapshot.
6. **Liveness and lapsed paths.** A valid authenticated packet on a dead path revives it; a valid peer PathReport for that path also revives it and updates `LastPeerReportAt`. Dead paths are excluded from normal `SelectPath` and ordinary sends; probes are still allowed. `ConfigurePath` clears dead state for an explicitly reconfigured route. Route movement is only from a newer full authenticated counter for that path (`New`/`Near`/`Far`); an older authenticated, out-of-window-admitted packet never rolls back the learnt route.
7. **Dispose.** `Dispose()` is idempotent, disposes cipher key objects and closes the session's `CarryPort`. The transport belongs to the host. Public send/control mutators reject use after disposal. `StreamRelayBridge` disposal closes only its inner `StreamConnection`.

### Field and report semantics

`RelayFieldController` performs latest wire control logic: report owed from an authenticated WantReport flag or periodic policy (Every, `WorthTelling` thresholds and `ReportEvery`), 37-byte PathReport values from receiver totals, Seen declaration acks with signed 16-bit wrapping versions and retries, WantHops/Hops ask/reply state, and fitting fields into the room behind a frame in latest order. `RecordArrival` counts every admitted arrival (including overtaken ones and control frames) and reports carry the highest numeric counter and bytes held since that arrival. `PeerCarry`, `PeerPorts` and `PeerAddresses` are declarations only; route/socket/carried-session policy remains with the caller.

`RelayHopChain` caches relay-relative statuses shifted by one and renders own hop zero followed by ascending cached segments. The runtime does not build a relay's downstream hop picture automatically; a relay host installs `SetHopsProvider`, for example from its downstream link statuses.

### Multipath policy in this slice

`EffectivePathLimit` is local `ActivePathLimit` when non-zero, otherwise peer Carry's path limit (zero means no limit). `SelectPath` filters dead/unrouted paths, assigns known-delivery loss as

```
loss = clamp(1 - min(peerReport.Packets, SentPackets) / SentPackets, 0, 1)
```

with unknown-loss paths ranked after reported paths, keeps the best `EffectivePathLimit` candidates (stable by path id on ties), and round-robins within them. `SentPackets`/`SentBytes` count sent non-type-0 frames on the path; peer report packet counts include control arrivals and retransmission/stream-layer sends, so this is a deliberately simple transport-level delivery indicator, not the upstream congestion/path estimator. `Carry`/`Ports`/`Addresses` do not change local `ActivePathLimit` automatically.

### `StreamRelayBridge`

`new StreamRelayBridge(RelayPathSession paths, StreamConnectionOptions? streamOptions = null, Func<TimeSpan>? clock = null)` creates the existing upstream `StreamConnection` with a send callback that calls `paths.SendStreamPacket`. The bridge exposes `Paths`, `Connection`, `MaxStreamPacketBytes`, `Open`, `AcceptAsync`, `Receive`, `Tick` and `Dispose`.

* `MaxStreamPacketBytes = MaxDatagramBytes - Cipher.HeaderLength - 16 - 7` (1465 with the default 1500-byte test option and long header). With default stream options the bridge chooses `min(StreamProtocol.DefaultMaxPacketSize, MaxStreamPacketBytes)` and rejects a datagram budget below the stream layer's 128-byte minimum. Explicit `StreamConnectionOptions` must have matching `IsClient` and a `MaxPacketSize` no larger than `MaxStreamPacketBytes`.
* On `Receive`, the bridge first calls `paths.Receive`; only an accepted `StreamPayload` is passed to `Connection.ReceivePacket`. The caller must not also feed the same datagram to the session. Route the host's datagrams through the bridge while it owns the session's input, or use the session directly and feed `StreamPayload` to your own `StreamConnection` dispatch.
* `Tick(now)` updates the bridge's time, ticks the inner connection (retransmission/congestion work), then ticks path liveness/control at the same time. If a custom clock is supplied with default stream options, `StreamConnectionOptions.NowMilliseconds` is derived from it, keeping stream retransmission timers aligned with `Tick(now)`. If stream options are explicit, set `NowMilliseconds` yourself consistently.
* `Open`, `AcceptAsync` and the returned `StreamChannel` are the existing `StreamConnection` API. Stream bytes are the inner stream layer; relay adds only its latest STREAM body, fields, encryption and path selection. There is one relay STREAM token per bridge. If no live path is available, the bridge's inner send callback throws `InvalidOperationException`; the host should avoid driving new sends while disconnected, and can restore a route with `ConfigurePath` or by receiving an authenticated probe.
* `Dispose()` closes the inner connection. The bridge does not dispose its `RelayPathSession` or transport.

### `PlaceProof`

`PlaceProof.Create(oldSession, oldPath, newSessionId)` returns a complete old-session sealed datagram whose body is the six-byte moved keepalive naming `newSessionId`. `PlaceProof.TryVerify(oldSession, proof, newSessionId, out oldSessionId)` authenticates it using the old cipher's receive key, consumes its old counter on success, compares the named session, and returns the old id only after all checks pass. As with latest wire crypto, the sender's old send key must be the verifier's old receive key (normally different cipher objects for the two directions). Verification is only a proof primitive: the caller must look up the old session, check same-client/peer/age rules, perform a one-time replacement and execute socket/state adoption.

## Minimal host wiring

```csharp
// Host supplies ids, key derivation, endpoints and a non-reentrant transport.
var session = new RelayPathSession(options, transport);
session.InstallKeys(0, sendKey, receiveKey);
session.ConfigurePath(0, localEndpoint, remoteEndpoint, now);
// On each inbound datagram:
RelayReceiveResult received = session.Receive(wire, remote, local, now, sourceSocket);
// Inspect received.Events / ControlEvents; stash StreamPayload or feed a StreamRelayBridge.
session.Tick(now); // call on the host's timer with the same monotonic clock
// Outbound: session.SendStreamPacket(innerPacket, now) or bridge.Connection writes.
```

For stream transport, create one `StreamRelayBridge` per session, deliver inbound datagrams to `bridge.Receive`, and call `bridge.Tick` on the timer. Use `pair.Network.Pump` only in tests; production transports own their receive loop and queue reentrancy.

## Tests and verification

```powershell
$dotnet = Join-Path $HOME '.dotnet/dotnet.exe' # or any .NET 11 SDK
& $dotnet test tests/TsubasaSharp.RelayRuntime.Tests/TsubasaSharp.RelayRuntime.Tests.csproj -c Release --nologo
& $dotnet build TsubasaSharp.slnx -c Release --nologo
```

The 17 Release test cases cover exact STREAM full/short bodies and malformed bodies, a deterministic in-process datagram network, authenticated endpoint learning and newer/older/forged/replay route behavior, dead-path probing/revival, periodic Every/report triggering, all declaration families with Seen acks, hop ask/reply chain replacement and a pure three-link middle whose downstream reply carries its own upstream segment plus the next hop's picture, carry and active path limit selection, Place proof creation+authentication/replay/heir mismatch/forgery, short data headers, options/lifecycle guards, an inner `StreamConnection` open/accept/bidirectional FIN exchange, large payload segmentation/reassembly, deterministic loss recovery through `Tick` with both explicit and default bridge clocks, Cap312 compact inner packets through short relay STREAM bodies, and bridge validation. The existing `TsubasaSharp.RelayPaths.Tests` suite remains the detailed wire/replay/control unit coverage (78 cases, including opaque classed carry forwarding through a middle hop) and `TsubasaSharp.UpstreamStreams.Tests` covers the reused stream layer.

## Deliberately not implemented (honest gaps)

This is a tested runtime slice, not full latest upstream parity or a working relay replacement. Hosts must still supply the following or keep using the existing runtime until separately implemented:

* **Network I/O and relay operation.** No sockets, UDP/TCP or fake-TCP framing, listeners, port-range socket pool, relay forwarding loop between links, NAT/tun/VPN integration, stream mux over multiple tokens, retransmission at the relay path level, path failover socket rebinding, timers, CLI flags or edits to `RelayStreamClient`/the existing runtime. The transport seam is the whole integration boundary. A `Relay` role currently differs only in default route learning; it does not forward packets, answer hop queries automatically or terminate carried child sessions.
* **Handshake and key lifecycle.** No KEM/PSK handshake, key derivation/confirmation, session id allocation, phase transition scheduling, key erase/ratchet, nonce persistence, handshake replay protection or reconnect logic. `InstallKeys` phases are caller-managed and do not reset counters/windows. Short-header/STREAM capability negotiation is policy input, not negotiated here.
* **One bridge/one token.** The bridge cannot demultiplex several STREAM tokens or several `StreamConnection`s on one relay session. Use `RelayPathSession.Receive` directly with your own token table if multiple connections are required; no token dispatch manager is provided. The bridge throws rather than silently dropping when no live path can send.
* **Full discovery/exploration.** The runtime exposes `RelayPaths`' `RelayPortDirectory`, `RelayPortRange`, `RelayExplorationPlan.Places` and `CarryPort`, but does not own sockets or run the upstream live explorer: no random place exploration, trial/draw pacing, dead-place avoidance, flow birth/death detection, adoption of in-use flows, primary redial, busy/answer timing, dialers, server port-range binding, path memory/carry between sessions, or automatic port/address declaration policy. Paths must be configured/learned and ports/addresses declared by the host.
* **Adaptive pathSet, congestion control and shaping.** `SelectPath` is the simple delivery-loss/round-robin heuristic described above. It is not the upstream pathSet, per-path RTT/loss estimator, congestion controller, pacing, path length estimator, rate inheritance, FEC/repair scheduler, stream-layer size shaping or reorder/heuristic engine. `Fec` and `Shape` declarations are preserved as `PeerOtherDeclarationEvent` payloads but not applied. The inner `StreamConnection` keeps its own stream-layer congestion/recovery and is not told about per-relay-path state.
* **Control completeness.** `RelayPaths` implements the latest field codec/controller state machine; this runtime wires report, Seen, declaration, hop and keepalive control into send/receive/Tick. It does not implement every upstream high-level trigger for generating control fields (for example path-memory-driven policy, culminating path accounting, per-flow greeting scheduling, ack/loss feedback from inner streams into a relay estimator, or automatic path-report requests during busy transfer). `HopsFrom` is host-supplied. `PeerPorts`/`PeerAddresses` are latest values only; address replacement/port-set use is host policy.
* **Place and session replacement.** `PlaceProof` authenticates a proof naming the heir. Missing are the server session table lookup by claimed id, same-client/peer/born checks, one-time heir claim/race prevention, oust detection, adoption of the old upstream socket and inner routes, FEC/rate state inheritance, replacement grace/teardown, and generation of Place from an old session in the runtime. Do not treat a received `PeerPlaceEvent` as an applied replacement.
* **Authenticated endpoint roaming side effects.** A newer authenticated packet can update the in-memory route/socket metadata (`Remote`, `LastMovement`, `PortDirectory`); the library cannot move host sockets, NAT mappings or external connection state. Full upstream `PathMoved`/`PathBack` resets and late/gone timers are not modelled. `ConfigurePath`/`RemovePath` are explicit host hooks.
* **Carried sessions.** `CarryPort` and `CarriedSessionSizes` are exposed from `RelayPaths` but not wired to runtime sending, socket queues, bare/classed fallback at a hop, hidden inner addresses, carried-session reconstruction or config clearing. Carry/Ports declarations from a peer only update properties/events.
* **Interoperability evidence.** Tests are deterministic C# unit and in-process simulated-network tests; no live upstream Go process interop or recorded latest encrypted trace test was run here. The suite proves the implemented slice's wire helpers, state transitions and stream bridge behavior, not all upstream edge paths or full-platform parity.
