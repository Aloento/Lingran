# StreamCore v1.0.0 black-box / adversarial QA

Independent black-box tests for the public API of `Lingran.StreamCore` (wire v2, stateless-cookie handshake server,
full-duplex stream, tail recovery, forged-report containment, lazy allocation and concurrency). The suite uses only public
StreamCore types plus real loopback UDP sockets or a test-side programmable `IStreamCoreDatagramTransport`. It does not reference
G5 internals, does not modify the StreamCore implementation, and does not contact A1.

- Project: `tests/Lingran.StreamCore.Blackbox.Tests/Lingran.StreamCore.Blackbox.Tests.csproj` (added to `Lingran.slnx`)
- Target: `net11.0`, xUnit 2.9.3; builds with 0 warnings / 0 errors under `TreatWarningsAsErrors`
- Branch: `v1/agent/streamcore-qa` from skeleton `3e4b3016645e7b517df31e8952ac3d4c731d3e49`

## Run

`@powershell
pwsh tests/Lingran.StreamCore.Blackbox.Tests/run-qa.ps1
# or directly:
dotnet test tests/Lingran.StreamCore.Blackbox.Tests/Lingran.StreamCore.Blackbox.Tests.csproj -c Release --nologo
`@

The script builds, runs all tests, writes a TRX under `tests/.../artifacts/streamcore-qa/`, and prints a summary. It classifies a failure
whose message/stack contains `NotImplementedException` as **BLOCKED** (engine skeleton), never as PASS. Exit codes: `0` all pass,
`2` blocked only (not a pass), `1` real failure/skip/build error. No test is marked `Skip`.

## Coverage map

| Requirement | Test file / facts |
|---|---|
| Wire parser: bad magic/version, short/overlong, payloadLength mismatch, bad kind/direction, boundary UInt16 payload, constants, session id/context, config | `WireAndConfigTests` (8 tests; pure public API, pass on skeleton) |
| Session wire rejection: short, bad magic/version/kind/direction/length, oversized, zero/foreign sessionId, wrong direction, tampered seq/index/dataCount, malformed reports (seq/index/entry count/masks/gap/reserved/order), counted in `GetStats()`, no crash, data still transfers | `SessionWireRejectionTests.MalformedForeignAndTamperedDatagrams_AreRejectedAndCounted_WithoutKillingSession` |
| Cookie anti-amplification: Hello(no cookie)->Retry, actual serialized Retry/Accept lengths <= 3x received, tampered cookie, wrong IP and IP:port, stale timestamp, replay rejection, malformed Drop | `HandshakeCookieTests.HelloWithoutCookie_GetsRetry_ThenCookieHelloAccepted_PendingBindsSessionAndRole`, `TamperedCookie_WrongEndpoint_StaleTimestamp_AndReplay_AreRejected` |
| Handshake caps: per-IP rate limit/burst drop + refill + IP isolation; `MaxPendingHandshakes` full fail-closed Drop then recovery after `TryTakePending`; pending timeout sweep | `HandshakeCookieTests.PerIpRateLimit_DropsAboveBurst_Refills_AndIsolatesOtherIps`, `MaxPendingHandshakesFull_FailsClosed_ThenRecoversAfterTryTake_ExpiredEntrySwept` |
| Concurrent handshake + TryTakePending binding session/role; connect/accept loopback; handshake timeout and external cancellation bounded | `HandshakeCookieTests.ConcurrentHandshakes_PendingTableBindsEverySessionAndRole`, `ConnectAsync_And_AcceptAsync_CompleteOverLoopback`, `ConnectAsync_RespectsConfiguredTimeout_AndExternalCancellation` |
| Shared loopback UDP listener demux by remote endpoint + SessionId (two clients share a SessionId, third has another; wrong route/malformed dropped at dispatcher, routed invalid packet counted only by target session), 3 concurrent loopback sessions byte-exact | `SharedListenerDemuxTests.SharedListener_DemuxesByRemoteEndpointAndSessionId_WithConcurrentLoopbackClients` |
| Full duplex exact bytes: 1B, TLS ClientHello-sized, 37B tail, pending ReadAsync not EOF while idle, no tail padding; half-close write then still read peer data to EOF; byte stats | `FullDuplexStreamTests.ReadAsync_StaysPendingOnIdle_AndDeliversTinyWrites_ThenTailWithoutPadding`, `HalfClose_LocalReaderStillDrainsPeerData_UntilPeerEof_BothDirectionsFinish` |
| Loss/duplicate/reorder/delay via programmable transport: simultaneous bidirectional byte-exact | `FullDuplexStreamTests.SimultaneousBidirectionalTransfer_WithLossDuplicateReorderDelay_IsByteExact` |
| Multi-MB simultaneous bidirectional byte-exact | `FullDuplexStreamTests.LargeSimultaneousBidirectionalTransfer_MultiMegabyte_IsByteExact` |
| Read cancellation, concurrent dispose, repeated/idempotent dispose, pending read unblock, no hung transport loops | `FullDuplexStreamTests.ReadCancellation_ConcurrentDispose_AndRepeatedDispose_AreBoundedAndIdempotent` |
| F1 tail: 1-byte final chunk no padding; full tail block all DATA+PARITY dropped recovered through Report+Repair with bounded timeout and EOF; permanently lost tail: CompleteWritingAsync bounded, read cancellation bounded, dispose bounded, not IsFullyDelivered | `TailRecoveryTests` (3 tests) |
| F4 malformed reports (masks/gap/entry-count/oversized/flags/reserved/order) rejected, no repairs queued, session still transfers | `ForgedReportTests.MalformedReports_AreRejectedWithoutRepair_AndSessionStillTransfers` |
| F4 forged flood (1000 structurally valid forged/re-sequenced reports): RepairData wire bytes bounded by token bucket/queue caps, RepairBytes*/RepairQueueHighWatermark/queue count bounds, quiet after flood, legitimate data still flows/recovered | `ForgedReportTests.FloodOfForgedStructurallyValidReports_IsRateAndQueueBounded_AndLegitDataStillFlows` |
| F4 exact replay of a legitimate report counted and not amplifying repair | `ForgedReportTests.ReplayedReport_IsDeduplicated_DoesNotAmplifyRepair_AndSessionContinues` |
| Resource: 4 idle default-config sessions don't preallocate eager windows (managed/RSS delta), release after dispose; 64 small-session create/dispose churn no memory leak + transport quiescence; 8 concurrent simulated and 16 concurrent loopback sessions byte-exact | `ResourceAndConcurrencyTests` (4 tests) |

## Current run (integrated product engine, 2026-12-31)

- Windows 10 / .NET 11.0.1, run via `run-qa.ps1 -Configuration Release`: **32 PASS, 0 FAILED, 0 BLOCKED, 0 SKIPPED**.
- Linux x64 VM (.NET SDK 11.0.101, 1 vCPU, non-A1): **32 PASS, 0 FAILED, 0 BLOCKED, 0 SKIPPED**.
- BLOCKED is no longer applicable: the engine, handshake, duplex stream and shared listener carrier are implemented.
- The suite is serialized (`xunit.runner.json`) because the idle-session memory measurement and large loopback
  transfers are process-wide and must not overlap; the two UDP loopback tests also use real Windows/Linux sockets.

## Contract and harness notes from integration

- Wire parser `TryParsePacketInfo` rejects a zero SessionId. Zero-session and foreign-session rejection are also tested at
  the session layer and via `StreamCoreSessionContext.Validate()`.
- `StreamCoreHandshakeServer.Cleanup(nowMs)` prunes expired pending entries, consumed-Accept tombstones and idle IP
  buckets. Cookies are bound to endpoint and a coarse monotonic time bucket; stale cookies (one day later) are rejected.
- Handshake replay contract: while a session is pending, a retransmitted valid-cookie Hello resends the identical Accept
  without allocating; after `TryTakePending`, the consumed SessionId is a bounded expiry tombstone and a replayed
  valid-cookie Hello is dropped (no second Accept/context). Tombstones do not consume `MaxPendingHandshakes` capacity.
- Windows shared-listener harness now ignores ICMP-induced `ConnectionReset`/`ConnectionRefused` on the unconnected
  UDP socket, matching the product carrier's receive-loop handling; these are not listener failures.
- `StreamIo.FinishesWithinAsync` distinguishes `WaitAsync` timeout from a task that completed by faulting with its own
  `TimeoutException` (e.g. handshake timeout).
