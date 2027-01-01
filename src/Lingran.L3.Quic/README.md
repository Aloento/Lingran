# Lingran.L3.Quic

Real MsQuic transport for the self-owned **QUIC-L3/1** path (ALPN `ts1-quic-l3/1`, TLS 1.3, RECOVERABLE QUIC DATAGRAM, no 0-RTT surface). This project implements the M1 two-sided session layer on top of `Lingran.L3`: the same server/client core carries raw IPv4/IPv6 packets; L4, ICMP echo and ICMP errors are opaque payloads forwarded by the platform kernel (M2+).

## Status

- M1 scope: server and client session layer, TS1Q admission on stream 0, L3C/1 control on stream 4, HELLO/OFFER/CONFIRM/CONFIRMED plus authenticated RENEW and BYE, tunnel-layer fragmentation/reassembly, local credit buckets, bounded queues and fail-closed memory-TUN cleanup. RECOVERABLE DATAGRAM negotiation with `MaxDatagramSendSize >= 512` is enforced before admission and before `beforeConfirm`/`Active`; failure closes with `0x1102 TunnelUnavailable` without consuming streams, leases or host route hooks.
- TUN in M1 is the in-memory `L3MemoryTun`/`IL3TunDevice` seam only. No OS TUN, routes, NAT, firewall or forwarding code is in this project; M2 host/gateway work lives in `Lingran.L3.Hosts` (explicit opt-in host wired into CLI and ServerHost, with Linux/Windows/macOS client route backends, Linux and dual-stack macOS gateway backends (macOS has a scoped bounded C# IPv4 Fragmentation Needed fallback for XNU's dropped-error bug; real gate run 52879994546; live macOS server-gateway + MsQuic client-session raw-packet slice passed in run 52956904443, routed L3TunHost client + gateway E2E on one host remains blocked by the single XNU FIB), and the Windows WinDivert Model R2 gateway behind an operator-supplied WinDivert directory; Desktop is not wired; the Linux client full-path E2E gate (real client TUN + `L3TunHost` + QUIC + kernel gateway + real TCP/UDP/ICMP targets) passed at reviewed tip `0b99e044` on 2026-12-30, including clean `StopAsync` rollback; the Windows client over a WSL2 Linux kernel gateway passed dual-stack IPv4+IPv6 socket-level E2E in CI `52966391122` at tip `afe19e14` (UDP4/TCP4/ICMPv4 echo and translated ICMPv4 errors; UDP6/TCP6/ICMPv6 echo and translated ICMPv6 errors; policy deny and clean rollback; with a test-scoped IPv6 default-path fixture and scoped ICMPv4 type 3 / ICMPv6 type 1 firewall rules verified removed), and the Windows WinDivert server gateway passed a real dual-stack host-path gate with a WSL2 Linux client in CI `52957182717` at tip `10541758` (same protocol coverage, policy deny and client/gateway rollback). The historical single-host partial run `52821799186` is recorded in l3-host.md. The Windows client -> Windows WinDivert server same-topology path and Windows/macOS full-tunnel remain unproven; macOS client adds no signing or DNS takeover). Server shutdown/cleanup is fail-closed at the memory-TUN queue boundary; it is not an OS conntrack/NAT cleanup claim.
- Native integration tests are gated on `LINGRAN_MSQUIC_INTEGRATION=1` and a staged MsQuic 2.6.5 OpenSSL library; without them the tests are compiled and skipped by design.

## Public API

### TUN seam (`Lingran.L3`)

```csharp
public interface IL3TunDevice : IAsyncDisposable
{
    string Name { get; }
    int Mtu { get; }
    ValueTask<int> ReadPacketAsync(Memory<byte> buffer, CancellationToken cancellationToken = default);
    ValueTask WritePacketAsync(ReadOnlyMemory<byte> packet, CancellationToken cancellationToken = default);
}
```

- One read returns exactly one complete IP packet (no offload aggregation); zero means the device closed or failed.
- One write consumes exactly one complete IP packet. Implementations own the OS/VpnService device; they must not parse L3 control frames or touch QUIC.
- The session never calls `DisposeAsync` on a TUN device you own; dispose both in host code (for example `await using` in the order tun then session, or session then tun).

### Server

```csharp
L3QuicServer server = await L3QuicServer.StartAsync(L3QuicServerOptions options, CancellationToken ct);
```

`L3QuicServerOptions` requires `ListenEndPoint`, `ServerCertificate`, `Authenticator` (`BearerTokenService`) and `Policy` (`L3PolicyTable`); `LeaseOptions`, timeouts, `CreditLimits`, queue capacities, `TunWriteByteBudget` (default 768 KiB), `TunWriteQueueCapacity` (default 512 per-session packets) and `Clock` have validated defaults. `MaxConcurrentConnections` (0..64, zero = `min(64, MaxSessions + 4)`) bounds concurrent connection/admission slots; independent lease capacity remains `LeaseOptions.MaxSessions`. Server members: `LocalEndPoint`, `Tun` (`L3MemoryTun`; throws if started through the internal injected-TUN test seam), `ActiveLeaseCount`, `ReservedLeaseCount`, `LeaseCount`, `GetLeaseSnapshots()` (all leases under the lease lock, not a fixed ID range), `Statistics`, `DisposeAsync()`.

Server inbound clients-to-TUN delivery uses a bounded per-session packet queue plus byte budget drained by one fair round-robin writer. Teardown first marks the session inactive and stops new TUN writes, cancels session pumps, waits for pumps and any in-flight TUN write (bounded by `ShutdownTimeout`), and only then releases the lease. A drain timeout passes `cleanupSucceeded: false` to the lease manager, leaving the lease `QUARANTINED` (address withheld from reuse) until an operator/backend explicitly clears it. Disposal cancels active sessions with close code `0x1004 ServerShutdown`, drains pumps boundedly and releases the listener; if the TUN writer is still stuck, disposal does not dispose the TUN underneath it and throws `TimeoutException`. The internal `StartWithTunAsync` seam is for injected blocking/slow TUN integration tests; the server owns and disposes the supplied device.

Downstream PMTU: when a complete downstream packet read from the gateway TUN is addressed to an active lease and exceeds the accepted lease MTU, `L3QuicServer` drops the original and (for eligible unfragmented TCP/UDP/ICMP-echo packets from a non-special/non-pool source) synthesizes one standard sender-directed error via `L3PmtuSignal`: IPv4 Fragmentation Needed (ICMP type 3 code 4, next-hop MTU = lease MTU, total length ≤ 576) or ICMPv6 Packet Too Big (type 2 code 0, MTU = lease MTU, total length ≤ 1280). The error destination is the original source S and its source is the lease address (pre-NAT), then it is injected back through the gateway TUN write path so the gateway policy/NAT path routes it to S; it is never sent through QUIC to the client TUN. The shared TUN MTU stays at the server-configured value. Per-lease tokens burst 8 / refill 8 per second, at most `LeaseOptions.MaxSessions` tracked leases (120 s idle prune, LRU eviction, removal on cleanup), and one bounded 64-entry channel drained by a single writer serialized with the client→TUN writer through a shared gate keep all state bounded. `L3QuicServerStatistics` appends `OversizedPacketsDropped`, `PmtuSignalsGenerated`, `PmtuSignalsSkipped`, `PmtuSignalsRateLimited` and `PmtuSignalsQueueDropped`; write errors count in `TunWriteFailures`. Gateway allow rules for the exact related type/code are documented in `Lingran.L3.Hosts` and `docs/en/l3-host.md`.

### Client session

```csharp
var session = new L3QuicClientSession(
    options,                       // L3QuicClientOptions
    tun,                           // IL3TunDevice? optional
    beforeConfirm);                // optional Func<L3LeaseSnapshot, CancellationToken, ValueTask>
L3LeaseSnapshot lease = await session.StartAsync(ct);
```

`L3QuicClientOptions` requires `RemoteEndPoint`, `ServerName`, `TrustRoots` (1..32 certificates, strict pinning) and `BearerToken` (canonical 256-bit format, never logged). Optional: `OfferedFamilies` (default IPv4|IPv6), `RequestedMtu` (1280..1500 maximum the client accepts; the server rejects requests above its configured Mtu and otherwise offers this value), `Clock`, timeout/queue/credit limits.

Start sequence: strict TLS 1.3 + ALPN check -> stream 0 TS1Q admission (one attempt) -> stream 4 control -> HELLO/OFFER -> `beforeConfirm(offer, ct)` -> CONFIRM/CONFIRMED -> `Active`. The hook runs while the lease is still `Reserved` and the server is not forwarding DATA. That is the point where a real host configures its TUN addresses, MTU, routes and relay socket protection from the offer. If the hook throws, the client does not send CONFIRM; the session fails with `TunnelUnavailable` and the reservation is released. The server OFFER MTU must not exceed the requested maximum; this server offers exactly the accepted requested MTU, and a client faults with a protocol violation before the hook if an OFFER exceeds it. Hosts must still configure the TUN from `lease.Mtu` (1280..1500).

Members: `State`, `Closed` (`Task<L3QuicTermination>`), `Lease`, `LastErrorCode`, `Statistics`, `StartAsync(ct)`, `TrySendIpPacket(packet)`, `CloseAsync(ct)` (graceful BYE/`0x1103`), `DisposeAsync()`. With a TUN device the session starts read/validate/fragment/send and receive/reassemble/validate/write pumps; with `tun: null`, callers use `TrySendIpPacket` and `ReceivedPackets` directly. `ReceivedPackets` is bounded by `PerSessionQueueCapacity` and drops (counted in `Statistics.QueueDropped`) when an unconsumed reader falls behind. The client enforces its own lease expiry from the injected `Clock`: without a timely RENEWED it faults locally (`LeaseExpired`, close `0x1101`), stops sending/renewing and closes the connection; a server `L3Error` frame also faults the session immediately with the mapped close code (`0x1001`, `0x1102` or `0x1003`).

### Host integration sequence (including Android `VpnService`)

1. Create an `IL3TunDevice` adapter object for the future TUN fd (before the fd exists it may be unbound).
2. Construct `L3QuicClientSession` with the adapter and a `beforeConfirm` hook.
3. Call `StartAsync`. In the hook, use the offered `L3LeaseSnapshot` (`FamilyMask`, `Mtu`, `Ipv4Address`, `Ipv6Address`, `TtlSeconds`) to run `VpnService.Builder.addAddress(...)` for each non-zero leased address, `setMtu(offer.Mtu)`, policy routes and any kill-switch/protection setup, then `establish()` and bind the fd to the adapter.
4. After `StartAsync` returns `Active`, the fd pumps exchange complete IP packets; the session owns admission, lease renewal, fragmentation, validation, queues and failure handling.
5. On revoke/close call `session.CloseAsync()` and dispose session + adapter; never keep routing traffic into a dead tunnel.

Android-specific boundary: the adapter must only pump TUN packets. The QUIC relay socket itself must bypass the VPN (Android `VpnService.protect`/self-exclusion); this library does not yet expose or protect MsQuic's native UDP socket. Verify that on the Android target before enabling `VpnService.Builder` routes, otherwise the relay loops into the tunnel. Do not reimplement QUIC-L3/1 streams/datagrams in the Android layer.

## Failure model

`L3QuicException.Kind` classifies failures (`Security`, `AuthenticationRejected`, `CapacityExceeded`, `ProtocolViolation`, `TunnelUnavailable`, `LeaseExpired`, `ServerShutdown`, `Timeout`, `ConnectionClosed`, ...). `CloseCode` and `ErrorCode` carry the wire values when known. Close codes: `0x1001` auth rejected, `0x1002` capacity/pool exhausted (no ERROR frame), `0x1003` protocol violation (malformed/unknown/replayed control frames, extra streams, pre-admission misuse), `0x1004` server shutdown, `0x1101` lease expired, `0x1102` tunnel unavailable (family/MTU unavailable, DATAGRAM disabled or too small, missing CONFIRM), `0x1103` client shutdown. App ERROR codes include `0x1201`, `0x1202`, `0x1204`, `0x1205`, `0x1206`, `0x1207`; `0x1203` is reserved.

## Tests

```text
dotnet test tests/Lingran.L3.Quic.Tests/Lingran.L3.Quic.Tests.csproj -c Release `
  -p:MsQuicNativeDll=tmp/native-staged/msquic.dll
# with LINGRAN_MSQUIC_INTEGRATION=1
```

Native tests use real MsQuic/UDP loopback and synthetic per-run TLS roots: byte-identical IPv4/IPv6 ICMP echo, TCP/UDP-shaped payloads and ICMPv4/v6 error packets; TTL renewal/revocation/rotation; injected-clock expiry; 8 concurrent isolated sessions and ninth-session capacity rejection; pool exhaustion; missing CONFIRM and admission timeout; malformed/replayed control frames and TS1Q preamble; DATAGRAM-disabled peers rejected immediately with `0x1102` before admission/hook (raw peer for the client side), including cap 511/512 policy; QUIC stream limits 2 bidi/0 uni refuse extra streams (server extra-stream watcher retained as defense in depth); wrong ALPN/certificate/hostname/token; pre-admission DATA drop; MTU 1280/1400/1500 and IPv6-only leases; requested MTU honored when below the server deployment maximum (1500/1280) and a raw-peer OFFER above the request rejected before the hook; host `beforeConfirm` hook ordering/failure; raw-peer withheld RENEWED causing local `0x1101` lease expiry, raw-peer ERROR frame fault; bounded `ReceivedPackets` flood when `tun: null`; server lease snapshots past ID 64; blocked injected TUN writer quarantining its lease with no write after cleanup; per-session TUN byte budget and fair round-robin alternation; repeated connect/traffic/close cycles with lease, queue and process-handle checks; downstream PMTU signals for 1500/1280 and 1500/1400 asymmetric IPv4/IPv6 TCP/UDP/ICMP echo with quote/checksum/next-hop MTU checks, exact-MTU forwarding, IGMP/unknown-protocol/ICMP-error/extension-header/spoof rejection without signal, per-lease burst/refill/cleanup, independent MTUs across concurrent leases, and the bounded 64-entry queue while a TUN write is blocked (local verification 2027-01-01: `L3.Tests` 79/79, `L3.Hosts.Tests` 354/354, native `L3.Quic.Tests` 59/59, Release build 0 warnings/0 errors; no privileged OS data path rerun).

Known M1 limits: no 0-RTT API exists in the Meziantou MsQuic wrapper (and the server never enables early data); forced small outer `MaxDatagramSendSize` fragmentation is covered by deterministic core tests rather than real loopback; no real OS TUN/NAT/forwarding in this project (the explicit opt-in host path, Linux/Windows/macOS client route backends, Linux/partial macOS gateway backends and the Windows WinDivert Model R2 gateway are in `Lingran.L3.Hosts`; the Linux client full-path E2E gate passed at reviewed tip `0b99e044` on 2026-12-30, including clean `StopAsync` rollback; the Windows client over a WSL2 Linux kernel gateway passed dual-stack IPv4+IPv6 socket-level E2E in CI `52966391122` at tip `afe19e14` (UDP4/TCP4/ICMPv4 echo and translated ICMPv4 errors; UDP6/TCP6/ICMPv6 echo and translated ICMPv6 errors; policy deny and clean rollback; with a test-scoped IPv6 default-path fixture and scoped ICMPv4 type 3 / ICMPv6 type 1 firewall rules verified removed), and the Windows WinDivert server gateway passed a real dual-stack host-path gate with a WSL2 Linux client in CI `52957182717` at tip `10541758` (same protocol coverage, policy deny and client/gateway rollback). The historical single-host partial run `52821799186` is recorded in l3-host.md. The Windows client -> Windows WinDivert server same-topology path, Windows/macOS full-tunnel, routed macOS `L3TunHost` + QUIC + server-gateway traffic runs (single XNU FIB; the live macOS server-gateway + MsQuic client-session raw-packet slice passed in run 52956904443) and fuzz/security/performance gates remain open/unproven; macOS client adds no signing or DNS takeover).
