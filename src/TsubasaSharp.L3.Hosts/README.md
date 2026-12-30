# TsubasaSharp.L3.Hosts

Platform host slice for the self-owned QUIC-L3/1 path. This project currently contains the **Linux kernel gateway
backend and host lifecycle** plus the reusable platform TUN adapter. It does not use any legacy gateway, relay,
firewall or `TunPipeline` code.

## What is implemented (M2-L, first slice)

- `L3PlatformTunDevice`: adapts `TsubasaSharp.Client.Net.ITunDevice` (Linux `/dev/net/tun`, Windows Wintun, macOS
  utun) to `IL3TunDevice`; packet boundaries are preserved, write sizes are checked against MTU, and ownership of
  the underlying device is explicit.
- `L3LinuxGatewayOptions`: explicit owned names/numbers (TUN, nft table, private routing table, rule priority, state
  directory, command paths, lease options, shared `L3PolicyTable`). Names are constrained to safe character sets.
- `L3LinuxNftables.BuildScript`: renders one owned `inet` nftables table:
  - `input`: drops everything arriving on the TUN interface (no host-service access from clients).
  - `forward`: policy `accept` for unrelated host traffic; drops TUN->TUN, invalid TUN conntrack, permits only
    rule destinations/protocols/ports from lease-pool source addresses to the configured egress interface; final
    drop for any other TUN-originated traffic; accepts only conntrack `established,related` returns from egress to
    TUN; drops other traffic to TUN. Special-purpose destinations are excluded by `L3PolicyTable`.
  - MSS setting for SYN in both directions (1460 IPv4 / 1440 IPv6). Known limitation: this currently sets the value
    unconditionally, so a peer advertising a smaller MSS would be raised; make it conditional (`rt mtu` / comparison)
    and verify on a real kernel before treating the MSS gate as production-ready.
  - `postrouting`: source NAT (`masquerade`) only from the lease pool, only TUN->egress interface.
  - No default route or global forwarding policy is changed.
- `L3LinuxGatewayBackend`:
  - takes an exclusive state-directory lock;
  - recovers an orphan journal on startup by rolling back only the recorded owned objects (fails closed if the
    journal belongs to different options or rollback cannot be verified);
  - preflights foreign-interface/table/rule/route conflicts and tool/sysctl availability before mutating anything;
  - opens the TUN, applies MTU/link/addresses, forwarding and TUN sysctls, private-table pool routes, policy rules,
    nftables, clears stale pool conntrack and verifies the applied state;
  - rolls back automatically if apply/verify fails; rollback failure keeps the journal and faults closed;
  - `ClearLeaseAsync` removes conntrack state for the lease's addresses through ctnetlink; false/exception/timeout
    causes `L3QuicServer` to leave the lease QUARANTINED;
  - retries rollback on `DisposeAsync`; never releases the journal until rollback succeeded.
- `L3NetlinkConntrackCleaner`: minimal ctnetlink (`NETLINK_NETFILTER`) dump + per-tuple `IPCTNL_MSG_CT_DELETE`
  client with bounded tuple count, no external binary and no shell. Any kernel/protocol/parse failure returns false.
  Conntrack zones are not used by this gateway.
- `L3GatewayHost`: starts the backend and then `L3QuicServer` on the backend's non-owning TUN adapter with the
  backend as `IL3LeaseCleaner`; shutdown disposes the server first, then rolls back platform state. Lease options
  (pools/gateways/MTU/families) and the `L3PolicyTable` instance must match between gateway and server.

## Explicitly not in this slice

- No CLI or strict JSON config wiring yet; options are constructed in code. `L3GatewayHost` is the embedding seam.
- No production client host (`L3TunHost`) yet; QUIC-L3/1 client session exists in `TsubasaSharp.L3.Quic` and can use
  the platform TUN adapter, but route/protection/journal/client lifecycle wiring is the next slice.
- Windows (Wintun + kernel forwarding + WFP + WinNAT/RRAS) and macOS (utun + PF NAT/state cleanup) gateway backends
  are not implemented; Linux is the first proof, not v1 completion.
- No OS-level kill switch (D1 open).
- No real-kernel Linux CI evidence has been run yet from this workstation (Windows, non-admin, no WSL). The gated
  integration test is provided for a root Linux host/VM.

## Tests

Normal unit tests (cross-platform, no privileges):

```
dotnet test tests/TsubasaSharp.L3.Hosts.Tests/TsubasaSharp.L3.Hosts.Tests.csproj -c Release
```

They cover nftables script generation/validation, journal identity/deserialization, ctnetlink parser/delete payload
construction with malformed input cases, platform TUN adapter behavior, backend apply/verify/rollback/journal
recovery/preflight conflicts/state lock, lease cleanup wiring, and host configuration matching. Fake kernel/sysctl/
TUN/conntrack seams exercise the exact command sequences and failure paths.

Real Linux kernel gate (root, run on a disposable Linux VM/host with nftables and conntrack support):

```
TSUBASHARP_L3_LINUX_GATEWAY_TEST=1 TSUBASHARP_L3_GATEWAY_TEST_EGRESS=eth0 \
  dotnet test tests/TsubasaSharp.L3.Hosts.Tests/TsubasaSharp.L3.Hosts.Tests.csproj -c Release \
  --filter Category=LinuxRootIntegration
```

The gate requires the chosen egress interface to exist and the owned names (`tsl3it0`, `tsl3it`, table/priority
4250) to be free. It verifies apply and rollback, then a second clean start and rollback. Without the environment
variable the test returns without doing anything.

## Server lease-cleanup seam

`L3QuicServer.StartWithTunAsync(options, tun, leaseCleaner, ct)` is now public. A platform gateway passes a
non-owning TUN adapter and an `IL3LeaseCleaner`; the cleaner is awaited (bounded by `ShutdownTimeout`) after the
session's pumps stopped/TUN drained and before lease address release. Any false/exception/timeout quarantines the
lease. The existing in-memory TUN overload behavior is unchanged when no cleaner is supplied.