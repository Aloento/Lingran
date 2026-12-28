# Linux TUN device and platform adapter

This independent, BCL-only project supplies the operating-system boundary for the split TUN design. It is a
library, not a daemon: it does not start a proxy, resolve DNS, allocate Fake-IP addresses, implement a policy rule
engine, configure DNS, or forward packets to a remote server. The capture and protection decisions live in the
separate `TsubasaSharp.V1.SplitTun` project and remain authoritative.

## Platform support

| Surface | Linux | Windows | macOS |
| --- | --- | --- | --- |
| Planning and platform-neutral contracts | compiles | compiles | compiles |
| Linux `/dev/net/tun` device | implemented | not implemented | not implemented |
| Linux `iproute2` backend | implemented | not implemented | not implemented |

The TUN device and Linux route backend call `PlatformNotSupportedException` on other operating systems. There is no
Wintun, WFP, utun, or macOS routing implementation. Shared contracts and the in-memory transaction manager are
plain BCL code and can still be built and unit-tested on any supported .NET host.

## TUN device contract

`ITunDevice` is the strict single-packet boundary:

- `ReadPacketAsync` returns one `ParsedIpPacket` whose immutable bytes are an owned copy of exactly one complete IP
  packet. Empty, non-IP, truncated, malformed, trailing-byte, and multi-packet buffers are rejected with
  `TunPacketFormatException`; no implicit first-packet mode exists.
- `WritePacketAsync` validates the same boundary and IPv4 header checksum before any native write. Only one complete
  packet is submitted. Packet bytes, including IPv4 fragment bits, IPv6 extension headers, payloads, and lengths, are
  never rewritten.
- `ParsedIpPacket` exposes source, destination, protocol, TTL/hop limit, traffic class, IPv4/IPv6 fragmentation
  metadata, and the transport-header offset. `CanInspectTransportHeader` is false for non-first fragments and opaque
  payloads, so a later fragment is never mistaken for a TCP/UDP header. This layer does not reassemble fragments or
  classify ports.
- All device operations observe cancellation and disposal. Buffer sizes are `Mtu + 40` to accommodate the largest IP
  header; a buffer is still exactly one packet and is never assumed to be a GSO/TSO/GRO batch.

`LinuxTunDevice.Open(new LinuxTunOpenOptions { InterfaceName = "ts-tun0", Mtu = 1500 })` opens `/dev/net/tun` with
`O_RDWR | O_NONBLOCK | O_CLOEXEC` and configures `IFF_TUN | IFF_NO_PI` through `TUNSETIFF`. Multi-queue and virtio-net
header modes are deliberately rejected. The device name is limited to a Linux interface name; MTU is limited to
576..65535. Failed native calls raise `TunDeviceException` with the operation and Linux errno when available.
Opening a device creates the kernel interface; the library does not delete persistent interfaces or make one
persistent. Closing the device removes a non-persistent TUN link.

Example shape:

```csharp
using TsubasaSharp.V1.Tun.Linux;

await using var tun = LinuxTunDevice.Open(new LinuxTunOpenOptions { InterfaceName = "ts-tun0", Mtu = 1500 });
var inbound = await tun.ReadPacketAsync(cancellationToken);
// The caller routes/decides with TsubasaSharp.V1.SplitTun before choosing an egress.
await tun.WritePacketAsync(replyPacket, cancellationToken);
```

## Linux route adapter and transactions

`LinuxTunPlatformBackend` realizes a `PlatformTunPlan` produced by the SplitTun core. The TUN link must already exist
(normally opened by `LinuxTunDevice`). The adapter:

- runs a read-only collision check during `PrepareAsync`; it refuses to reuse an occupied capture table, a matching
  policy rule, a pre-existing interface address, or a main-table route that sends a bypass prefix into the TUN link;
- changes only link MTU, link state, explicit host addresses, routes in its dedicated capture table, and its own
  policy rules; it does not replace main-table routes, write DNS, alter other links, or flush foreign state;
- adds bypass rules before the final dispatch rule, so capture becomes active only after bypass protection exists;
- writes and removes each journaled resource idempotently, refusing to overwrite a changed/foreign value;
- invokes an absolute `ip` executable path through `ProcessStartInfo.ArgumentList` and an argument vector. It never
  invokes a shell, uses string-interpolated command lines, or invokes `sudo`. `CommandRequest.Display` is diagnostic
  quoting only.

Defaults are capture table `51820`, bypass-rule priorities starting at `16000`, and dispatch priority `17000`;
`LinuxPlatformOptions` can change them while preserving strict ordering constraints. Callers should keep these
resources exclusively owned while a transaction is active.

`PlatformTunTransactionManager` journals original resource values and drives prepare, apply, explicit rollback, and
recovery. A failed or ambiguous write triggers reverse-order compensation with cancellation disabled; an unsuccessful
compensation is retained as `Applying`/`RollingBack`/`RollbackFailed` for later `RecoverAsync`. `Applied` journals are
left active by recovery. These mechanics are shared with the SplitTun project and are covered by in-memory tests.

Important limits: `InMemoryPlatformJournalStore` is not crash-durable. A real deployment needs an atomic durable store,
one serialized owner for all processes touching the same link/rules, and transactional recovery before serving traffic.
The manager does not arbitrate overlap between different active transactions; callers must roll them back newest-first
or enforce ownership. DNS configuration and kernel route verification are outside this project.

Lifecycle ordering and the crash boundary: the TUN interface is non-persistent and disappears when its owning process
closes the device or exits. Keep the device open until rollback has finished. Policy rules can outlive the process, so
a crash may leave rules referring to the dedicated table after the link has gone. A production supervisor must run
recovery before sending traffic and reconcile a missing link; this backend does not recreate a vanished TUN link or
claim that a journal is fully rolled back in that case. The missing-link condition remains an unresolved recovery
journal (a rollback failure), not a successful restore.

## Tests and opt-in Linux integration

The ordinary test project uses only in-memory doubles for native calls and `iproute2` commands: it starts no `ip`
process, opens no TUN device, and changes no operating-system network state. It covers native call ordering, errno and
partial-write handling, cancellation/disposal, packet boundaries, scripted platform changes, rollback/recovery, and
command construction.

One additional kernel round-trip test is always skipped on Windows and on Linux unless explicitly enabled. On Linux
it additionally requires the test process to be in a different network namespace and a different user namespace
from PID 1; otherwise its safety guard refuses to continue before any device, command, or socket operation. It needs
an accessible `/dev/net/tun` and `iproute2` (override with `TS_TUN_IP_PATH` if needed). A disposable-namespace example:

```sh
TS_TUN_RUN_LINUX_INTEGRATION=1 \
  unshare --user --map-root-user --net -- \
  dotnet test tests/TsubasaSharp.V1.Tun.Tests/TsubasaSharp.V1.Tun.Tests.csproj \
    --filter FullyQualifiedName~LinuxTunIntegrationTests
```

User namespaces or `/dev/net/tun` may be unavailable in a container or restricted environment; do not weaken host
security settings or grant this harness access to the real host network. The harness opens a TUN device, assigns a
synthetic host address, applies a split route inside that isolated namespace, sends one UDP datagram into the kernel,
reads the emitted packet back from TUN, injects a reply, and verifies delivery to the bound socket before rolling the
transaction back.

## Validation status

On this Windows workspace the normal suite passes and the Linux kernel test is reported as skipped; it has not been
executed against a Linux kernel here. The Linux backend and opt-in harness therefore remain unverified on live
applications, real route/DNS stacks, network crash recovery, and cross-platform TUN implementations. No layer in this
project alone establishes the full tunnel/product acceptance gates.
