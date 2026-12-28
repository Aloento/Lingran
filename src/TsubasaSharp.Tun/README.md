# TUN devices and platform route adapters

This project supplies the operating-system boundary for the split TUN design. It is a library, not a daemon: it
does not start a proxy, resolve DNS, allocate Fake-IP addresses, implement a policy rule engine, configure DNS, or
forward packets to a remote server. The capture and protection decisions live in the separate
`TsubasaSharp.SplitTun` project and remain authoritative. Linux has a TUN device and an `iproute2` route
backend. Windows has a Wintun device and a bounded, fake-runner-tested IPv4 route adapter; macOS has neither.

## Platform support

| Surface | Linux | Windows | macOS |
| --- | --- | --- | --- |
| Planning and platform-neutral contracts | compiles | compiles | compiles |
| TUN device | Linux `/dev/net/tun` device | Wintun device with the official `wintun.dll` | not implemented |
| Platform route backend | Linux `iproute2` backend | bounded Windows IPv4 NetTCPIP backend; fake-runner tested only | not implemented |

`LinuxTunDevice` and `LinuxTunPlatformBackend` call `PlatformNotSupportedException` off Linux; `WindowsTunDevice`
and `WindowsTunPlatformBackend` do the same off Windows. There is no WFP, utun or macOS routing implementation, and
Windows routing support is only the IPv4 subset below. Shared contracts and the in-memory transaction manager are
plain BCL code and can still be built and unit-tested on any supported .NET host. The Windows device stays a strict
single-packet boundary; it does not add TCP or UDP handling.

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
using TsubasaSharp.Tun.Linux;

await using var tun = LinuxTunDevice.Open(new LinuxTunOpenOptions { InterfaceName = "ts-tun0", Mtu = 1500 });
var inbound = await tun.ReadPacketAsync(cancellationToken);
// The caller routes/decides with TsubasaSharp.SplitTun before choosing an egress.
await tun.WritePacketAsync(replyPacket, cancellationToken);
```

## Windows Wintun device

`TsubasaSharp.Tun.Windows.WindowsTunDevice` is the Windows `ITunDevice`. It wraps the repository's existing
Windows Wintun device with the strict one-packet contract: one parsed packet per read, validation before one complete
Wintun send, exclusive read and write gates, cancellation and disposal handling, and translation of Wintun failures
to `TunDeviceException` with `Operation` and the Win32 error code in `Errno`. It does not interpret transport
headers, split GSO batches, or reassemble packets.

```csharp
using TsubasaSharp.Tun.Windows;

await using var tun = WindowsTunDevice.Open(new WindowsTunOpenOptions
{
    InterfaceName = "ts-tun0",
    Mode = WindowsTunAdapterMode.OpenExisting, // Create requires elevation
    WintunDllPath = @"C:\path\to\wintun.dll", // optional absolute path
    Mtu = 1500,
});
```

Windows requires the official Wintun 0.14.1 DLL for the process architecture. The repository preserves unmodified
files with provenance and checksums under `native/win-x64/wintun/` and `native/win-arm64/wintun/`. Copy the
matching `wintun.dll` next to the executable, or pass its absolute path in `WintunDllPath`. With no path, only
the application directory is checked; the current directory, PATH, and other native-library search paths are
never used to locate `wintun.dll` itself. As with normal native loading, the operating system resolves any
transitive imports of the loaded module using its platform loader rules; the official Wintun 0.14.1 module's
imports are operating-system modules. This control does not pin the DLL's bytes or signature, so protect the
application directory and any explicit path from untrusted writers. A relative path is rejected; a missing
explicit path throws `FileNotFoundException`; a missing,
unusable or incompatible DLL throws `DllNotFoundException` or `EntryPointNotFoundException`. Adapter and session
failures are `TunDeviceException`.

`WindowsTunOpenOptions` has these defaults and limits:

- `InterfaceName` defaults to `ts-tun0` (1 to 127 characters, no control characters); `TunnelType` defaults to
  `TsubasaSharp`; `RequestedGuid` is optional.
- `Mtu` is 576 to 65495 and defaults to 1500; `MaxPacketBytes` is `Mtu + 40`. This is the local single-packet
  boundary, not a request to change the adapter's interface MTU.
- `Mode` defaults to `OpenExisting`; `Create` requires an elevated process and creates an adapter with that name.
- `RingCapacity` is a power of two from 0x20000 to 0x4000000, default 0x400000; `WintunDllPath` is null or an
  absolute path.
- `WriteBackpressureTimeout` defaults to 250 ms; zero makes one send attempt. Expiry raises a write
  `TunDeviceException` with Win32 error 111 (`ERROR_BUFFER_OVERFLOW`) instead of reporting the packet as sent.

The Windows `Mtu` is only the receive buffer ceiling. The device does not set the adapter MTU, addresses, routes,
DNS or firewall policy. `WindowsTunPlatformBackend` is a separate, bounded IPv4 route transaction adapter described
below; it requires an existing adapter and is not wired into the device. A `Create` adapter is removed by Wintun
when its final handle is closed; `OpenExisting` never deletes the adapter. Keep one owner for adapter and network
configuration, and finish rollback before disposing the device.

Cancellation before a native operation raises `OperationCanceledException`; disposal cancels blocked reads and
writes and surfaces `ObjectDisposedException`. `DisposeAsync` waits for any in-progress native step, then ends the
Wintun session and closes the adapter; repeated disposal is harmless. A receive that ends with zero bytes, an
oversized read marker, and any malformed or trailing-byte packet fail explicitly rather than returning partial bytes
or claiming a successful packet. Each read hands the caller an owned immutable copy of exactly one packet; the
Wintun receive ring slot is released only after that copy is made. A send reserves one Wintun send-ring slot,
copies the fully validated packet, and always releases the slot with `WintunSendPacket`; cancellation cannot intervene
between that allocation and send.

## Windows IPv4 route adapter (bounded; mutations fake-runner tested only)

`TsubasaSharp.Tun.Windows.WindowsTunPlatformBackend` implements `ITunPlatformBackend` for one deliberately narrow
subset of `PlatformTunPlan`, against an already existing, Up and Connected Wintun adapter. It is not a Windows
networking stack: a read-only PowerShell 5.1 snapshot probe has exercised the production parser, but no live
NetTCPIP mutation has been executed by this repository's tests. The real snapshot needs `NlMtu` (not the unrelated
null `NlMtuBytes` field) and returns `Protocol` enum values as numbers; the DTO accepts those numeric protocols.
The default constructor requires Windows and invokes the absolute path
`C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`. The injected executable path must be
a drive-rooted absolute path; it is passed directly as an argument (never through `cmd.exe`). One fixed script is
sent with `-EncodedCommand`, and its request data is parsed as data. Constructors off Windows throw
`PlatformNotSupportedException`; options and paths are validated before use.

Supported plan subset and ownership:

- The named adapter must exist, be Up and Connected, have a description beginning `Wintun Userspace Tunnel`, and
  have an active IPv4 `NetIPInterface`. Preparation only reads; it never creates, enables or repairs an adapter.
- `Interface.Mtu` is applied to that adapter through `Set-NetIPInterface -NlMtuBytes`. An IPv4 capture plan also
  lowers the adapter interface metric to the lesser of its observed value and `WindowsPlatformOptions.TunInterfaceMetric`.
  A capture-free plan leaves the interface metric unchanged; its requested MTU is still applied.
- An optional `Interface.IPv4Address` is added as an explicitly journaled `/32` address only when the owned adapter
  has no IPv4 address at all. The adapter's address addition side effects (including any route Windows creates) are
  not modeled by the fake runner.
- Each IPv4 capture prefix is added on the Wintun adapter with next hop `0.0.0.0` and
  `CaptureRouteMetric`. IPv4 bypass prefixes are added through the single non-Wintun IPv4 default path with the
  lowest effective metric (`InterfaceMetric + RouteMetric`); next hop and interface come from that default route.
  The selected original path must also be Up and Connected. No candidate, an ambiguous minimum, an inactive path or
  a Wintun default path refuses the plan. Bypass routes are written before capture routes. Metric bounds are
  positive; route selection uses longest prefix, then effective metric.
- `PlatformTunPlan.BypassRoutes` IPv6 requirements are inert: this adapter installs no IPv6 capture route, so IPv6
  remains on the original OS path and no IPv6 command is sent. An IPv6 interface address or IPv6 capture route is
  refused with operation `unsupported.ipv6`.
- DNS/NRPT, proxies, firewall/WFP, DHCP, adapter lifecycle, policy routing or multiple routing tables, network
  compartments, neighbor/path discovery and IPv6 configuration are out of scope. Plans relying on them are not
  supported by this adapter. Rule-based multi-path policy, non-default physical selection, and overlapping capture
  and IPv4 bypass prefixes are refused rather than approximated.

Safety and rollback behavior:

- Preparation refuses to add a requested IPv4 address when the Wintun adapter already has any IPv4 address, a
  capture prefix already present on the Wintun adapter, a route on the Wintun adapter overlapping a bypass prefix,
  the same bypass prefix already on the selected physical interface, any competing route for a planned prefix whose
  effective metric is less than or equal to the planned route, and any more-specific route on another interface
  inside a planned prefix (longest-prefix selection wins regardless of metric). Missing interface records or
  inconsistent snapshots fail closed.
- Every snapshot cmdlet runs with terminating error handling. A failed query surfaces as `snapshot.read` instead of
  looking like an empty adapter, address or route table. MTU validity (1..65535) is enforced for the chosen TUN
  interface only, so a large unrelated interface MTU does not break snapshot parsing.
- The target path must be Up and Connected before a desired write or idempotent desired-state acceptance. Writes
  that restore an original scalar value or remove an owned route/address remain allowed while inactive so rollback
  and recovery can still clean up owned state.
- Resource keys encode the observed baseline and desired values (MTU and interface metric) or the exact route/address.
  A write may move only between the two allowed sides of that prepared resource. It reads live state first and
  refuses a concurrent foreign MTU/metric value, changed route/address value or extra same-prefix route with a typed
  `WindowsPlatformBackendException.Operation` such as `write.mtu-collision`, `write.metric-collision`,
  `write.address-collision` or `write.route-collision`. It never replaces a foreign route or address.
- For this backend `ReadAsync` is a baseline assertion for the coordinator's just-prepared key, not a general
  current-value query. It returns a scalar only while the live value still equals the baseline in the key and
  returns null only while the prepared route/address baseline is still absent; the target must remain active. A
  changed value, including another writer setting the already-desired value, throws `read.mtu-collision`,
  `read.metric-collision`, `read.address-collision` or `read.route-collision`. The transaction manager therefore
  aborts `PrepareAsync` before persisting the journal instead of journaling a different original.
- Route writes are idempotent and recheck effective-metric priority before adding or accepting an existing expected
  route. An expected route is removed only while its full observed value still matches the journal. An already
  removed resource is a no-op. The caller still owns the durable journal and serialization; after restart a backend
  rereads the named state and compares it with the journal, then continues or refuses. The adapter alias is the
  resource identity: a journal must not span deleting and recreating that adapter.
- The backend returns the plan's ordered `PlatformChangeSet`; it does not install routes or commit a transaction
  itself. It does not provide DNS, firewall, health checks or packet handling. Successful fake-runner tests are
  evidence for these finite-state rules only, not evidence of production Layer-3 readiness.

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

## Tests and opt-in integration

The ordinary test project uses in-memory doubles for scripted native calls and `iproute2` commands: it starts no `ip`
process, opens no TUN device, and changes no operating-system network state. It covers native call ordering, errno and
partial-write handling, cancellation/disposal, packet boundaries, scripted platform changes, rollback/recovery, and
command construction.
`WindowsTunPlatformBackendTests` uses `FakeWindowsPowerShellRunner`, which decodes the generated script payload and
maintains in-memory adapters, interfaces, addresses and routes; it never starts PowerShell. The tests cover read-only
preparation and ordering, apply/rollback and idempotence, refused collisions and ambiguous paths, foreign changes,
partial apply compensation and journal recovery, deterministic real-shape numeric-protocol/NlMtu fixtures,
longest-prefix conflict checks, inactive-path and pre-journal race refusals, failed snapshot queries, and the fixed
command surface. These are Windows-only unit paths; no live Windows route, address, MTU or DNS integration test is
included.

On Windows, when the official DLL is available in the repository tree (or via `TS_TUN_WINTUN_DLL`), the ordinary
suite also loads it and attempts `WintunOpenAdapter` on a unique absent adapter name. This probe asserts the
translated open failure; it creates and configures nothing and is skipped on other systems. Its actual error code
depends on the host (Wintun may report "not found" or "access denied").

One additional kernel round-trip test is always skipped on Windows and on Linux unless explicitly enabled. On Linux
it additionally requires the test process to be in a different network namespace and a different user namespace
from PID 1; otherwise its safety guard refuses to continue before any device, command, or socket operation. It needs
an accessible `/dev/net/tun` and `iproute2` (override with `TS_TUN_IP_PATH` if needed). A disposable-namespace example:

```sh
TS_TUN_RUN_LINUX_INTEGRATION=1 \
  unshare --user --map-root-user --net -- \
  dotnet test tests/TsubasaSharp.Tun.Tests/TsubasaSharp.Tun.Tests.csproj \
    --filter FullyQualifiedName~LinuxTunIntegrationTests
```

User namespaces or `/dev/net/tun` may be unavailable in a container or restricted environment; do not weaken host
security settings or grant this harness access to the real host network. The harness opens a TUN device, assigns a
synthetic host address, applies a split route inside that isolated namespace, sends one UDP datagram into the kernel,
reads the emitted packet back from TUN, injects a reply, and verifies delivery to the bound socket before rolling the
transaction back.

### Windows Wintun opt-in adapter test

`WindowsWintunIntegrationTests` is skipped unless the test is on Windows, the test process is elevated, the official
DLL can be located, and `TS_TUN_RUN_WINDOWS_INTEGRATION=1` is set. From an elevated PowerShell prompt:

```powershell
$env:TS_TUN_RUN_WINDOWS_INTEGRATION = "1"
# $env:TS_TUN_WINTUN_DLL = "C:\path\to\wintun.dll"
dotnet test tests/TsubasaSharp.Tun.Tests/TsubasaSharp.Tun.Tests.csproj `
  --filter FullyQualifiedName~WindowsWintunIntegrationTests
```

A non-elevated process reports a skip before attempting to open or create an adapter. When run, the test creates a
uniquely named adapter in `Create` mode with the minimum ring capacity, writes one synthetic IPv4/UDP packet using
only documentation addresses, disposes the device, and checks that Wintun removed the created adapter. It does not
configure addresses, routes or DNS. Do not enable it on a production machine.

## Validation status

On the non-elevated Windows host used for validation, the default Release suite passed; it covers the strict packet
boundaries, scripted Wintun failures/cancellation/disposal, the non-creating real-DLL probe, and the Linux route
backend in memory. It also covers the bounded Windows IPv4 route backend only in fake-runner memory. Both opt-in
live tests were skipped: the Windows adapter-creation test because the process was
not elevated, and the Linux kernel round-trip test because it was not running on Linux. Neither live path was
executed. A separate read-only probe ran the production backend's snapshot command through Windows PowerShell 5.1
against the host and then refused a deliberately nonexistent Wintun alias with `interface.missing` (not
`snapshot.parse`); it proved real snapshot deserialization but no live MTU/address/route write. Real Windows
adapter creation and traffic, live interface configuration, route/DNS/firewall integration, abrupt-exit
cleanup, service lifecycle, performance, the Linux backend on a live kernel, and macOS support remain unverified. No
layer in this project alone establishes the full tunnel/product acceptance gates.
