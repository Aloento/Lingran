# TsubasaSharp.Tun

**Operating-system TUN devices and bounded route transactions for the split TUN design.**

TsubasaSharp.Tun is a library, not a daemon. It supplies the operating-system boundary beneath
`TsubasaSharp.SplitTun`: Linux has a TUN device and an `iproute2` route backend; Windows has a
Wintun device wrapper and a bounded IPv4 route adapter; macOS has a utun device implementation in
`TsubasaSharp.Tun.Primitives` (`MacOsUtunDevice`, returned by `TunDeviceFactory`) but no platform
route backend in this library. It does not start a
proxy, resolve DNS, allocate Fake-IP addresses, implement a policy engine, configure DNS or forward
packets to a remote server. The capture and protection decisions in `TsubasaSharp.SplitTun` remain
authoritative.

## Overview

### At a glance

| Surface | Linux | Windows | macOS |
| --- | --- | --- | --- |
| Planning and platform-neutral contracts | compiles | compiles | compiles |
| TUN device | `/dev/net/tun` device | Wintun device with official `wintun.dll` | `utun` device (`MacOsUtunDevice` in `TsubasaSharp.Tun.Primitives`) |
| Platform route backend | `iproute2` backend | Bounded IPv4 NetTCPIP backend; mutations tested only with a fake runner | Not implemented (no macOS route backend) |

The platform-specific device and route implementations throw `PlatformNotSupportedException` off
their target OS. There is no WFP or macOS routing implementation; macOS device support lives only in
`MacOsUtunDevice` in `TsubasaSharp.Tun.Primitives`, which has no route backend, host wiring or live
validation in this tree. Windows routing support is limited to the IPv4 subset below.
Shared contracts and the in-memory transaction manager are plain BCL code and can be built and
unit-tested on any supported .NET host.

> [!IMPORTANT]
> Windows route mutations have been exercised only against a fake command runner. A single safe,
> read-only PowerShell 5.1 probe validated deserialization of a real snapshot; no live Windows
> route, MTU or address mutation has been run. No live TUN data path or production Layer-3 claim
> follows from these tests.

## Capabilities

- Strict single-packet `ITunDevice` contract with owned immutable packet copies and no reassembly.
- Linux `/dev/net/tun` device and `iproute2` route-transaction adapter.
- Windows Wintun 0.14.1 device wrapper with a hardened, absolute-only DLL loader.
- Bounded Windows IPv4 NetTCPIP route adapter with collision refusal and journal semantics.
- Shared prepare, apply, rollback and recovery coordinator with in-memory test doubles.
- Opt-in live integration tests for Linux namespaces and an elevated Windows Wintun adapter.

## Usage

### Linux device

```csharp
using TsubasaSharp.Tun.Linux;

await using var tun = LinuxTunDevice.Open(new LinuxTunOpenOptions { InterfaceName = "ts-tun0", Mtu = 1500 });
var inbound = await tun.ReadPacketAsync(cancellationToken);
// The caller routes/decides with TsubasaSharp.SplitTun before choosing an egress.
await tun.WritePacketAsync(replyPacket, cancellationToken);
```

`LinuxTunDevice.Open` opens `/dev/net/tun` with `O_RDWR | O_NONBLOCK | O_CLOEXEC` and configures
`IFF_TUN | IFF_NO_PI` through `TUNSETIFF`. Multi-queue and virtio-net header modes are rejected.
The interface name must be a Linux interface name, MTU is limited to 576–65535, and native failures
raise `TunDeviceException` with the operation and Linux errno when available. Opening creates the
kernel interface; closing removes a non-persistent TUN link. The library never makes an interface
persistent or deletes a persistent interface.

### Windows Wintun device

```csharp
using TsubasaSharp.Tun.Windows;

await using var tun = WindowsTunDevice.Open(new WindowsTunOpenOptions
{
    InterfaceName = "ts-tun0",
    Mode = WindowsTunAdapterMode.OpenExisting, // Create requires elevation
    WintunDllPath = @"C:\\path\\to\\wintun.dll", // optional absolute path
    Mtu = 1500,
});
```

Windows requires the official Wintun 0.14.1 DLL for the process architecture. The repository
preserves unmodified files with provenance and checksums under `native/win-x64/wintun/` and
`native/win-arm64/wintun/`. Copy the matching `wintun.dll` next to the executable, or pass its
absolute path in `WintunDllPath`. With no path, only the application directory is checked; the
current directory, `PATH` and other native-library search paths are never used to locate
`wintun.dll` itself. Normal platform loading rules still resolve the loaded module's transitive
imports; the official Wintun 0.14.1 module's imports are operating-system modules.

The loader does not pin the DLL's bytes or signature. Protect the application directory and any
explicit path from untrusted writers. A relative path is rejected; a missing explicit path throws
`FileNotFoundException`; a missing, unusable or incompatible DLL throws `DllNotFoundException` or
`EntryPointNotFoundException`. Adapter and session failures are `TunDeviceException`.

`WindowsTunOpenOptions` defaults and limits:

| Option | Contract |
| --- | --- |
| `InterfaceName` | `ts-tun0`; 1–127 characters, no control characters |
| `TunnelType` | `TsubasaSharp` |
| `RequestedGuid` | Optional |
| `Mtu` | 576–65495, default 1500; `MaxPacketBytes` is `Mtu + 40` |
| `Mode` | `OpenExisting` by default; `Create` requires an elevated process |
| `RingCapacity` | Power of two from `0x20000` to `0x4000000`; default `0x400000` |
| `WintunDllPath` | Null or an absolute path |
| `WriteBackpressureTimeout` | Default 250 ms; zero makes one send attempt. Expiry raises `TunDeviceException` with Win32 error 111 (`ERROR_BUFFER_OVERFLOW`) instead of reporting success. |

The Windows `Mtu` is only the receive-buffer ceiling. The device does not set the adapter MTU,
addresses, routes, DNS or firewall policy. `WindowsTunPlatformBackend` is a separate route adapter
that requires an existing adapter and is not wired into the device. A `Create` adapter is removed
by Wintun when its final handle is closed; `OpenExisting` never deletes the adapter. Keep one owner
for adapter and network configuration, and finish rollback before disposing the device.

## How it works

### Shared device contract

`ITunDevice` is the strict single-packet boundary:

- `ReadPacketAsync` returns one `ParsedIpPacket` whose immutable bytes are an owned copy of exactly
  one complete IP packet. Empty, non-IP, truncated, malformed, trailing-byte and multi-packet
  buffers are rejected with `TunPacketFormatException`; there is no implicit first-packet mode.
- `WritePacketAsync` validates the same boundary and the IPv4 header checksum before any native
  write. Only one complete packet is submitted. Bytes, including IPv4 fragment bits, IPv6 extension
  headers, payloads and lengths, are never rewritten.
- `ParsedIpPacket` exposes source, destination, protocol, TTL or hop limit, traffic class, IPv4 and
  IPv6 fragmentation metadata, and the transport-header offset. `CanInspectTransportHeader` is
  false for non-first fragments and opaque payloads, so a later fragment is never mistaken for a
  TCP or UDP header. This layer does not reassemble fragments or classify ports.
- All operations observe cancellation and disposal. Buffer sizes are `Mtu + 40` to accommodate the
  largest IP header; a buffer is still exactly one packet and never a GSO, TSO or GRO batch.

Cancellation before a native operation raises `OperationCanceledException`; disposal cancels
blocked reads and writes and surfaces `ObjectDisposedException`. `DisposeAsync` waits for any
in-progress native step, then ends the Wintun session and closes the adapter; repeated disposal is
harmless. A zero-byte receive, an oversized read marker and any malformed or trailing-byte packet
fail explicitly rather than returning partial bytes. Each read hands the caller an owned immutable
copy of one packet and releases the Wintun receive ring slot only after the copy is made. A send
reserves one Wintun send-ring slot, copies the fully validated packet and always releases the slot
with `WintunSendPacket`; cancellation cannot intervene between allocation and send.

### Windows IPv4 route adapter

`TsubasaSharp.Tun.Windows.WindowsTunPlatformBackend` implements `ITunPlatformBackend` for a
deliberately narrow subset of `PlatformTunPlan` against an existing, Up and Connected Wintun
adapter. The Wintun adapter must have a description beginning `Wintun Userspace Tunnel` and an
active IPv4 `NetIPInterface`. Preparation only reads; it never creates, enables or repairs an
adapter. This is not a Windows networking stack, and the real world has only been exercised through
a read-only snapshot probe, described under [Verification](#verification-and-current-status).

The default constructor requires Windows and invokes the absolute path
`C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe`. An injected executable
path must be drive-rooted and absolute; it is passed directly as an argument, never through
`cmd.exe`. One fixed script is sent with `-EncodedCommand`, and its request data is parsed as data.
Constructors off Windows throw `PlatformNotSupportedException`; options and paths are validated
before use.

Supported plan subset and ownership:

- `Interface.Mtu` is applied to the adapter through `Set-NetIPInterface -NlMtuBytes`. An IPv4 capture
  plan also lowers the adapter interface metric to the lesser of its observed value and
  `WindowsPlatformOptions.TunInterfaceMetric`. A capture-free plan leaves the metric unchanged and
  still applies the requested MTU.
- An optional `Interface.IPv4Address` is added as an explicitly journaled `/32` address only when
  the owned adapter has no IPv4 address at all. Address-addition side effects, including routes
  Windows may create, are not modeled by the fake runner.
- Each IPv4 capture prefix is added on the Wintun adapter with next hop `0.0.0.0` and
  `CaptureRouteMetric`. IPv4 bypass prefixes use the single non-Wintun IPv4 default path with the
  lowest effective metric (`InterfaceMetric + RouteMetric`); next hop and interface come from that
  route, which must be Up and Connected. No candidate, an ambiguous minimum, an inactive path or a
  Wintun default path refuses the plan. Bypass routes are written before capture routes. Metric
  bounds are positive; route selection uses longest prefix, then effective metric.
- `PlatformTunPlan.BypassRoutes` IPv6 requirements are inert: no IPv6 capture route is installed and
  no IPv6 command is sent. An IPv6 interface address or IPv6 capture route is refused with
  operation `unsupported.ipv6`.
- DNS and NRPT, proxies, firewall and WFP, DHCP, adapter lifecycle, policy routing or multiple
  routing tables, network compartments, neighbor and path discovery, and IPv6 configuration are
  out of scope. Rule-based multi-path policy, non-default physical selection, and overlapping
  capture and IPv4 bypass prefixes are refused rather than approximated.

Safety and rollback behavior:

- Preparation refuses to add an IPv4 address when the adapter already has any IPv4 address, a
  capture prefix is already present on the Wintun adapter, a Wintun route overlaps a bypass prefix,
  the same bypass prefix is already on the selected physical interface, a competing route for a
  planned prefix has effective metric less than or equal to the planned route, or a more-specific
  route on another interface lies inside a planned prefix (longest-prefix selection wins regardless
  of metric). Missing interface records or inconsistent snapshots fail closed.
- Every snapshot cmdlet runs with terminating error handling. A failed query surfaces as
  `snapshot.read` rather than looking like empty state. MTU validity (`1..65535`) is enforced for
  the chosen TUN interface only, so a large unrelated interface MTU does not break parsing.
- The target path must be Up and Connected before an actual desired-state mutation. A scalar
  write whose current and target values are already equal is a no-op permitted even while the
  interface is inactive (including during rollback), because no new state is installed. Writes
  that restore an original scalar or remove an owned route or address also remain allowed while
  inactive, so rollback and recovery can clean up owned state.
- Resource keys encode the observed baseline and desired values (MTU and interface metric) or the
  exact route or address. A write may move only between the two allowed sides of that prepared
  resource and reads live state first. A concurrent foreign MTU, metric, route or address value is
  refused with typed `WindowsPlatformBackendException.Operation` values such as
  `write.mtu-collision`, `write.metric-collision`, `write.address-collision` and
  `write.route-collision`. The backend never replaces a foreign route or address.
- For this backend, `ReadAsync` is a baseline assertion for the coordinator's just-prepared key, not
  a general current-value query. It returns a scalar only while the live value still equals the
  baseline and returns null only while the prepared route or address baseline is still absent; the
  target must remain active. A changed value — including another writer setting the already-desired
  value — throws `read.mtu-collision`, `read.metric-collision`, `read.address-collision` or
  `read.route-collision`. The transaction manager therefore aborts `PrepareAsync` before persisting
  the journal.
- Route writes are idempotent and recheck effective-metric priority. An expected route is removed
  only while its full observed value matches the journal; an already removed resource is a no-op.
  The caller owns the durable journal and serialization. After restart the backend rereads the
  named state and compares it with the journal. The adapter alias is the resource identity: a
  journal must not span deleting and recreating that adapter.
- The backend returns the plan's ordered `PlatformChangeSet`; it does not install routes or commit
  a transaction itself. It provides no DNS, firewall, health checks or packet handling.

### Linux route adapter and transactions

`LinuxTunPlatformBackend` realizes a `PlatformTunPlan` produced by the SplitTun core against an
existing TUN link, normally opened by `LinuxTunDevice`. During `PrepareAsync` it performs a
read-only collision check and refuses to reuse an occupied capture table, a matching policy rule,
a pre-existing interface address, or a main-table route that sends a bypass prefix into the TUN
link. It changes only link MTU, link state, explicit host addresses, routes in its dedicated
capture table and its own policy rules. It does not replace main-table routes, write DNS, alter
other links or flush foreign state.

Bypass rules are added before the final dispatch rule, so capture becomes active only after bypass
protection exists. Writes and removals are idempotent and refuse to overwrite a changed or foreign
value. The adapter invokes an absolute `ip` executable through `ProcessStartInfo.ArgumentList` and
an argument vector. It never invokes a shell, interpolates command lines or invokes `sudo`;
`CommandRequest.Display` is diagnostic quoting only.

Kernel-managed IPv6 link-local addresses (`fe80::/10`) that Linux assigns when a TUN link comes up
are not treated as managed interface-address state: collision checks and readback ignore them,
`PrepareAsync` does not reject them, and rollback removes only the exact journaled lease address,
never the kernel link-local address. IPv4 and global IPv6 addresses remain collision-checked.

`ip rule show` and `ip route show` omit host prefix lengths: IPv4 `/32` and IPv6 `/128` selectors and
destinations print as bare addresses, and an all-address rule selector omits `to`. Rule readback and
comparison normalize selectors to that kernel-canonical form, while `ip rule add` keeps CIDR syntax;
rule writes also accept the CIDR-spelled equivalent from older journals. Route destination parsing
accepts both kernel bare host addresses and CIDR, so host capture routes and main-table host-route
collision checks round-trip and still fail closed on foreign state. Route readback returns the
canonical journal form (`prefix dev iface table N`) after matching either display form.

Defaults are capture table `51820`, bypass-rule priorities starting at `16000` and dispatch priority
`17000`. `LinuxPlatformOptions` may change these while preserving strict ordering constraints.
Callers should keep these resources exclusively owned while a transaction is active.

`PlatformTunTransactionManager` journals original resource values and drives prepare, apply,
explicit rollback and recovery. A failed or ambiguous write triggers reverse-order compensation
with cancellation disabled; an unsuccessful compensation is retained as
`Applying`/`RollingBack`/`RollbackFailed` for later `RecoverAsync`. `Applied` journals are left
active by recovery. These mechanics are shared with SplitTun and covered by in-memory tests.

`InMemoryPlatformJournalStore` is not crash-durable. A real deployment needs an atomic durable
store, one serialized owner for every process touching the same link and rules, and transactional
recovery before serving traffic. The manager does not arbitrate overlap between active
transactions; roll them back newest-first or enforce ownership. DNS configuration and kernel route
verification are outside this project.

The TUN interface is non-persistent and disappears when its owning process closes the device or
exits. Keep the device open until rollback has finished. Policy rules can outlive the process, so a
crash may leave rules referring to the dedicated table after the link is gone. A supervisor must run
recovery before sending traffic and reconcile a missing link; this backend does not recreate a
vanished TUN link. The missing-link condition remains an unresolved recovery journal, not a
successful restore.

## Security and boundaries

- The device wrappers are packet boundaries only: no TCP/UDP handling, policy, DNS, Fake-IP,
  firewall or forwarding. No host component is wired into these adapters in this repository.
- Windows routing is limited to the IPv4 subset above and to adapters the caller already owns.
  There is no live Windows route, MTU, address or DNS integration test and no production Layer-3
  claim. Successful fake-runner tests cover these finite-state rules only.
- The Wintun lookup guarantee applies to `wintun.dll` itself. Transitive imports follow normal
  operating-system loader rules, and neither the directory nor the DLL's signature is pinned.
- Both live integration suites are skip-by-default and were not run in the current validation.
  Never weaken host security settings or expose the host network to run the Linux harness.

## Verification and current status

```bash
dotnet test tests/TsubasaSharp.Tun.Tests/TsubasaSharp.Tun.Tests.csproj
```

The ordinary test project uses in-memory doubles for scripted native calls and `iproute2`
commands: it starts no `ip` process, opens no TUN device and changes no operating-system network
state. It covers native call ordering, errno and partial-write handling, cancellation and
disposal, packet boundaries, scripted platform changes, rollback and recovery, and command
construction. `WindowsTunPlatformBackendTests` uses `FakeWindowsPowerShellRunner`, which decodes
the generated script payload and maintains in-memory adapters, interfaces, addresses and routes; it
never starts PowerShell. Tests cover read-only preparation and ordering, apply, rollback and
idempotence, refused collisions and ambiguous paths, foreign changes, partial-apply compensation
and journal recovery, deterministic real-shape numeric-protocol and `NlMtu` fixtures, longest-prefix
conflict checks, inactive-path and pre-journal race refusals, failed snapshot queries and the fixed
command surface.

A single safe read-only snapshot probe ran the production backend's snapshot command through
Windows PowerShell 5.1 and then refused a deliberately nonexistent Wintun alias with
`interface.missing` rather than `snapshot.parse`. It validated real snapshot deserialization only.
The snapshot reader accepts numeric `Protocol` values and reads `NlMtu`; no live Windows MTU,
address or route write was performed.

On Windows, when the official DLL is available in the repository tree or through
`TS_TUN_WINTUN_DLL`, the ordinary suite loads it and attempts `WintunOpenAdapter` on a unique absent
adapter name. This probe asserts the translated open failure; it creates and configures nothing
and is skipped on other systems. The actual error code depends on the host.

### Opt-in live checks

The Linux kernel round-trip test is skipped unless explicitly enabled and is excluded on Windows.
It requires an accessible `/dev/net/tun` and `iproute2` (override the binary with
`TS_TUN_IP_PATH`). The test process must also be in a different network namespace and user
namespace from PID 1; otherwise its safety guard refuses before any device, command or socket
operation. A disposable-namespace example:

```sh
TS_TUN_RUN_LINUX_INTEGRATION=1 \
  unshare --user --map-root-user --net -- \
  dotnet test tests/TsubasaSharp.Tun.Tests/TsubasaSharp.Tun.Tests.csproj \
    --filter FullyQualifiedName~LinuxTunIntegrationTests
```

The harness opens a TUN device, assigns a synthetic host address, applies a split route in that
isolated namespace, sends one UDP datagram into the kernel, reads the emitted packet from TUN,
injects a reply and verifies delivery to the bound socket before rolling back. User namespaces or
`/dev/net/tun` may be unavailable in a container; do not weaken host security settings.

`WindowsWintunIntegrationTests` is skipped unless the process is on Windows, elevated, the
official DLL can be located, and `TS_TUN_RUN_WINDOWS_INTEGRATION=1` is set. From an elevated
PowerShell prompt:

```powershell
$env:TS_TUN_RUN_WINDOWS_INTEGRATION = "1"
# $env:TS_TUN_WINTUN_DLL = "C:\path\to\wintun.dll"
dotnet test tests/TsubasaSharp.Tun.Tests/TsubasaSharp.Tun.Tests.csproj `
  --filter FullyQualifiedName~WindowsWintunIntegrationTests
```

The Windows test creates a uniquely named adapter in `Create` mode with the minimum ring capacity,
writes one synthetic IPv4/UDP packet using documentation addresses, disposes the device and checks
that Wintun removed the created adapter. It does not configure addresses, routes or DNS. Do not
enable it on a production machine. Both live suites were skipped in the current validation: the
Windows adapter-creation test because the process was not elevated and the Linux round-trip test
because it was not running on Linux.

Remaining unverified: real Windows adapter creation and traffic, live interface configuration,
route, DNS and firewall integration, abrupt-exit cleanup, service lifecycle, performance, the
Linux backend on a live kernel, live macOS utun device behaviour, and any macOS route support (none
is implemented). The current validation covers the ordinary
suites, the non-creating real-DLL probe and the read-only snapshot probe; it does not establish a
production tunnel or data path.

## Related documentation

- [TsubasaSharp.SplitTun](../TsubasaSharp.SplitTun/README.md) — capture planning, protection policy
  and transaction contracts.
- [Architecture](../../docs/en/architecture.md) and [documentation index](../../docs/en/index.md).
