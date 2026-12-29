using System.Net;
using TsubasaSharp.Client.Net;
using TsubasaSharp.Entry;
using TsubasaSharp.SplitTun.Addressing;
using TsubasaSharp.SplitTun.Platform;
using TsubasaSharp.SplitTun.Protection;
using TsubasaSharp.SplitTun.Routing;
using TsubasaSharp.TcpStack;
using TsubasaSharp.Tun.Windows;
using TunDevice = TsubasaSharp.Tun.ITunDevice;

namespace TsubasaSharp.Tun.Host;

/// <summary>Lifecycle of one <see cref="WindowsTunHost"/>. A host is single-use.</summary>
public enum WindowsTunHostState
{
    Created,
    Starting,
    Running,
    Stopping,
    Stopped,
    Faulted,
}

/// <summary>Typed, sanitized failure from the Windows TUN host. <see cref="Exception.Message"/> contains no secrets or paths.</summary>
public sealed class WindowsTunHostException : Exception
{
    public WindowsTunHostException(string code, string message, Exception? innerException = null)
        : base(message, innerException)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(code);
        Code = code;
    }

    public string Code { get; }
}

/// <summary>A point-in-time status snapshot; nullable members are populated once the corresponding stage is active.</summary>
public sealed record WindowsTunHostStatus(
    WindowsTunHostState State,
    string? InterfaceName,
    int? Mtu,
    string? TransactionId,
    IReadOnlyList<IpPrefix> CaptureRoutes,
    IReadOnlyList<IpPrefix> BypassRoutes,
    PipelineSnapshot? Pipeline,
    TcpTerminatorStatistics? Tcp,
    string? LastCleanupErrorCode);

/// <summary>
/// Inputs for the smallest real Windows TUN host slice. Defaults open an existing Wintun adapter using
/// the Windows NetTCPIP backend and the official wintun.dll next to the executable; device, backend and
/// journal store are injectable so tests and embedders can run without administrator privileges.
/// </summary>
public sealed record WindowsTunHostOptions
{
    /// <summary>Existing or newly created Wintun adapter alias. Must be safe for both Wintun and the route backend.</summary>
    public string InterfaceName { get; init; } = "ts-tun0";

    /// <summary>MTU applied to the adapter and enforced by the packet boundary (576..65495).</summary>
    public int Mtu { get; init; } = 1500;

    /// <summary>Open an existing adapter (default) or create one. Creation requires elevation and the official Wintun driver.</summary>
    public WindowsTunAdapterMode AdapterMode { get; init; } = WindowsTunAdapterMode.OpenExisting;

    /// <summary>Optional absolute path to the official wintun.dll; null searches only next to the application.</summary>
    public string? WintunDllPath { get; init; }

    /// <summary>The /32 IPv4 address assigned to the TUN adapter by the journaled route transaction.</summary>
    public IPAddress TunnelIPv4Address { get; init; } = IPAddress.Parse("10.77.0.1");

    /// <summary>IPv4-only explicit capture configuration. Default/FullTunnel (dual stack) are rejected; use Split(0.0.0.0/0) for full IPv4.</summary>
    public required CaptureConfiguration Capture { get; init; }

    /// <summary>Actual live tunnel relay endpoints. They are always bypassed and at least one is required before Start.</summary>
    public IReadOnlyList<IPAddress> RelayEndpoints { get; init; } = [];

    /// <summary>Additional local interfaces to protect when the backend cannot enumerate them (for example injected non-Windows tests).</summary>
    public IReadOnlyList<LocalInterface> LocalInterfaces { get; init; } = [];

    /// <summary>OS-reserved prefixes that must stay outside TUN; never opt-in and never captured.</summary>
    public IReadOnlyList<IpPrefix> PlatformReservedPrefixes { get; init; } = [];

    /// <summary>Optional platform backend. Defaults to the live Windows NetTCPIP backend on Windows only.</summary>
    public ITunPlatformBackend? Backend { get; init; }

    /// <summary>Optional Wintun device opener. Defaults to <see cref="WindowsTunDevice.Open"/> on Windows only.</summary>
    public Func<WindowsTunOpenOptions, TunDevice>? OpenDevice { get; init; }

    /// <summary>Journal store for crash recovery and normal-exit rollback. Null uses a non-durable in-memory store.</summary>
    public IPlatformJournalStore? JournalStore { get; init; }

    /// <summary>Opens the policy-approved upstream flow for one numeric TCP flow accepted from TUN. Required.</summary>
    public required Func<IPEndPoint, IPEndPoint, CancellationToken, ValueTask<IEntryTcpFlow>> OpenTcpFlow { get; init; }

    /// <summary>Bounded TCP adapter options. Defaults are the VpnHood adapter defaults (512 packets / 2 MiB emit queue, 256 concurrent flows).</summary>
    public VpnHoodTcpTerminatorOptions? TcpOptions { get; init; }
}
