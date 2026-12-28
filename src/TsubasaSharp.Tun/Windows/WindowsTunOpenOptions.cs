namespace TsubasaSharp.Tun.Windows;

using LegacyTunDeviceOptions = TsubasaSharp.Tun.Primitives.TunDeviceOptions;
using LegacyWintunAdapterMode = TsubasaSharp.Tun.Primitives.WintunAdapterMode;

/// <summary>How a Windows Wintun adapter handle is obtained.</summary>
public enum WindowsTunAdapterMode
{
    /// <summary>Open an adapter that already exists (the default).</summary>
    OpenExisting = 0,

    /// <summary>Create a new adapter. This requires an elevated process and the official Wintun driver.</summary>
    Create = 1,
}

/// <summary>
/// Options for opening one Windows Wintun adapter and one session. They select the adapter, MTU boundary and Wintun
/// session; they never configure interface addresses, routes or DNS. The adapter's interface MTU is not changed by
/// this layer.
/// </summary>
public sealed record WindowsTunOpenOptions
{
    public const int MinimumMtu = 576;

    /// <summary>The largest MTU for which Mtu + 40 still fits in the Wintun 65535-byte IP packet limit.</summary>
    public const int MaximumMtu = 65495;

    /// <summary>WINTUN_MAX_IP_PACKET_SIZE; also the largest possible <see cref="WindowsTunDevice.MaxPacketBytes"/>.</summary>
    public const int MaximumWintunPacketBytes = 65535;

    public const int MinimumRingCapacity = 0x20000;
    public const int MaximumRingCapacity = 0x4000000;
    public const int DefaultRingCapacity = 0x400000;
    public const int MaximumNameLength = 127;

    public static readonly TimeSpan DefaultWriteBackpressureTimeout = TimeSpan.FromMilliseconds(250);

    /// <summary>Name of the Wintun adapter to open or create. Defaults to ts-tun0; 1 to 127 characters without control characters.</summary>
    public string? InterfaceName { get; init; } = "ts-tun0";

    /// <summary>The single-packet boundary. Reads allocate Mtu + 40 bytes and larger packets are rejected.</summary>
    public int Mtu { get; init; } = 1500;

    public WindowsTunAdapterMode Mode { get; init; } = WindowsTunAdapterMode.OpenExisting;

    /// <summary>Wintun tunnel type recorded when <see cref="Mode"/> is Create.</summary>
    public string TunnelType { get; init; } = "TsubasaSharp";

    /// <summary>Optional stable GUID requested from WintunCreateAdapter.</summary>
    public Guid? RequestedGuid { get; init; }

    /// <summary>Wintun session ring capacity: a power of two between 0x20000 and 0x4000000.</summary>
    public int RingCapacity { get; init; } = DefaultRingCapacity;

    /// <summary>Absolute path to the official wintun.dll. Null locates wintun.dll only next to the application; the current directory, PATH, or other default search paths are not used to find it. Transitive imports, if any, use normal OS native-loader rules.</summary>
    public string? WintunDllPath { get; init; }

    /// <summary>How long a write may wait for Wintun send-ring space before failing; zero means one attempt. Cancellation always wins.</summary>
    public TimeSpan WriteBackpressureTimeout { get; init; } = DefaultWriteBackpressureTimeout;

    internal void Validate()
    {
        ValidateName(InterfaceName, nameof(InterfaceName));
        ValidateName(TunnelType, nameof(TunnelType));

        if (Mtu is < MinimumMtu or > MaximumMtu)
        {
            throw new ArgumentOutOfRangeException(nameof(Mtu), Mtu, $"MTU must be between {MinimumMtu} and {MaximumMtu} so that Mtu + 40 fits in one 65535-byte Wintun IP packet.");
        }

        if (Mode is not (WindowsTunAdapterMode.OpenExisting or WindowsTunAdapterMode.Create))
        {
            throw new ArgumentOutOfRangeException(nameof(Mode), Mode, "Unknown Windows TUN adapter mode.");
        }

        if (RingCapacity < MinimumRingCapacity || RingCapacity > MaximumRingCapacity || (RingCapacity & (RingCapacity - 1)) != 0)
        {
            throw new ArgumentOutOfRangeException(nameof(RingCapacity), RingCapacity, $"Wintun ring capacity must be a power of two between 0x{MinimumRingCapacity:X} and 0x{MaximumRingCapacity:X}.");
        }

        if (WriteBackpressureTimeout < TimeSpan.Zero)
        {
            throw new ArgumentOutOfRangeException(nameof(WriteBackpressureTimeout), WriteBackpressureTimeout, "Write backpressure timeout must be zero or positive.");
        }

        if (WintunDllPath is not null)
        {
            if (string.IsNullOrWhiteSpace(WintunDllPath))
            {
                throw new ArgumentException("WintunDllPath must not be empty or whitespace; use null to load only the wintun.dll next to the application.", nameof(WintunDllPath));
            }

            if (WintunDllPath.Contains('\0'))
            {
                throw new ArgumentException("WintunDllPath must not contain a NUL character.", nameof(WintunDllPath));
            }

            if (!Path.IsPathFullyQualified(WintunDllPath))
            {
                throw new ArgumentException($"WintunDllPath must be an absolute path; got '{WintunDllPath}'.", nameof(WintunDllPath));
            }
        }
    }

    internal LegacyTunDeviceOptions ToLegacyOptions() => new()
    {
        InterfaceName = InterfaceName,
        WintunMode = Mode == WindowsTunAdapterMode.Create ? LegacyWintunAdapterMode.Create : LegacyWintunAdapterMode.OpenExisting,
        WintunTunnelType = TunnelType,
        WintunRequestedGuid = RequestedGuid,
        WintunRingCapacity = RingCapacity,
        WintunDllPath = WintunDllPath,
        WriteBackpressureTimeout = WriteBackpressureTimeout,
    };

    private static void ValidateName(string? name, string parameterName)
    {
        if (name is null)
        {
            throw new ArgumentException("A Windows Wintun name is required.", parameterName);
        }

        if (string.IsNullOrWhiteSpace(name))
        {
            throw new ArgumentException("A Windows Wintun name must not be empty or whitespace.", parameterName);
        }

        if (name.Length > MaximumNameLength)
        {
            throw new ArgumentException($"Windows Wintun names are limited to {MaximumNameLength} characters (MAX_ADAPTER_NAME - 1); got {name.Length}.", parameterName);
        }

        foreach (char value in name)
        {
            if (char.IsControl(value))
            {
                throw new ArgumentException("Windows Wintun names must not contain control characters.", parameterName);
            }
        }
    }
}
