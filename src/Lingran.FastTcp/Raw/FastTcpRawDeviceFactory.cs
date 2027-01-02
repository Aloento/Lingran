using System.ComponentModel;
using Lingran.FastTcp.NativeIo;
using Lingran.FastTcp.WinDivert;

namespace Lingran.FastTcp.Raw;

/// <summary>Operating-system packet provider selected for an explicitly opted-in raw FastTCP endpoint.</summary>
public enum FastTcpRawPlatform
{
    Linux,
    Windows,
    Unsupported,
}

/// <summary>Stable error codes for raw FastTCP device configuration and provider startup failures.</summary>
public static class FastTcpRawDeviceErrorCodes
{
    public const string PlatformUnsupported = "fasttcp.raw.platform_unsupported";
    public const string LinuxTunInterfaceRequired = "fasttcp.raw.linux_tun_interface_required";
    public const string WinDivertSupplyRequired = "fasttcp.raw.windivert_supply_required";
    public const string WinDivertFilterRequired = "fasttcp.raw.windivert_filter_required";
    public const string PermissionDenied = "fasttcp.raw.permission_denied";
    public const string SupplyUnavailable = "fasttcp.raw.supply_unavailable";
    public const string ProviderOpenFailed = "fasttcp.raw.provider_open_failed";
}

/// <summary>A sanitized raw FastTCP device failure carrying a stable <see cref="Code"/> and optional native error.</summary>
public sealed class FastTcpRawDeviceException : Exception
{
    public FastTcpRawDeviceException(string code, string message, Exception? innerException = null)
        : base(message, innerException)
    {
        Code = code;
    }

    public string Code { get; }
}

/// <summary>
/// Explicit opt-in raw-packet device configuration. Linux requires an existing TUN interface name (the operator
/// creates the interface/routes and grants root or CAP_NET_ADMIN); Windows uses the bundled official WinDivert 2.2.2
/// x64 files unless an explicit directory/DLL is configured, and requires an elevated Administrator token. Windows
/// archives carry the verified DLL and driver; no provider is opened by default or able to run without its native
/// privilege. Providers are opened only by
/// <see cref="FastTcpRawDeviceFactory.Open"/>; configuration validation performs no I/O.
/// </summary>
public sealed class FastTcpRawDeviceOptions
{
    /// <summary>Existing Linux TUN interface name (for example tun0). Required when LinuxTun is selected.</summary>
    public string? LinuxTunInterface { get; init; }

    /// <summary>Optional explicit path to WinDivert.dll or to the directory containing it. When omitted on Windows,
    /// the verified WinDivert 2.2.2 x64 files beside the application (or in its 'windivert' subdirectory) are used.</summary>
    public string? WinDivertDllPath { get; init; }

    /// <summary>Optional WinDivert network-layer filter. Client and server composition derive a narrow filter from
    /// the endpoint addresses and ports when omitted; a catch-all filter is never selected automatically.</summary>
    public string? WinDivertFilter { get; init; }

    public short WinDivertPriority { get; init; }
    public ulong WinDivertFlags { get; init; }
    /// <summary>Validate official WinDivert 2.2.2 hashes and driver signature before loading (default true).</summary>
    public bool ValidateOfficialWinDivertSupply { get; init; } = true;
    public int WinDivertQueueCapacity { get; init; } = 1024;

    /// <summary>Returns a copy of these options with the given WinDivert filter and all other settings unchanged.</summary>
    public FastTcpRawDeviceOptions WithWinDivertFilter(string filter) => new()
    {
        LinuxTunInterface = LinuxTunInterface,
        WinDivertDllPath = WinDivertDllPath,
        WinDivertFilter = filter,
        WinDivertPriority = WinDivertPriority,
        WinDivertFlags = WinDivertFlags,
        ValidateOfficialWinDivertSupply = ValidateOfficialWinDivertSupply,
        WinDivertQueueCapacity = WinDivertQueueCapacity,
        ReceiveBatchSize = ReceiveBatchSize,
        PollMilliseconds = PollMilliseconds,
        NativeProviderFactory = NativeProviderFactory,
        PacketDeviceFactory = PacketDeviceFactory,
    };

    /// <summary>Maximum raw packets per adapter batch (1..4096).</summary>
    public int ReceiveBatchSize { get; init; } = 32;
    /// <summary>Poll interval in milliseconds for the native receive loop (1..60000).</summary>
    public int PollMilliseconds { get; init; } = 50;

    /// <summary>Test/embedding seam; when set it replaces the platform provider factory and no native provider is opened.</summary>
    public Func<INativePacketProvider>? NativeProviderFactory { get; init; }

    /// <summary>Test/embedding seam returning a ready provider-neutral packet device (for example the in-memory device network).
    /// When set no platform provider is opened; ownership of the returned device transfers to the caller.</summary>
    public Func<IFastTcpPacketDevice>? PacketDeviceFactory { get; init; }

    public static FastTcpRawPlatform CurrentPlatform =>
        OperatingSystem.IsLinux() ? FastTcpRawPlatform.Linux :
        OperatingSystem.IsWindows() ? FastTcpRawPlatform.Windows : FastTcpRawPlatform.Unsupported;

    /// <summary>Validates configuration without touching the filesystem, privileges, or native code.</summary>
    public void Validate(FastTcpRawPlatform? platform = null)
    {
        if (ReceiveBatchSize is < 1 or > 4096)
            throw new ArgumentOutOfRangeException(nameof(ReceiveBatchSize), ReceiveBatchSize, "ReceiveBatchSize must be in 1..4096.");
        if (PollMilliseconds is < 1 or > 60000)
            throw new ArgumentOutOfRangeException(nameof(PollMilliseconds), PollMilliseconds, "PollMilliseconds must be in 1..60000.");
        if (WinDivertQueueCapacity is < 1 or > 65536)
            throw new ArgumentOutOfRangeException(nameof(WinDivertQueueCapacity), WinDivertQueueCapacity, "WinDivertQueueCapacity must be in 1..65536.");
        if (NativeProviderFactory is not null || PacketDeviceFactory is not null) return;
        FastTcpRawPlatform resolved = platform ?? CurrentPlatform;
        switch (resolved)
        {
            case FastTcpRawPlatform.Linux:
                if (string.IsNullOrWhiteSpace(LinuxTunInterface))
                    throw new FastTcpRawDeviceException(FastTcpRawDeviceErrorCodes.LinuxTunInterfaceRequired,
                        "Raw FastTCP on Linux requires an explicit existing TUN interface name; nothing was opened.");
                if (LinuxTunInterface.Length > 15 || LinuxTunInterface.IndexOfAny(['/', '\\', ' ', '\t', '\r', '\n']) >= 0)
                    throw new ArgumentException("LinuxTunInterface must be a single interface name of at most 15 characters.", nameof(LinuxTunInterface));
                break;
            case FastTcpRawPlatform.Windows:
                break;
            default:
                throw new FastTcpRawDeviceException(FastTcpRawDeviceErrorCodes.PlatformUnsupported,
                    "Raw FastTCP native packet I/O is supported only on Linux (TUN) and Windows (WinDivert); nothing was opened.");
        }
    }

    /// <summary>Validates configuration and opens the selected native provider wrapped as an IFastTcpPacketDevice.</summary>
    public IFastTcpPacketDevice Open() => FastTcpRawDeviceFactory.Open(this);
}

/// <summary>Decodes operator-supplied FastTCP admission keys from base64, base64url, or hex text without logging values.</summary>
public static class FastTcpRawAdmissionKey
{
    /// <summary>Attempts to decode a key of at least <paramref name="minimumBytes"/> bytes; empty or malformed text fails closed.</summary>
    public static bool TryDecode(string? text, int minimumBytes, out byte[] key)
    {
        key = [];
        if (minimumBytes < 1) throw new ArgumentOutOfRangeException(nameof(minimumBytes));
        if (string.IsNullOrWhiteSpace(text)) return false;
        string value = text.Trim();
        bool hexPrefix = value.StartsWith("hex:", StringComparison.OrdinalIgnoreCase);
        bool base64Prefix = value.StartsWith("base64:", StringComparison.OrdinalIgnoreCase);
        if (base64Prefix) value = value["base64:".Length..];
        if (hexPrefix) value = value["hex:".Length..];
        if (!base64Prefix && value.Length >= minimumBytes * 2 && value.Length % 2 == 0)
        {
            bool hex = true;
            foreach (char c in value)
            {
                if (!Uri.IsHexDigit(c)) { hex = false; break; }
            }
            if (hex)
            {
                key = Convert.FromHexString(value);
                return key.Length >= minimumBytes;
            }
        }
        string normalized = value.Replace('-', '+').Replace('_', '/');
        int remainder = normalized.Length % 4;
        if (remainder == 2) normalized += "==";
        else if (remainder == 3) normalized += "=";
        else if (remainder != 0) return false;
        try { key = Convert.FromBase64String(normalized); }
        catch (FormatException) { return false; }
        return key.Length >= minimumBytes;
    }
}

/// <summary>Opens explicitly configured native packet devices with fail-closed, sanitized errors.</summary>
public static class FastTcpRawDeviceFactory
{
    public static IFastTcpPacketDevice Open(FastTcpRawDeviceOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        options.Validate();
        INativePacketProvider? provider = null;
        try
        {
            if (options.PacketDeviceFactory is not null)
            {
                return options.PacketDeviceFactory() ?? throw new InvalidOperationException("The packet device factory returned null.");
            }
            provider = options.NativeProviderFactory is not null
                ? options.NativeProviderFactory() ?? throw new InvalidOperationException("The native provider factory returned null.")
                : CreateProvider(options);
            return new NativePacketProviderFastTcpDevice(provider, options.ReceiveBatchSize, options.PollMilliseconds, ownsProvider: true);
        }
        catch (Exception exception)
        {
            if (provider is not null) { try { provider.Dispose(); } catch (Exception) { } }
            if (exception is FastTcpRawDeviceException raw) throw;
            throw MapOpenFailure(exception);
        }
    }

    private static INativePacketProvider CreateProvider(FastTcpRawDeviceOptions options)
    {
        if (OperatingSystem.IsLinux()) return new LinuxTunPacketProvider(options.LinuxTunInterface!);
        if (OperatingSystem.IsWindows())
        {
            if (string.IsNullOrWhiteSpace(options.WinDivertFilter))
            {
                throw new FastTcpRawDeviceException(FastTcpRawDeviceErrorCodes.WinDivertFilterRequired,
                    "Raw FastTCP on Windows requires a WinDivert filter; the configured endpoints could not be used to derive one and nothing was opened.");
            }
            string directory = WinDivertBundledSupply.ResolveDirectory(options.WinDivertDllPath, AppContext.BaseDirectory);
            return new WinDivertPacketProvider(new WinDivertPacketProviderOptions
            {
                DllPath = directory,
                Filter = options.WinDivertFilter,
                Priority = options.WinDivertPriority,
                Flags = options.WinDivertFlags,
                ValidateOfficialSupply = options.ValidateOfficialWinDivertSupply,
                QueueCapacity = options.WinDivertQueueCapacity,
            });
        }
        throw new PlatformNotSupportedException("Raw FastTCP native packet I/O requires Linux or Windows.");
    }

    private static FastTcpRawDeviceException MapOpenFailure(Exception exception) => exception switch
    {
        PlatformNotSupportedException => new FastTcpRawDeviceException(FastTcpRawDeviceErrorCodes.PlatformUnsupported,
            "Raw FastTCP native packet I/O is not supported on this platform; nothing was opened.", exception),
        WinDivertException { Win32Error: 5 } => PermissionDenied(exception),
        Win32Exception { NativeErrorCode: 5 } => PermissionDenied(exception),
        UnauthorizedAccessException => PermissionDenied(exception),
        FileNotFoundException or DirectoryNotFoundException or DllNotFoundException or BadImageFormatException
            => new FastTcpRawDeviceException(FastTcpRawDeviceErrorCodes.SupplyUnavailable,
                "The WinDivert supply could not be located or loaded; verify the explicit DLL directory or reinstall the Windows archive with the official files.", exception),
        WinDivertSupplyException => new FastTcpRawDeviceException(FastTcpRawDeviceErrorCodes.SupplyUnavailable,
            "The WinDivert supply could not be located or verified: " + exception.Message, exception),
        WinDivertException { Win32Error: 2 } => new FastTcpRawDeviceException(FastTcpRawDeviceErrorCodes.SupplyUnavailable,
            "WinDivert.dll was not found; nothing was opened.", exception),
        _ => new FastTcpRawDeviceException(FastTcpRawDeviceErrorCodes.ProviderOpenFailed,
            "The raw FastTCP native packet provider could not be opened (" + exception.GetType().Name + "); no fallback was started.", exception),
    };

    private static FastTcpRawDeviceException PermissionDenied(Exception exception) => new(
        FastTcpRawDeviceErrorCodes.PermissionDenied,
        "The raw FastTCP native packet provider was denied by the operating system (elevated Administrator token on Windows, or root/CAP_NET_ADMIN on Linux is required); nothing was opened.",
        exception);
}
