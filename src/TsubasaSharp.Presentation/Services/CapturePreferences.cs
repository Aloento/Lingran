using System.Text;
using System.Text.Json;
using System.Runtime.InteropServices;
using System.Globalization;
using TsubasaSharp.Client.Core;

namespace TsubasaSharp.Presentation;

/// <summary>
/// Persisted capture preferences. <see cref="Mode"/> defaults to TUN on Windows, Linux and macOS: TUN is one
/// complete Layer 3 VPN over the latest raw-IP UDP transport; its host probes IPv6 automatically and installs
/// local leak-block routes when IPv6 is unavailable. System proxy uses the ordinary proxy with the
/// OS-supported proxy roles at one loopback mixed listener; none runs the ordinary proxy on loopback without
/// changing the system configuration. <see cref="ProxyProtocol"/> selects the local listener role where the
/// capture mode and OS can honour it. The remaining fields name and size the desktop TUN interface and choose its UDP path count; the
/// tun command always creates and removes its own adapter on Windows. No credential, token or password is
/// ever stored here.
/// </summary>
public sealed record CapturePreferences
{
    public ClientCaptureMode Mode { get; init; } = ClientCaptureMode.Tun;

    /// <summary>
    /// Listener role for the ordinary proxy: mixed serves HTTP and SOCKS5, http serves HTTP only and
    /// socks5 serves SOCKS5 only. System capture keeps the default mixed listener on every desktop;
    /// Windows can additionally use an HTTP-only listener because its backend programs only HTTP/HTTPS.
    /// Linux and macOS system backends also program SOCKS to the same endpoint and therefore require mixed.
    /// SOCKS5-only is never valid with system capture, and TUN ignores this preference.
    /// </summary>
    public ClientProxyProtocol ProxyProtocol { get; init; } = ClientProxyProtocol.Mixed;

    /// <summary>
    /// TUN interface MTU passed as <c>--mtu</c> when it differs from the raw-IP host default of 1380. Must be
    /// in <see cref="TunOptionValidation.MinimumMtu"/>..<see cref="TunOptionValidation.MaximumMtu"/> because
    /// the GUI leaves IPv6 probing enabled. The host reports the MTU it applied in its ready event.
    /// </summary>
    public int Mtu { get; init; } = TunOptionValidation.DefaultMtu;

    /// <summary>
    /// Number of UDP paths <c>tun</c> should open, passed as <c>--paths</c> when it differs from the host
    /// default of 1. Must be in <see cref="TunOptionValidation.MinimumPaths"/>..<see cref="TunOptionValidation.MaximumPaths"/>.
    /// </summary>
    public int Paths { get; init; } = TunOptionValidation.DefaultPaths;

    /// <summary>TUN interface name passed as <c>--interface</c> when it differs from this platform's default (tsubasa0 on Windows/Linux, utun on macOS).</summary>
    public string InterfaceName { get; init; } = TunOptionValidation.DefaultInterfaceNameFor(CurrentPlatform);

    /// <summary>Optional explicit wintun.dll path passed as <c>--wintun-dll</c>.</summary>
    public string WintunDllPath { get; init; } = string.Empty;

    /// <summary>Default fresh-install preferences for this desktop OS.</summary>
    public static CapturePreferences Default { get; } = DefaultForPlatform(CurrentPlatform);

    /// <summary>The desktop platform used to decide capture capabilities; tests may also supply a platform explicitly.</summary>
    public static OSPlatform CurrentPlatform =>
        OperatingSystem.IsWindows() ? OSPlatform.Windows :
        OperatingSystem.IsMacOS() ? OSPlatform.OSX :
        OperatingSystem.IsLinux() ? OSPlatform.Linux :
        OSPlatform.Create("Unknown");

    /// <summary>Whether the platform has a TUN capture host (Windows, Linux or macOS).</summary>
    public static bool IsModeSupported(ClientCaptureMode mode, OSPlatform platform)
    {
        if (!Enum.IsDefined(mode)) return false;
        return mode != ClientCaptureMode.Tun || platform == OSPlatform.Windows || platform == OSPlatform.Linux || platform == OSPlatform.OSX;
    }

    /// <summary>Fresh-install default: TUN where a host exists, otherwise system proxy.</summary>
    public static CapturePreferences DefaultForPlatform(OSPlatform platform) =>
        new()
        {
            Mode = IsModeSupported(ClientCaptureMode.Tun, platform) ? ClientCaptureMode.Tun : ClientCaptureMode.SystemProxy,
            InterfaceName = TunOptionValidation.DefaultInterfaceNameFor(platform),
        };

    /// <summary>
    /// Whether <paramref name="protocol"/> is valid for a capture <paramref name="mode"/> on <paramref name="platform"/>.
    /// Local-only capture supports every protocol; TUN ignores the selector and retains it for a later switch.
    /// System capture on Windows accepts mixed or HTTP-only; Linux, macOS and unknown platforms accept mixed only.
    /// </summary>
    public static bool IsProxyProtocolSupported(ClientProxyProtocol protocol, ClientCaptureMode mode, OSPlatform platform)
    {
        if (!Enum.IsDefined(protocol) || !Enum.IsDefined(mode)) return false;
        if (mode != ClientCaptureMode.SystemProxy) return true;
        return protocol switch
        {
            ClientProxyProtocol.Mixed => true,
            ClientProxyProtocol.HttpOnly => platform == OSPlatform.Windows,
            _ => false,
        };
    }

    /// <summary>
    /// Validates and normalizes stored preferences for a platform, replacing an unsupported mode with
    /// the platform default and migrating the generic interface default on macOS.
    /// </summary>
    public CapturePreferences NormalizeForPlatform(OSPlatform platform)
    {
        CapturePreferences normalized = Normalize();
        if (!IsProxyProtocolSupported(normalized.ProxyProtocol, normalized.Mode, platform))
            throw new ArgumentException("The selected local proxy protocol cannot be combined with this capture mode on this platform.", nameof(ProxyProtocol));
        string interfaceName = normalized.InterfaceName;
        if (platform == OSPlatform.OSX)
        {
            // Older builds persisted the generic Linux/Windows default on every platform. Migrate
            // that value to the macOS default; other names must be accepted by the utun host.
            if (string.Equals(interfaceName, TunOptionValidation.DefaultInterfaceName, StringComparison.Ordinal))
                interfaceName = TunOptionValidation.DefaultMacInterfaceName;
            if (!IsValidMacInterfaceName(interfaceName))
                throw new ArgumentException("macOS interface name must be utun, auto, or an explicit utun0..utun65534 unit without leading zeros.", nameof(InterfaceName));
        }
        return normalized with
        {
            Mode = IsModeSupported(normalized.Mode, platform) ? normalized.Mode : DefaultForPlatform(platform).Mode,
            InterfaceName = interfaceName,
        };
    }

    private static bool IsValidMacInterfaceName(string name)
    {
        if (name is "utun" or "auto") return true;
        if (!name.StartsWith("utun", StringComparison.Ordinal) || name.Length is <= 4 or > 14) return false;
        if (!int.TryParse(name.AsSpan(4), NumberStyles.None, CultureInfo.InvariantCulture, out int unit) || unit is < 0 or > 65534) return false;
        return string.Equals(name, "utun" + unit.ToString(CultureInfo.InvariantCulture), StringComparison.Ordinal);
    }

    /// <summary>Returns a trimmed, normalized copy and validates the Layer 3 TUN interface options.</summary>
    public CapturePreferences Normalize()
    {
        if (!Enum.IsDefined(Mode))
            throw new ArgumentException("Unsupported capture mode.", nameof(Mode));
        if (!Enum.IsDefined(ProxyProtocol))
            throw new ArgumentException("Unsupported local proxy protocol.", nameof(ProxyProtocol));
        if (Mode == ClientCaptureMode.SystemProxy && ProxyProtocol == ClientProxyProtocol.Socks5Only)
            throw new ArgumentException("A SOCKS5-only listener cannot back system proxy capture. Choose Mixed or keep the proxy local.", nameof(ProxyProtocol));
        if (Mtu is < TunOptionValidation.MinimumMtu or > TunOptionValidation.MaximumMtu)
            throw new ArgumentException($"MTU must be an integer from {TunOptionValidation.MinimumMtu} to {TunOptionValidation.MaximumMtu}.", nameof(Mtu));
        if (Paths is < TunOptionValidation.MinimumPaths or > TunOptionValidation.MaximumPaths)
            throw new ArgumentException($"UDP paths must be an integer from {TunOptionValidation.MinimumPaths} to {TunOptionValidation.MaximumPaths}.", nameof(Paths));
        string interfaceName = (InterfaceName ?? string.Empty).Trim();
        if (!TunOptionValidation.IsValidInterfaceName(interfaceName))
            throw new ArgumentException("Interface name must start with an ASCII letter or digit, contain only ASCII letters, digits, '_', '.' or '-', and be at most 15 characters.", nameof(InterfaceName));
        return this with
        {
            InterfaceName = interfaceName,
            WintunDllPath = NormalizePath(WintunDllPath, "wintun.dll path"),
        };
    }

    private static string NormalizePath(string? path, string label)
    {
        string value = (path ?? string.Empty).Trim();
        if (value.Contains('\0'))
            throw new ArgumentException($"{label} must not contain NUL characters.");
        return value;
    }
}

/// <summary>Whether an existing capture preferences document can be trusted for a capture launch.</summary>
public enum CapturePreferencesLoadStatus
{
    /// <summary>No file exists yet; the platform default is a fresh-install choice.</summary>
    Missing,
    /// <summary>The stored document parsed and validated.</summary>
    Valid,
    /// <summary>A file exists but is unreadable, oversized, malformed, or contains invalid values.</summary>
    Invalid,
}

/// <summary>A parsed capture preferences snapshot together with its persistence trust status.</summary>
public sealed record CapturePreferencesLoadResult(CapturePreferences Preferences, CapturePreferencesLoadStatus Status);

/// <summary>Persistence boundary for capture preferences.</summary>
public interface ICapturePreferencesStore
{
    CapturePreferences Load();
    void Save(CapturePreferences preferences);

    /// <summary>
    /// Loads preferences and reports whether an existing stored document was usable. Custom stores default to
    /// <see cref="CapturePreferencesLoadStatus.Valid"/> when <see cref="Load"/> returns; file-backed stores override
    /// this to distinguish a missing file from an unreadable or invalid one.
    /// </summary>
    CapturePreferencesLoadResult LoadWithStatus() => new(Load(), CapturePreferencesLoadStatus.Valid);
}

/// <summary>
/// File-backed capture preferences (JSON, version 1). <see cref="Load"/> is forgiving: a missing,
/// oversized, unreadable or malformed file yields <see cref="CapturePreferences.Default"/> for this platform.
/// <see cref="LoadWithStatus"/> additionally reports <see cref="CapturePreferencesLoadStatus.Invalid"/> so callers
/// can refuse a capture launch instead of treating a broken saved configuration as an intentional default.
/// <see cref="Save"/> validates input and writes the file atomically through a sibling temporary file.
/// </summary>
public sealed class FileCapturePreferencesStore : ICapturePreferencesStore
{
    public const string FileName = "capture.json";
    public const int MaximumBytes = 16 * 1024;
    private const int FormatVersion = 1;

    public FileCapturePreferencesStore(string filePath)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(filePath);
        FilePath = Path.GetFullPath(filePath);
    }

    public string FilePath { get; }

    public static FileCapturePreferencesStore CreateDefault() => new(Path.Combine(AppPaths.DataDirectory, FileName));

    public CapturePreferences Load() => LoadWithStatus().Preferences;

    /// <summary>
    /// Distinguishes an absent file (safe fresh-install default) from an existing file that is empty, oversized,
    /// unreadable or invalid. The latter returns the platform default as a fallback value with status Invalid;
    /// capture services must not launch from that fallback until the user explicitly saves valid preferences.
    /// </summary>
    public CapturePreferencesLoadResult LoadWithStatus()
    {
        try
        {
            if (Directory.Exists(FilePath)) return new(CapturePreferences.Default, CapturePreferencesLoadStatus.Invalid);
            var info = new FileInfo(FilePath);
            if (!info.Exists)
            {
                // A dangling link is an existing but unusable path, not an absent file. FileInfo.Exists can
                // also hide access failures; probe with an open so only a genuinely missing path is Missing.
                if (info.LinkTarget is not null) return new(CapturePreferences.Default, CapturePreferencesLoadStatus.Invalid);
                try
                {
                    using var probe = new FileStream(FilePath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
                }
                catch (Exception ex) when (ex is FileNotFoundException or DirectoryNotFoundException)
                {
                    return new(CapturePreferences.Default, CapturePreferencesLoadStatus.Missing);
                }
            }
            if (info.Length <= 0 || info.Length > MaximumBytes)
                return new(CapturePreferences.Default, CapturePreferencesLoadStatus.Invalid);
            string json = File.ReadAllText(FilePath, Encoding.UTF8);
            CapturePreferences? parsed = CapturePreferencesJson.TryDeserialize(json);
            return parsed is null
                ? new(CapturePreferences.Default, CapturePreferencesLoadStatus.Invalid)
                : new(parsed, CapturePreferencesLoadStatus.Valid);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or NotSupportedException)
        {
            return new(CapturePreferences.Default, CapturePreferencesLoadStatus.Invalid);
        }
    }

    public void Save(CapturePreferences preferences)
    {
        ArgumentNullException.ThrowIfNull(preferences);
        CapturePreferences normalized = preferences.Normalize();
        string json = CapturePreferencesJson.Serialize(normalized);
        if (Encoding.UTF8.GetByteCount(json) > MaximumBytes)
            throw new ArgumentException("Capture preferences exceed the supported size.", nameof(preferences));
        string? directory = Path.GetDirectoryName(FilePath);
        if (!string.IsNullOrEmpty(directory)) Directory.CreateDirectory(directory);
        string temporary = FilePath + "." + Guid.NewGuid().ToString("N") + ".tmp";
        try
        {
            File.WriteAllText(temporary, json, new UTF8Encoding(encoderShouldEmitUTF8Identifier: false));
            File.Move(temporary, FilePath, overwrite: true);
        }
        finally
        {
            try
            {
                if (File.Exists(temporary)) File.Delete(temporary);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
            }
        }
    }
}

/// <summary>Versioned JSON encoding for <see cref="CapturePreferences"/> (manual writer, trim/AOT-safe).</summary>
public static class CapturePreferencesJson
{
    public const int FormatVersion = 1;
    // Every file saved by the earlier normal-TUN GUI stored this MTU, even when the user never changed it.
    // The latest raw-IP host caps automatic-IPv6 sessions at 1380, so exactly that old default is migrated.
    private const int LegacyDefaultMtu = 1400;

    public static string Serialize(CapturePreferences preferences)
    {
        ArgumentNullException.ThrowIfNull(preferences);
        CapturePreferences normalized = preferences.Normalize();
        using var stream = new MemoryStream();
        using (var writer = new Utf8JsonWriter(stream))
        {
            writer.WriteStartObject();
            writer.WriteNumber("version", FormatVersion);
            writer.WriteString("mode", ToToken(normalized.Mode));
            writer.WriteString("proxyProtocol", ClientProxyProtocolRules.ToPreferenceToken(normalized.ProxyProtocol));
            writer.WriteNumber("mtu", normalized.Mtu);
            writer.WriteNumber("paths", normalized.Paths);
            writer.WriteString("interfaceName", normalized.InterfaceName);
            writer.WriteString("wintunDllPath", normalized.WintunDllPath);
            writer.WriteEndObject();
        }
        return Encoding.UTF8.GetString(stream.ToArray());
    }

    /// <summary>
    /// Parses and validates a stored document; returns null when the document must be ignored.
    /// Unknown properties are ignored; that includes the retired <c>createWintunAdapter</c> switch, which the
    /// latest tun command no longer accepts. A legacy file whose MTU is exactly the old default 1400 is
    /// migrated to the raw-IP host default 1380; any other value outside the current range fails validation.
    /// A missing <c>paths</c> property defaults to one path; values outside 1..16 fail validation.
    /// </summary>
    public static CapturePreferences? TryDeserialize(string json)
    {
        if (string.IsNullOrWhiteSpace(json)) return null;
        try
        {
            using JsonDocument document = JsonDocument.Parse(json, new JsonDocumentOptions
            {
                AllowTrailingCommas = false,
                CommentHandling = JsonCommentHandling.Disallow,
                MaxDepth = 8,
            });
            JsonElement root = document.RootElement;
            if (root.ValueKind != JsonValueKind.Object) return null;
            if (!root.TryGetProperty("version", out JsonElement version) || version.ValueKind != JsonValueKind.Number ||
                !version.TryGetInt32(out int parsedVersion) || parsedVersion != FormatVersion)
            {
                return null;
            }
            ClientCaptureMode mode = CapturePreferences.Default.Mode;
            if (root.TryGetProperty("mode", out JsonElement modeElement))
            {
                if (modeElement.ValueKind != JsonValueKind.String) return null;
                mode = modeElement.GetString() switch
                {
                    "tun" => ClientCaptureMode.Tun,
                    "systemProxy" => ClientCaptureMode.SystemProxy,
                    "none" => ClientCaptureMode.None,
                    _ => throw new FormatException("Unknown capture mode."),
                };
            }
            ClientProxyProtocol proxyProtocol = ClientProxyProtocol.Mixed;
            if (root.TryGetProperty("proxyProtocol", out JsonElement protocolElement))
            {
                if (protocolElement.ValueKind != JsonValueKind.String) return null;
                proxyProtocol = protocolElement.GetString() switch
                {
                    "mixed" => ClientProxyProtocol.Mixed,
                    "http" => ClientProxyProtocol.HttpOnly,
                    "socks5" => ClientProxyProtocol.Socks5Only,
                    _ => throw new FormatException("Unknown local proxy protocol."),
                };
            }
            int mtu = ReadInt32(root, "mtu", TunOptionValidation.DefaultMtu);
            if (mtu == LegacyDefaultMtu) mtu = TunOptionValidation.DefaultMtu;
            int paths = ReadInt32(root, "paths", TunOptionValidation.DefaultPaths);
            return new CapturePreferences
            {
                Mode = mode,
                ProxyProtocol = proxyProtocol,
                Mtu = mtu,
                Paths = paths,
                InterfaceName = ReadString(root, "interfaceName", TunOptionValidation.DefaultInterfaceNameFor(CapturePreferences.CurrentPlatform)),
                WintunDllPath = ReadString(root, "wintunDllPath", string.Empty),
            }.Normalize();
        }
        catch (Exception ex) when (ex is JsonException or FormatException or InvalidOperationException or ArgumentException)
        {
            return null;
        }
    }

    // A missing property keeps its default. A property that is present with the wrong JSON type is
    // corrupt input, not an omission. Properties this build does not know are ignored on purpose.
    private static string ReadString(JsonElement root, string name, string fallback)
    {
        if (!root.TryGetProperty(name, out JsonElement element)) return fallback;
        if (element.ValueKind != JsonValueKind.String)
            throw new FormatException($"Property '{name}' must be a string.");
        return element.GetString() ?? throw new FormatException($"Property '{name}' must be a string.");
    }

    private static int ReadInt32(JsonElement root, string name, int fallback)
    {
        if (!root.TryGetProperty(name, out JsonElement element)) return fallback;
        if (element.ValueKind != JsonValueKind.Number || !element.TryGetInt32(out int value))
            throw new FormatException($"Property '{name}' must be a 32-bit integer.");
        return value;
    }

    public static string ToToken(ClientCaptureMode mode) => mode switch
    {
        ClientCaptureMode.Tun => "tun",
        ClientCaptureMode.SystemProxy => "systemProxy",
        ClientCaptureMode.None => "none",
        _ => throw new ArgumentOutOfRangeException(nameof(mode)),
    };
}

/// <summary>Result of asking the desktop shell to relaunch itself with elevated privileges.</summary>
public sealed record ElevationRequestResult(bool Succeeded, string? ErrorMessage)
{
    public static ElevationRequestResult Success { get; } = new(true, null);
    public static ElevationRequestResult Failed(string message) => new(false, message);
}

/// <summary>Platform privilege boundary: detects elevation and requests an elevated relaunch of the GUI.</summary>
public interface ICaptureElevationService
{
    bool IsElevated { get; }
    Task<ElevationRequestResult> RequestElevationAsync(CancellationToken ct = default);
}

/// <summary>Stable message used when TUN is started without the required privileges.</summary>
public static class TunElevationMessages
{
    public const string Required =
        "TUN capture requires administrator privileges. Restart Tsubasa-Sharp as administrator (Windows), with sudo or as root (Linux), or approve the elevation prompt, then start again.";

    public const string LaunchFailed =
        "Administrator elevation was cancelled or failed. TUN capture needs administrator privileges; restart the application as administrator and try again.";

    public const string AlreadyElevated = "Tsubasa-Sharp is already running with administrator privileges.";
}

/// <summary>
/// Capture-mode control exposed by the desktop session service. The settings page uses it to choose
/// TUN (default), system proxy or no capture, to edit persisted TUN options, and to request elevation.
/// </summary>
public interface ICaptureModeSessionControl
{
    CapturePreferences Preferences { get; }
    bool IsElevated { get; }
    /// <summary>Whether this desktop platform has a TUN host (Windows, Linux and macOS).</summary>
    bool IsTunSupported { get; }
    /// <summary>True while an existing capture.json could not be read or validated; capture launches must fail closed until valid settings are saved.</summary>
    bool HasInvalidStoredPreferences { get; }
    Task<ClientCaptureControlResult> SetCaptureModeAsync(ClientCaptureMode mode, CancellationToken ct = default);
    Task<ClientCaptureControlResult> UpdateCapturePreferencesAsync(CapturePreferences preferences, CancellationToken ct = default);
    /// <summary>Whether the protocol selector can be used for the mode on this desktop and with the current system proxy backend.</summary>
    bool IsProxyProtocolSupported(ClientProxyProtocol protocol, ClientCaptureMode mode);
    Task<ElevationRequestResult> RequestElevationAsync(CancellationToken ct = default);
}

/// <summary>How the active raw-IP TUN session handles IPv6, as reported by the child control stream.</summary>
public enum TunIpv6Status
{
    /// <summary>IPv6 is active inside the tunnel: the host reached the gateway with a local ICMPv6 echo probe.</summary>
    Active,
    /// <summary>IPv6 is blocked with local leak-block routes because automatic probing did not confirm reachability.</summary>
    Blocked,
    /// <summary>IPv6 probing is off and the host installed local leak-block routes.</summary>
    Disabled,
}

/// <summary>
/// Facts reported by the running desktop raw-IP TUN session. The ready event supplies the interface, IPv6
/// outcome, MTU, backend, carrier transport, post-quantum marker, server endpoint and Layer 3 marker; each
/// stats event refreshes the packet counters. This is the child's own report: the host probes IPv6 through
/// the tunnel gateway itself and does not negotiate IPv6 capabilities with the server.
/// </summary>
/// <param name="InterfaceName">The TUN interface the host created (for example tsubasa0 or utun3).</param>
/// <param name="Ipv6Active">True only when the host reports IPv6 active after a successful gateway probe; otherwise the host blocks IPv6 locally.</param>
/// <param name="Ipv6Mode">The IPv6 policy reported by the host: auto (the only mode the GUI requests), off or require.</param>
/// <param name="Ipv6Status">Whether the host reports IPv6 active, blocked locally, or disabled.</param>
/// <param name="Mtu">The MTU the host applied to the TUN interface.</param>
/// <param name="Backend">Data-plane backend token from the ready event (the latest tun command reports raw-ip-udp).</param>
/// <param name="Transport">Carrier transport token from the ready event (for example udp).</param>
/// <param name="PostQuantum">Whether the host reported post-quantum key exchange.</param>
/// <param name="Server">Server endpoint the host connected to, or empty when it did not report one.</param>
/// <param name="IsLayer3">Whether the host explicitly reported a Layer 3 tunnel as active.</param>
public sealed record TunSessionStatus(
    string InterfaceName,
    bool Ipv6Active,
    string Ipv6Mode,
    TunIpv6Status Ipv6Status,
    int Mtu,
    string Backend,
    string Transport,
    bool PostQuantum,
    string Server,
    bool IsLayer3)
{
    /// <summary>IPv4/IPv6-agnostic packets delivered from the TUN interface to the tunnel by the latest stats event.</summary>
    public long PacketsUp { get; init; }
    /// <summary>Packets delivered from the tunnel to the TUN interface by the latest stats event.</summary>
    public long PacketsDown { get; init; }
    /// <summary>IPv6 packets dropped by the local leak-block routes and reported by the latest stats event.</summary>
    public long Ipv6BlockedPackets { get; init; }
    /// <summary>Packets dropped by the tunnel host and reported by the latest stats event.</summary>
    public long DroppedPackets { get; init; }
}

/// <summary>Optional control-surface extension exposing raw-IP TUN facts beyond the common capture snapshot.</summary>
public interface ITunSessionStatusSource
{
    /// <summary>Details of the active Layer 3 session, or null while no tunnel is connected.</summary>
    TunSessionStatus? TunStatus { get; }
}
