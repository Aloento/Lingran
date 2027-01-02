using System.Net;
using Lingran.StreamCore;

namespace Lingran.FastTcp.Appearance;

/// <summary>
/// Default public deployment profile for the FastTCP appearance carrier. It always pairs the
/// carrier with a real cover backend (normally the local Kestrel CoverServer TLS listener), keeps
/// standard OS SYN/SYN-ACK templates with no custom TCP option (no legacy kind-253 token), enables
/// the keyed outer TLS-record look only as passive DPI noise reduction, and sizes the StreamCore
/// protocol to the resulting MTU budget (1408 bytes, or 1396 with TCP timestamps). The static HTTP
/// cover responder is never reachable in this profile.
/// </summary>
public static class FastTcpAppearancePublicProfile
{
    public const int SymbolBytesDefault = FastTcpStreamCoreGeometry.RecordLookSymbolBytes;
    public const int SymbolBytesWithTimestamps = FastTcpStreamCoreGeometry.RecordLookSymbolBytesWithTimestamps;

    /// <summary>OS template of the machine hosting the listener.</summary>
    public static FastTcpAppearanceOsTemplate CurrentPlatformTemplate =>
        OperatingSystem.IsWindows() ? FastTcpAppearanceOsTemplate.Windows : FastTcpAppearanceOsTemplate.Linux;

    public static FastTcpAppearanceServerOptions CreateServerOptions(
        IPEndPoint listenEndPoint,
        byte[] admissionKey,
        IFastTcpCoverBackend coverBackend,
        FastTcpAppearanceOsTemplate? osTemplate = null,
        int mtuBytes = FastTcpTlsRecordLook.StandardMtuBytes,
        bool enableTcpTimestamps = false,
        IReadOnlySet<int>? allowedDestinationPorts = null,
        TimeProvider? timeProvider = null,
        int maxPendingSessions = 64,
        int maxCoverSessions = 64,
        int maxPendingPerIp = 8,
        TimeSpan? pendingFlowTimeout = null,
        TimeSpan? coverProxyIdleTimeout = null,
        FastTcpBootstrapTokenAuthority? bootstrapTokens = null)
    {
        ArgumentNullException.ThrowIfNull(listenEndPoint);
        ArgumentNullException.ThrowIfNull(admissionKey);
        ArgumentNullException.ThrowIfNull(coverBackend);
        if (admissionKey.Length < 16) throw new ArgumentException("AdmissionKey must be at least 16 bytes.", nameof(admissionKey));
        FastTcpAppearanceServerOptions options = new()
        {
            ListenEndPoint = listenEndPoint,
            AdmissionKey = admissionKey.ToArray(),
            // Public profile: tokenless OS-shaped SYN, keyed record look for passive noise only,
            // real cover backend mandatory, no static fallback, no legacy option 253.
            RequireAdmission = false,
            EnableCover = true,
            RequireRealCoverBackend = true,
            EnableTlsRecordLook = true,
            CoverBackend = coverBackend,
            OsTemplate = osTemplate ?? CurrentPlatformTemplate,
            MtuBytes = mtuBytes,
            EnableTcpTimestamps = enableTcpTimestamps,
            AllowedDestinationPorts = allowedDestinationPorts,
            TimeProvider = timeProvider ?? TimeProvider.System,
            MaxPendingSessions = maxPendingSessions,
            MaxCoverSessions = maxCoverSessions,
            MaxPendingPerIp = maxPendingPerIp,
            PendingFlowTimeout = pendingFlowTimeout ?? TimeSpan.FromSeconds(15),
            CoverProxyIdleTimeout = coverProxyIdleTimeout ?? TimeSpan.FromSeconds(30),
            BootstrapTokens = bootstrapTokens,
        };
        options.Validate();
        return options;
    }

    public static FastTcpAppearanceServerOptions CreateServerOptions(
        IPEndPoint listenEndPoint,
        byte[] admissionKey,
        string coverHost,
        int coverPort,
        FastTcpAppearanceOsTemplate? osTemplate = null,
        int mtuBytes = FastTcpTlsRecordLook.StandardMtuBytes,
        bool enableTcpTimestamps = false,
        IReadOnlySet<int>? allowedDestinationPorts = null,
        TimeProvider? timeProvider = null,
        FastTcpBootstrapTokenAuthority? bootstrapTokens = null)
        => CreateServerOptions(listenEndPoint, admissionKey, new TcpFastTcpCoverBackend(coverHost, coverPort), osTemplate,
            mtuBytes, enableTcpTimestamps, allowedDestinationPorts, timeProvider, bootstrapTokens: bootstrapTokens);

    public static FastTcpAppearanceClientOptions CreateClientOptions(
        IPAddress localAddress,
        IPEndPoint serverEndPoint,
        byte[] admissionKey,
        FastTcpAppearanceOsTemplate? osTemplate = null,
        int mtuBytes = FastTcpTlsRecordLook.StandardMtuBytes,
        bool enableTcpTimestamps = false,
        TimeProvider? timeProvider = null,
        string? bootstrapToken = null)
    {
        ArgumentNullException.ThrowIfNull(localAddress);
        ArgumentNullException.ThrowIfNull(serverEndPoint);
        ArgumentNullException.ThrowIfNull(admissionKey);
        if (admissionKey.Length < 16) throw new ArgumentException("AdmissionKey must be at least 16 bytes.", nameof(admissionKey));
        FastTcpAppearanceClientOptions options = new()
        {
            LocalAddress = localAddress,
            ServerEndPoint = serverEndPoint,
            AdmissionKey = admissionKey.ToArray(),
            SendSynAdmissionToken = false,
            EnableTlsRecordLook = true,
            OsTemplate = osTemplate ?? CurrentPlatformTemplate,
            MtuBytes = mtuBytes,
            EnableTcpTimestamps = enableTcpTimestamps,
            TimeProvider = timeProvider ?? TimeProvider.System,
            BootstrapToken = bootstrapToken,
        };
        options.Validate();
        return options;
    }

    /// <summary>Builds a StreamCore protocol config whose symbol size is coupled to the public profile geometry (1408, or 1396 with TCP timestamps at MTU 1500).</summary>
    public static ProtocolConfig CreateProtocolConfig(FastTcpAppearanceServerOptions options, Func<int, ProtocolConfig> build)
    {
        ArgumentNullException.ThrowIfNull(options);
        return options.CreateSessionProtocolConfig(build);
    }
}
