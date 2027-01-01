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
public static class FakeTcpAppearancePublicProfile
{
    public const int SymbolBytesDefault = FakeTcpStreamCoreGeometry.RecordLookSymbolBytes;
    public const int SymbolBytesWithTimestamps = FakeTcpStreamCoreGeometry.RecordLookSymbolBytesWithTimestamps;

    /// <summary>OS template of the machine hosting the listener.</summary>
    public static FakeTcpAppearanceOsTemplate CurrentPlatformTemplate =>
        OperatingSystem.IsWindows() ? FakeTcpAppearanceOsTemplate.Windows : FakeTcpAppearanceOsTemplate.Linux;

    public static FakeTcpAppearanceServerOptions CreateServerOptions(
        IPEndPoint listenEndPoint,
        byte[] admissionKey,
        IFakeTcpCoverBackend coverBackend,
        FakeTcpAppearanceOsTemplate? osTemplate = null,
        int mtuBytes = FakeTcpTlsRecordLook.StandardMtuBytes,
        bool enableTcpTimestamps = false,
        IReadOnlySet<int>? allowedDestinationPorts = null,
        TimeProvider? timeProvider = null,
        int maxPendingSessions = 64,
        int maxCoverSessions = 64,
        int maxPendingPerIp = 8,
        TimeSpan? pendingFlowTimeout = null,
        TimeSpan? coverProxyIdleTimeout = null,
        FakeTcpBootstrapTokenAuthority? bootstrapTokens = null)
    {
        ArgumentNullException.ThrowIfNull(listenEndPoint);
        ArgumentNullException.ThrowIfNull(admissionKey);
        ArgumentNullException.ThrowIfNull(coverBackend);
        if (admissionKey.Length < 16) throw new ArgumentException("AdmissionKey must be at least 16 bytes.", nameof(admissionKey));
        FakeTcpAppearanceServerOptions options = new()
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

    public static FakeTcpAppearanceServerOptions CreateServerOptions(
        IPEndPoint listenEndPoint,
        byte[] admissionKey,
        string coverHost,
        int coverPort,
        FakeTcpAppearanceOsTemplate? osTemplate = null,
        int mtuBytes = FakeTcpTlsRecordLook.StandardMtuBytes,
        bool enableTcpTimestamps = false,
        IReadOnlySet<int>? allowedDestinationPorts = null,
        TimeProvider? timeProvider = null,
        FakeTcpBootstrapTokenAuthority? bootstrapTokens = null)
        => CreateServerOptions(listenEndPoint, admissionKey, new TcpFakeTcpCoverBackend(coverHost, coverPort), osTemplate,
            mtuBytes, enableTcpTimestamps, allowedDestinationPorts, timeProvider, bootstrapTokens: bootstrapTokens);

    public static FakeTcpAppearanceClientOptions CreateClientOptions(
        IPAddress localAddress,
        IPEndPoint serverEndPoint,
        byte[] admissionKey,
        FakeTcpAppearanceOsTemplate? osTemplate = null,
        int mtuBytes = FakeTcpTlsRecordLook.StandardMtuBytes,
        bool enableTcpTimestamps = false,
        TimeProvider? timeProvider = null,
        string? bootstrapToken = null)
    {
        ArgumentNullException.ThrowIfNull(localAddress);
        ArgumentNullException.ThrowIfNull(serverEndPoint);
        ArgumentNullException.ThrowIfNull(admissionKey);
        if (admissionKey.Length < 16) throw new ArgumentException("AdmissionKey must be at least 16 bytes.", nameof(admissionKey));
        FakeTcpAppearanceClientOptions options = new()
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
    public static ProtocolConfig CreateProtocolConfig(FakeTcpAppearanceServerOptions options, Func<int, ProtocolConfig> build)
    {
        ArgumentNullException.ThrowIfNull(options);
        return options.CreateSessionProtocolConfig(build);
    }
}
