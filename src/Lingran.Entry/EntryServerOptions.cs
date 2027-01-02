using System.Net;
using System.Net.Sockets;
using Lingran.Entry.Authentication;

namespace Lingran.Entry;

/// <summary>
/// Listener, admission, handshake and relay limits. The default is a loopback-only mixed-entry
/// listener on port 7890. Sharing the listener with a LAN requires explicit opt-in, an explicit
/// source allow list and a credential verifier; the server refuses to start if any is missing.
/// </summary>
public sealed class EntryServerOptions
{
    /// <summary>The default mixed SOCKS5 and HTTP CONNECT local port.</summary>
    public const int DefaultMixedPort = 7890;

    /// <summary>The documented default port for a separately enabled LAN-shared entry.</summary>
    public const int DefaultLanSharePort = 7891;

    /// <summary>The TCP endpoint to listen on. Defaults to 127.0.0.1:7890.</summary>
    public IPEndPoint ListenEndPoint { get; init; } = new(IPAddress.Loopback, DefaultMixedPort);

    /// <summary>
    /// Enables binding a non-loopback endpoint. When true both <see cref="AllowedSources"/> and
    /// <see cref="CredentialVerifier"/> must be set, otherwise server construction fails.
    /// </summary>
    public bool AllowLan { get; init; }

    /// <summary>
    /// When false, SOCKS5 UDP ASSOCIATE is answered with command-not-supported and no UDP socket is bound.
    /// TCP CONNECT and HTTP CONNECT are unaffected. Defaults to true to preserve the entry server contract.
    /// </summary>
    public bool AllowUdpAssociate { get; init; } = true;

    /// <summary>
    /// Verifier for offered SOCKS5 RFC 1929 and HTTP Basic credentials. With a verifier set,
    /// authentication is mandatory for every connection. Without one, only loopback listeners
    /// are allowed because <see cref="AllowLan"/> cannot be true.
    /// </summary>
    public IEntryCredentialVerifier? CredentialVerifier { get; init; }

    /// <summary>
    /// Explicit allow list for TCP peers and UDP datagram sources. Null means loopback only.
    /// This property is required when <see cref="AllowLan"/> is true.
    /// </summary>
    public EntrySourceAcl? AllowedSources { get; init; }

    /// <summary>Maximum admitted connections across all sources. Defaults to 512.</summary>
    public int MaxConnections { get; init; } = 512;

    /// <summary>Maximum admitted connections from one normalized source address. Defaults to 64.</summary>
    public int MaxConnectionsPerSource { get; init; } = 64;

    /// <summary>Per-connection client-to-remote byte limit per second. Zero means unlimited.</summary>
    public long MaxUploadBytesPerSecond { get; init; }

    /// <summary>Per-connection remote-to-client byte limit per second. Zero means unlimited.</summary>
    public long MaxDownloadBytesPerSecond { get; init; }

    /// <summary>Timeout for the protocol handshake, authentication and first dispatch. Defaults to 30 seconds.</summary>
    public TimeSpan HandshakeTimeout { get; init; } = TimeSpan.FromSeconds(30);

    /// <summary>Maximum size in bytes of the HTTP CONNECT request line and headers. Defaults to 16 KiB.</summary>
    public int MaxHttpHeaderBytes { get; init; } = 16 * 1024;

    /// <summary>Maximum concurrently active UDP destinations inside one association. Defaults to 32.</summary>
    public int MaxUdpFlowsPerAssociation { get; init; } = 32;

    /// <summary>Maximum size in bytes of one SOCKS5 UDP datagram, including its UDP header. Defaults to 65507 bytes.</summary>
    public int MaxUdpDatagramBytes { get; init; } = 65507;

    /// <summary>Size of the per-connection relay buffers. Defaults to 16 KiB.</summary>
    public int RelayBufferSize { get; init; } = 16 * 1024;
    /// <summary>Optional fixed kernel socket buffer size (bytes) applied to accepted local proxy TCP connections; 0 keeps the OS default. Bounding this buffer prevents multiple megabytes of loopback TCP backlog from hiding application backpressure.</summary>
    public int AcceptedSocketBufferBytes { get; init; } = 0;
    /// <summary>Optional receive-only kernel socket buffer size (bytes) for accepted local proxy TCP connections; 0 falls back to <see cref="AcceptedSocketBufferBytes"/>. A smaller receive window lets the OS apply backpressure to the local application instead of absorbing warm-up bursts into loopback buffers.</summary>
    public int AcceptedReceiveBufferBytes { get; init; } = 0;
    /// <summary>Optional larger accepted-socket receive buffer applied after the initial startup backpressure period; 0 disables the staged ramp.</summary>
    public int AcceptedReceiveBufferSteadyBytes { get; init; } = 0;
    /// <summary>Delay before applying <see cref="AcceptedReceiveBufferSteadyBytes"/>; must be positive when the steady buffer is configured.</summary>
    public int AcceptedReceiveBufferRampMilliseconds { get; init; } = 0;
    /// <summary>Minimum locally forwarded upload bytes before applying the steady receive buffer; 0 disables the byte gate.</summary>
    public int AcceptedReceiveBufferRampAfterBytes { get; init; } = 0;

    internal EntrySourceAcl EffectiveAllowedSources => AllowedSources ?? EntrySourceAcl.Loopback;

    internal void Validate()
    {
        if (ListenEndPoint is null)
            throw new ArgumentException("A listen endpoint is required.", nameof(ListenEndPoint));
        if (ListenEndPoint.Address is null
            || ListenEndPoint.AddressFamily is not (AddressFamily.InterNetwork or AddressFamily.InterNetworkV6))
        {
            throw new ArgumentException("The listen endpoint must be IPv4 or IPv6.", nameof(ListenEndPoint));
        }

        if (!EntrySourceAcl.IsLoopback(ListenEndPoint.Address) && !AllowLan)
        {
            throw new ArgumentException(
                "A non-loopback listen endpoint requires AllowLan, an explicit source allow list and a credential verifier.",
                nameof(ListenEndPoint));
        }

        if (AllowLan)
        {
            if (AllowedSources is null)
                throw new ArgumentException("LAN sharing requires an explicit source allow list.", nameof(AllowedSources));
            if (CredentialVerifier is null)
                throw new ArgumentException("LAN sharing requires authentication through a credential verifier.", nameof(CredentialVerifier));
        }

        RequireRange(MaxConnections, 1, 1_000_000, nameof(MaxConnections));
        RequireRange(MaxConnectionsPerSource, 1, 1_000_000, nameof(MaxConnectionsPerSource));
        RequireRange(MaxHttpHeaderBytes, 512, 1024 * 1024, nameof(MaxHttpHeaderBytes));
        RequireRange(MaxUdpFlowsPerAssociation, 1, 1024, nameof(MaxUdpFlowsPerAssociation));
        RequireRange(MaxUdpDatagramBytes, 512, 65507, nameof(MaxUdpDatagramBytes));
        RequireRange(RelayBufferSize, 512, 1024 * 1024, nameof(RelayBufferSize));
        if (AcceptedSocketBufferBytes != 0) RequireRange(AcceptedSocketBufferBytes, 4096, 16 * 1024 * 1024, nameof(AcceptedSocketBufferBytes));
        if (AcceptedReceiveBufferBytes != 0) RequireRange(AcceptedReceiveBufferBytes, 4096, 16 * 1024 * 1024, nameof(AcceptedReceiveBufferBytes));
        if (AcceptedReceiveBufferSteadyBytes != 0) RequireRange(AcceptedReceiveBufferSteadyBytes, 4096, 16 * 1024 * 1024, nameof(AcceptedReceiveBufferSteadyBytes));
        if (AcceptedReceiveBufferRampMilliseconds != 0) RequireRange(AcceptedReceiveBufferRampMilliseconds, 1, 60_000, nameof(AcceptedReceiveBufferRampMilliseconds));
        if (AcceptedReceiveBufferRampAfterBytes != 0) RequireRange(AcceptedReceiveBufferRampAfterBytes, 4096, 256 * 1024 * 1024, nameof(AcceptedReceiveBufferRampAfterBytes));
        if (AcceptedReceiveBufferSteadyBytes != 0 && AcceptedReceiveBufferRampMilliseconds == 0 && AcceptedReceiveBufferRampAfterBytes == 0)
            throw new ArgumentOutOfRangeException(nameof(AcceptedReceiveBufferRampMilliseconds), "A receive-buffer ramp trigger (delay or forwarded-byte threshold) is required when a steady receive buffer is configured.");
        if (AcceptedReceiveBufferSteadyBytes != 0 && AcceptedReceiveBufferSteadyBytes < AcceptedReceiveBufferBytes)
            throw new ArgumentOutOfRangeException(nameof(AcceptedReceiveBufferSteadyBytes), "The steady receive buffer must not be smaller than the initial receive buffer.");
        if (MaxUploadBytesPerSecond < 0)
            throw new ArgumentOutOfRangeException(nameof(MaxUploadBytesPerSecond));
        if (MaxDownloadBytesPerSecond < 0)
            throw new ArgumentOutOfRangeException(nameof(MaxDownloadBytesPerSecond));
        if (HandshakeTimeout <= TimeSpan.Zero)
            throw new ArgumentOutOfRangeException(nameof(HandshakeTimeout));
    }

    private static void RequireRange(int value, int minimum, int maximum, string name)
    {
        if (value < minimum || value > maximum)
            throw new ArgumentOutOfRangeException(name, value, "The value is outside the supported range.");
    }
}
