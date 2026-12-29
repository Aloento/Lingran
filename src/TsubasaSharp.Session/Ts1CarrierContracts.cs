using TsubasaSharp.TS1;

namespace TsubasaSharp.Session;

/// <summary>The transport carrying TS1 packets. QUIC is the default; T1 is TLS 1.3 over HTTP/2.</summary>
public enum Ts1CarrierKind
{
    QuicHttp3 = 0,
    T1TlsHttp2 = 1,
    /// <summary>Direct native MsQuic: TS1 frames on a QUIC byte stream or RFC 9221 QUIC DATAGRAM, without HTTP/3.</summary>
    QuicNative = 2,
    /// <summary>Direct native MsQuic QUIC-STREAM/1 TCP-exit profile: no TS1 packets on the admitted path.</summary>
    QuicStream = 3,
}

/// <summary>What the adapter can prove about the connection that carries TS1.</summary>
public enum Ts1TransportSecurity
{
    /// <summary>The adapter cannot prove the TLS version. Never eligible for production traffic.</summary>
    Unknown = 0,
    /// <summary>The adapter owns a TLS 1.3 stack with certificate validation and no early data.</summary>
    VerifiedTls13 = 1,
}

/// <summary>Internal evidence gate; the functional-test overload is reachable only by the named test assembly.</summary>
internal static class Ts1CarrierSecurityPolicy
{
    public static bool IsAllowed(Ts1CarrierSecurityEvidence evidence, bool allowUnverifiedFunctionalTest) =>
        evidence.IsProductionReady ||
        (allowUnverifiedFunctionalTest &&
         evidence is { Transport: Ts1TransportSecurity.Unknown, Authenticated: true, UsedZeroRtt: false });
}

/// <summary>Security facts claimed by a carrier adapter and checked before any TS1 packet is sent.</summary>
public readonly record struct Ts1CarrierSecurityEvidence(
    Ts1TransportSecurity Transport,
    bool Authenticated,
    bool UsedZeroRtt)
{
    /// <summary>The only evidence accepted for TS1 traffic: TLS 1.3, authenticated, no 0-RTT.</summary>
    public static Ts1CarrierSecurityEvidence Tls13Authenticated { get; } =
        new(Ts1TransportSecurity.VerifiedTls13, Authenticated: true, UsedZeroRtt: false);

    /// <summary>True only when the connection meets all fail-closed security requirements.</summary>
    public bool IsProductionReady =>
        Transport == Ts1TransportSecurity.VerifiedTls13 && Authenticated && !UsedZeroRtt;
}

/// <summary>Why a carrier connection stopped being usable.</summary>
public enum Ts1CarrierCloseReason
{
    Unknown = 0,
    LocalClose = 1,
    PeerClose = 2,
    TransportFailure = 3,
    TimedOut = 4,
    AuthenticationFailed = 5,
    ProtocolError = 6,
}

/// <summary>A terminal notification from a carrier connection. The first closure is final.</summary>
public readonly record struct Ts1CarrierClosure(Ts1CarrierCloseReason Reason, string? Detail = null);

/// <summary>Receives packets and the one terminal closure from an attached carrier connection.</summary>
public interface ITs1CarrierObserver
{
    /// <summary>May be called on any thread. Implementations must copy the packet before returning.</summary>
    void OnPacket(ReadOnlyMemory<byte> packet);

    /// <summary>Terminal. Called at most once and never followed by <see cref="OnPacket"/>.</summary>
    void OnClosed(Ts1CarrierClosure closure);
}

/// <summary>
/// A byte-transparent carrier connection. Implementations buffer packets and closure until <see cref="Attach"/>
/// is called, then deliver them to the single observer without reordering.
/// </summary>
public interface ITs1CarrierConnection : ITs1Carrier, IAsyncDisposable
{
    Ts1CarrierKind Kind { get; }
    Ts1CarrierSecurityEvidence Security { get; }

    /// <summary>Binds the single consumer. Must be called once, before the TS1 session pumps packets.</summary>
    void Attach(ITs1CarrierObserver observer);

    /// <summary>Hard local teardown. Must not block; a closure notification may follow asynchronously.</summary>
    void Abort();
}

/// <summary>Metadata for one connection attempt. It is not an authentication mechanism.</summary>
public readonly record struct Ts1CarrierConnectContext(long Generation, int AttemptNumber);

/// <summary>Metadata handed to the authentication gate before any carrier connection is opened.</summary>
public readonly record struct Ts1AuthenticationContext(Ts1CarrierKind CarrierKind, long Generation, int AttemptNumber);

/// <summary>A client-side carrier adapter. Only registered, healthy factories are asked to connect.</summary>
public interface ITs1CarrierFactory
{
    Ts1CarrierKind Kind { get; }

    /// <summary>Normal provider health check. It must not send TS1 traffic or fall back to plaintext.</summary>
    ValueTask<bool> IsHealthyAsync(CancellationToken cancellationToken = default);

    /// <summary>Opens an authenticated carrier connection. No TS1 bytes are sent by the factory.</summary>
    ValueTask<ITs1CarrierConnection> ConnectAsync(
        Ts1CarrierConnectContext context,
        CancellationToken cancellationToken = default);
}

/// <summary>Explicit authentication gate invoked once for every connection attempt, before connecting.</summary>
public interface ITs1AuthenticationGate
{
    /// <summary>Throws or cancels to refuse the attempt. A refusal faults the runtime without fallback.</summary>
    ValueTask AuthorizeAsync(Ts1AuthenticationContext context, CancellationToken cancellationToken = default);
}

/// <summary>Fatal classifications from a carrier factory. Fatal failures never fall back to another carrier.</summary>
public enum Ts1CarrierConnectFailure
{
    /// <summary>The carrier is temporarily unavailable; another qualified candidate may be tried.</summary>
    Unavailable = 0,
    /// <summary>Authentication was rejected. The runtime fails closed and does not try another carrier.</summary>
    AuthenticationFailed = 1,
    /// <summary>The carrier violated the transport security policy. The runtime fails closed.</summary>
    SecurityPolicy = 2,
}

/// <summary>Typed connection failure reported by an injected carrier factory.</summary>
public sealed class Ts1CarrierConnectException : Exception
{
    public Ts1CarrierConnectException(Ts1CarrierConnectFailure failure, string message, Exception? innerException = null)
        : base(message, innerException)
    {
        Failure = failure;
    }

    public Ts1CarrierConnectFailure Failure { get; }

    /// <summary>Authentication and security-policy failures are never retried on another carrier.</summary>
    public bool IsFatal => Failure is Ts1CarrierConnectFailure.AuthenticationFailed or Ts1CarrierConnectFailure.SecurityPolicy;
}
