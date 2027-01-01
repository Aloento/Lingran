using System.Net;
using System.Security.Cryptography.X509Certificates;
using Lingran.Auth;

namespace Lingran.L3.Quic;

public enum L3QuicFailureKind
{
    Unknown,
    Security,
    AuthenticationRejected,
    CapacityExceeded,
    ProtocolViolation,
    TunnelUnavailable,
    LeaseExpired,
    ServerShutdown,
    ConnectionClosed,
    Timeout,
    Disposed,
}

/// <summary>Stable failure reported by the L3 QUIC client and server; messages never contain bearer tokens or raw packets.</summary>
public sealed class L3QuicException : Exception
{
    public L3QuicException(L3QuicFailureKind kind, string message, Exception? innerException = null, ushort? closeCode = null, ushort? errorCode = null)
        : base(message, innerException)
    {
        Kind = kind;
        CloseCode = closeCode;
        ErrorCode = errorCode;
    }

    public L3QuicFailureKind Kind { get; }
    public ushort? CloseCode { get; }
    public ushort? ErrorCode { get; }

    internal static L3QuicFailureKind KindForCloseCode(long? code) => code switch
    {
        L3CloseCodes.AuthenticationRejected => L3QuicFailureKind.AuthenticationRejected,
        L3CloseCodes.CapacityExceeded => L3QuicFailureKind.CapacityExceeded,
        L3CloseCodes.ProtocolViolation => L3QuicFailureKind.ProtocolViolation,
        L3CloseCodes.ServerShutdown => L3QuicFailureKind.ServerShutdown,
        L3CloseCodes.LeaseExpired => L3QuicFailureKind.LeaseExpired,
        L3CloseCodes.TunnelUnavailable => L3QuicFailureKind.TunnelUnavailable,
        L3CloseCodes.ClientShutdown => L3QuicFailureKind.ConnectionClosed,
        _ => L3QuicFailureKind.ConnectionClosed,
    };
}

public enum L3QuicClientState
{
    Created,
    Connecting,
    Connected,
    Active,
    Faulted,
    Closed,
}

/// <summary>Terminal state of a started client session; the close code is the peer/local QUIC application code.</summary>
public sealed record L3QuicTermination(ushort CloseCode, L3QuicFailureKind Kind, ushort? ErrorCode, string Message);

/// <summary>Point-in-time server counters. Delivery counters are updated after the awaited TUN write or QUIC send completes, so a peer can observe a delivered packet slightly before the sender's counter becomes visible; tests should poll for settlement. Snapshots may combine values from adjacent instants.</summary>
public sealed record L3QuicServerStatistics(
    long AcceptedConnections,
    long RejectedConnections,
    long AuthenticationFailures,
    int ActiveConnections,
    int ActiveLeases,
    int ReservedLeases,
    int KnownLeases,
    long DatagramsReceived,
    long DatagramsSent,
    long PacketsFromClients,
    long PacketsToTun,
    long PacketsFromTun,
    long PacketsToClients,
    long PreAdmissionDatagramsDropped,
    long EarlyDatagramsDropped,
    long InvalidPacketsDropped,
    long PolicyDenied,
    long RateLimited,
    long QueueDropped,
    long ReturnInvalidDropped,
    long UnknownLeaseDropped,
    long DatagramTooLarge,
    long ReassemblyDropped,
    long Renewals,
    long CompletedSessions,
    long TunWriteFailures,
    long OversizedPacketsDropped,
    long PmtuSignalsGenerated,
    long PmtuSignalsSkipped,
    long PmtuSignalsRateLimited,
    long PmtuSignalsQueueDropped);

/// <summary>Point-in-time client counters. Delivery counters are updated after the awaited TUN write or QUIC send completes, so a peer can observe a delivered packet slightly before the sender's counter becomes visible; tests should poll for settlement. Renewals counts RENEW attempts before their frame is handed to the control writer, so it includes a renewal rejected or canceled by a concurrent close. Snapshots may combine values from adjacent instants.</summary>
public sealed record L3QuicClientStatistics(
    long DatagramsReceived,
    long DatagramsSent,
    long FragmentsSent,
    long PreAdmissionDatagramsDropped,
    long PacketsFromTun,
    long PacketsValidated,
    long PacketsToTun,
    long PacketsQueued,
    long PacketsSent,
    long PacketsReceived,
    long InvalidPacketsDropped,
    long ReassemblyDropped,
    long QueueDropped,
    long DatagramTooLarge,
    long TunReadFailed,
    long TunWriteFailed,
    long Renewals,
    long Renewed,
    long RateLimited);

/// <summary>Explicit options for one QUIC-L3/1 server endpoint. All bounds are hard and validated at startup.</summary>
public sealed class L3QuicServerOptions
{
    public required IPEndPoint ListenEndPoint { get; init; }
    public required X509Certificate2 ServerCertificate { get; init; }
    public required BearerTokenService Authenticator { get; init; }
    public required L3PolicyTable Policy { get; init; }
    public L3LeaseOptions LeaseOptions { get; init; } = L3LeaseOptions.CreateDefault();
    public TimeProvider Clock { get; init; } = TimeProvider.System;

    /// <summary>Bounded global connection/admission slots; zero selects min(64, LeaseOptions.MaxSessions + 4).</summary>
    public int MaxConcurrentConnections { get; init; }
    public TimeSpan HandshakeTimeout { get; init; } = TimeSpan.FromSeconds(10);
    public TimeSpan AuthenticationTimeout { get; init; } = TimeSpan.FromSeconds(10);
    public TimeSpan OfferToConfirmTimeout { get; init; } = TimeSpan.FromSeconds(10);
    public TimeSpan IdleTimeout { get; init; } = TimeSpan.FromSeconds(60);
    public TimeSpan ShutdownTimeout { get; init; } = TimeSpan.FromSeconds(5);
    public TimeSpan ReassemblyTimeout { get; init; } = L3Protocol.DefaultReassemblyTimeout;
    public L3CreditLimits CreditLimits { get; init; } = L3CreditLimits.Default;
    /// <summary>Per-session bound on IP packets waiting for the single fair TUN writer (design default 512).</summary>
    public int TunWriteQueueCapacity { get; init; } = 512;
    /// <summary>Per-session byte budget for IP packets waiting for the TUN writer (design default 768 KiB).</summary>
    public int TunWriteByteBudget { get; init; } = 768 * 1024;
    public int PerSessionQueueCapacity { get; init; } = 64;
    /// <summary>MsQuic's bounded datagram receive queue; pre-admission datagrams are drained and discarded from it.</summary>
    public int ReceivedDatagramQueueCapacity { get; init; } = 32;
    internal int EffectiveMaxConnections => MaxConcurrentConnections == 0 ? Math.Min(64, LeaseOptions.MaxSessions + 4) : MaxConcurrentConnections;
    /// <summary>Test-only seam invoked after CONFIRMED is written and before the outbound pump starts.</summary>
    internal Func<Task>? AfterConfirmedWritten { get; init; }

    internal void Validate()
    {
        ArgumentNullException.ThrowIfNull(ListenEndPoint);
        ArgumentNullException.ThrowIfNull(ServerCertificate);
        ArgumentNullException.ThrowIfNull(Authenticator);
        ArgumentNullException.ThrowIfNull(Policy);
        ArgumentNullException.ThrowIfNull(LeaseOptions);
        ArgumentNullException.ThrowIfNull(Clock);
        ArgumentNullException.ThrowIfNull(CreditLimits);
        if (ListenEndPoint.Port is < 0 or > 65535) throw new ArgumentOutOfRangeException(nameof(ListenEndPoint));
        if (MaxConcurrentConnections is < 0 or > 64) throw new ArgumentOutOfRangeException(nameof(MaxConcurrentConnections), "MaxConcurrentConnections must be 0..64.");
        if (EffectiveMaxConnections < 1) throw new ArgumentOutOfRangeException(nameof(MaxConcurrentConnections));
        if (TunWriteQueueCapacity is < 1 or > 65536) throw new ArgumentOutOfRangeException(nameof(TunWriteQueueCapacity));
        if (TunWriteByteBudget is < 1536 or > 64 * 1024 * 1024) throw new ArgumentOutOfRangeException(nameof(TunWriteByteBudget));
        if (PerSessionQueueCapacity is < 1 or > 4096) throw new ArgumentOutOfRangeException(nameof(PerSessionQueueCapacity));
        if (ReceivedDatagramQueueCapacity is < 1 or > 4096) throw new ArgumentOutOfRangeException(nameof(ReceivedDatagramQueueCapacity));
        L3_RequirePositive(HandshakeTimeout, nameof(HandshakeTimeout));
        L3_RequirePositive(AuthenticationTimeout, nameof(AuthenticationTimeout));
        L3_RequirePositive(OfferToConfirmTimeout, nameof(OfferToConfirmTimeout));
        L3_RequirePositive(IdleTimeout, nameof(IdleTimeout));
        L3_RequirePositive(ShutdownTimeout, nameof(ShutdownTimeout));
        if (ReassemblyTimeout < TimeSpan.FromMilliseconds(100) || ReassemblyTimeout > TimeSpan.FromSeconds(2)) throw new ArgumentOutOfRangeException(nameof(ReassemblyTimeout), "ReassemblyTimeout must be 100..2000 ms.");
        _ = new L3LeaseManager(LeaseOptions);
        _ = new L3CreditBucket(CreditLimits);
    }

    internal static void L3_RequirePositive(TimeSpan value, string name)
    {
        if (value <= TimeSpan.Zero || value > TimeSpan.FromMinutes(10)) throw new ArgumentOutOfRangeException(name, value, "The timeout must be positive and at most 10 minutes.");
    }
}

/// <summary>Explicit options for one QUIC-L3/1 client session. The bearer token is intentionally not part of logs or diagnostics.</summary>
public sealed class L3QuicClientOptions
{
    public required IPEndPoint RemoteEndPoint { get; init; }
    public required string ServerName { get; init; }
    public required IReadOnlyList<X509Certificate2> TrustRoots { get; init; }
    public required string BearerToken { get; init; }
    public byte OfferedFamilies { get; init; } = L3AddressFamilies.All;
    /// <summary>Maximum MTU the client accepts (HELLO RequestedMtu). The server rejects requests above its configured Mtu and otherwise offers this value.</summary>
    public ushort RequestedMtu { get; init; } = L3Protocol.DefaultMtu;
    public TimeProvider Clock { get; init; } = TimeProvider.System;
    public TimeSpan HandshakeTimeout { get; init; } = TimeSpan.FromSeconds(10);
    public TimeSpan AuthenticationTimeout { get; init; } = TimeSpan.FromSeconds(10);
    public TimeSpan ControlTimeout { get; init; } = TimeSpan.FromSeconds(10);
    public TimeSpan ShutdownTimeout { get; init; } = TimeSpan.FromSeconds(5);
    public TimeSpan IdleTimeout { get; init; } = TimeSpan.FromSeconds(60);
    public int PerSessionQueueCapacity { get; init; } = 64;
    public int ReceivedDatagramQueueCapacity { get; init; } = 32;
    public L3CreditLimits CreditLimits { get; init; } = L3CreditLimits.Default;
    /// <summary>Test-only seam invoked after a RENEW frame has been submitted to the control writer and before the renewal pump awaits its send completion.</summary>
    internal Func<Task>? AfterRenewWriteSubmitted { get; init; }
    /// <summary>Test-only seam invoked after the renewal delay timer is scheduled and before the renewal pump awaits it.</summary>
    internal Func<Task>? AfterRenewDelayScheduled { get; init; }

    internal void Validate()
    {
        ArgumentNullException.ThrowIfNull(RemoteEndPoint);
        ArgumentException.ThrowIfNullOrWhiteSpace(ServerName);
        ArgumentNullException.ThrowIfNull(TrustRoots);
        ArgumentNullException.ThrowIfNull(BearerToken);
        ArgumentNullException.ThrowIfNull(Clock);
        ArgumentNullException.ThrowIfNull(CreditLimits);
        if (RemoteEndPoint.Port is < 1 or > 65535) throw new ArgumentOutOfRangeException(nameof(RemoteEndPoint), "Remote port must be 1..65535.");
        if (TrustRoots.Count is < 1 or > 32 || TrustRoots.Any(static root => root is null)) throw new ArgumentException("Between 1 and 32 trust roots are required.", nameof(TrustRoots));
        if (!L3AddressFamilies.IsValidMask(OfferedFamilies)) throw new ArgumentOutOfRangeException(nameof(OfferedFamilies));
        if (RequestedMtu < L3Protocol.MinMtu || RequestedMtu > L3Protocol.MaxMtu) throw new ArgumentOutOfRangeException(nameof(RequestedMtu));
        if (PerSessionQueueCapacity is < 1 or > 4096) throw new ArgumentOutOfRangeException(nameof(PerSessionQueueCapacity));
        if (ReceivedDatagramQueueCapacity is < 1 or > 4096) throw new ArgumentOutOfRangeException(nameof(ReceivedDatagramQueueCapacity));
        if (string.IsNullOrEmpty(BearerToken) || !BearerTokenFormat.IsWellFormed(BearerToken.AsSpan()))
            throw new ArgumentException("The bearer token must be a canonical 256-bit bearer token.", nameof(BearerToken));
        L3QuicServerOptions.L3_RequirePositive(HandshakeTimeout, nameof(HandshakeTimeout));
        L3QuicServerOptions.L3_RequirePositive(AuthenticationTimeout, nameof(AuthenticationTimeout));
        L3QuicServerOptions.L3_RequirePositive(ControlTimeout, nameof(ControlTimeout));
        L3QuicServerOptions.L3_RequirePositive(ShutdownTimeout, nameof(ShutdownTimeout));
        L3QuicServerOptions.L3_RequirePositive(IdleTimeout, nameof(IdleTimeout));
        _ = new L3CreditBucket(CreditLimits);
    }
}
