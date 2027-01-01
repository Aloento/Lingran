using System.Security.Cryptography.X509Certificates;
using Lingran.Config;
using Lingran.MsQuic.Hosting;

namespace Lingran.QuicStreams;

/// <summary>
/// Explicit options for the opt-in HTTP/3 cover/anti-detection exit profile. This is the only
/// profile composed by <see cref="QuicStreamClientHostComposer"/>; it is not the product
/// data-plane default and is never a speed candidate (the default is StreamCoreV1 with T1 fallback).
/// Defaults keep the platform HTTP/3 stack's fixed transport parameters, TLS 1.3 only and no
/// 0-RTT or datagrams.
/// </summary>
public sealed class QuicStreamClientOptions
{
    /// <summary>Wire profile. Must be <see cref="QuicStreamProfile.Http3Exit"/>; defaults to it.</summary>
    public QuicStreamProfile Profile { get; init; } = QuicStreamProfile.Http3Exit;

    /// <summary>Client-only wire-look profile. Default keeps the platform HTTP/3 stack; <see cref="QuicStreamLookProfile.U2Look"/> selects the managed look client.</summary>
    public QuicStreamLookProfile LookProfile { get; init; } = QuicStreamLookProfile.Default;

    /// <summary>Maximum number of caller-supplied trust-root certificates in one bundle.</summary>
    public const int MaxTrustRoots = 64;

    /// <summary>Required caller-owned trust roots for the strict certificate validator.</summary>
    public IReadOnlyList<X509Certificate2> TrustRoots { get; init; } = [];

    /// <summary>Bound for endpoint resolution and the QUIC/TLS 1.3 handshake.</summary>
    public TimeSpan HandshakeTimeout { get; init; } = TimeSpan.FromSeconds(10);

    /// <summary>Bound for the admission exchange. Kept for the shared Http3 client contract.</summary>
    public TimeSpan AuthenticationTimeout { get; init; } = TimeSpan.FromSeconds(10);

    /// <summary>HTTP/3 connection idle timeout.</summary>
    public TimeSpan IdleTimeout { get; init; } = TimeSpan.FromSeconds(120);

    /// <summary>Bound for graceful stream/connection teardown.</summary>
    public TimeSpan ShutdownTimeout { get; init; } = TimeSpan.FromSeconds(10);

    /// <summary>Clock used for credential expiry checks.</summary>
    public TimeProvider TimeProvider { get; init; } = TimeProvider.System;

    /// <summary>Validates the profile, trust-root list and timeout settings.</summary>
    public void Validate()
    {
        if (Profile != QuicStreamProfile.Http3Exit)
            throw new ArgumentException("The QUIC-STREAM/1 MsQuic data plane has been removed. QuicStreamClientOptions only supports the explicit http3Exit cover/anti-detection profile; use StreamCoreV1 or T1 for product carriers.", nameof(Profile));
        if (!Enum.IsDefined(LookProfile))
            throw new ArgumentOutOfRangeException(nameof(LookProfile), LookProfile, "LookProfile must be Default or U2Look.");
        if (TrustRoots is null || TrustRoots.Count == 0 || TrustRoots.Count > MaxTrustRoots || TrustRoots.Any(static root => root is null))
            throw new ArgumentException("At least one caller-supplied trust root certificate is required.", nameof(TrustRoots));
        if (TimeProvider is null)
            throw new ArgumentException("A time provider is required.", nameof(TimeProvider));
        MsQuicHostTimeouts.RequireBoundedPositive(HandshakeTimeout, nameof(HandshakeTimeout));
        MsQuicHostTimeouts.RequireBoundedPositive(AuthenticationTimeout, nameof(AuthenticationTimeout));
        MsQuicHostTimeouts.RequireBoundedPositive(IdleTimeout, nameof(IdleTimeout));
        MsQuicHostTimeouts.RequireBoundedPositive(ShutdownTimeout, nameof(ShutdownTimeout));
    }
}
