using TsubasaSharp.TS1;

namespace TsubasaSharp.V1.Session;

/// <summary>Server-side entry point after the carrier adapter has authenticated and authorized the request.</summary>
public static class Ts1ServerSession
{
    /// <summary>
    /// Binds an already authenticated inbound carrier connection as the responder. Authentication is deliberately
    /// outside TS1: the carrier must prove TLS 1.3 and authenticate the request before this method is called.
    /// </summary>
    public static Ts1Session Create(
        ITs1CarrierConnection connection,
        Ts1SessionOptions? options = null,
        ITs1Clock? clock = null,
        int tickIntervalMs = 25)
    {
        return CreateCore(connection, options, clock, tickIntervalMs, allowUnverifiedCarrierTest: false);
    }

    /// <summary>Test-only functional carrier binding. Not visible to production projects.</summary>
    internal static Ts1Session CreateForFunctionalTest(
        ITs1CarrierConnection connection,
        Ts1SessionOptions? options = null,
        ITs1Clock? clock = null,
        int tickIntervalMs = 25)
    {
        return CreateCore(connection, options, clock, tickIntervalMs, allowUnverifiedCarrierTest: true);
    }

    private static Ts1Session CreateCore(
        ITs1CarrierConnection connection,
        Ts1SessionOptions? options,
        ITs1Clock? clock,
        int tickIntervalMs,
        bool allowUnverifiedCarrierTest)
    {
        ArgumentNullException.ThrowIfNull(connection);
        if (!Ts1CarrierSecurityPolicy.IsAllowed(connection.Security, allowUnverifiedCarrierTest))
        {
            throw new Ts1SessionException(
                Ts1SessionErrorKind.SecurityPolicy,
                "The carrier connection does not prove authenticated TLS 1.3 without 0-RTT.");
        }

        var responderOptions = (options ?? new Ts1SessionOptions()) with { IsInitiator = false };
        return new Ts1Session(connection, responderOptions, clock, tickIntervalMs, allowUnverifiedCarrierTest);
    }
}
