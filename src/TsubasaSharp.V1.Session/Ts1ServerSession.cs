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
        ArgumentNullException.ThrowIfNull(connection);
        if (!connection.Security.IsProductionReady)
        {
            throw new Ts1SessionException(
                Ts1SessionErrorKind.SecurityPolicy,
                "The carrier connection does not prove authenticated TLS 1.3 without 0-RTT.");
        }

        var responderOptions = (options ?? new Ts1SessionOptions()) with { IsInitiator = false };
        return new Ts1Session(connection, responderOptions, clock, tickIntervalMs);
    }
}