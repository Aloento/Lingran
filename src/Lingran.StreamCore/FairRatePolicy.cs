namespace Lingran.StreamCore;

/// <summary>
/// Capability marker for a transport that cannot pin capacity to an operator-configured fixed rate and therefore
/// requires a feedback-driven, fair congestion controller. FastTcp v2 appearance carriers implement this marker so
/// <see cref="StreamCoreDuplexSession"/> rejects <see cref="RateControlMode.Brutal"/> at construction time.
/// </summary>
public interface IStreamCoreFairRateRequiredTransport
{
}

/// <summary>
/// Optional liveness capability for transports whose receive/send calls fail permanently once the carrier is closed
/// (for example a peer reset on a FastTcp appearance session). When <see cref="IsClosed"/> is true after a transport
/// exception, <see cref="StreamCoreDuplexSession"/> stops both loops and aborts pending stream reads/writes instead of
/// treating the failure as a transient datagram receive error. Transports without this marker keep the legacy retry
/// behaviour, including connected-UDP transient <see cref="System.Net.Sockets.SocketException"/> handling.
/// </summary>
public interface IStreamCoreClosedAwareTransport
{
    bool IsClosed { get; }
}

/// <summary>Shared fair-capacity policy for appearance-carried StreamCore sessions (FastTcp v2 and future carriers).</summary>
public static class StreamCoreFairRatePolicy
{
    /// <summary>True for the bounded, feedback-driven controllers that are allowed for a fair-capacity carrier.</summary>
    public static bool IsFairRateControlMode(RateControlMode mode) =>
        mode is RateControlMode.Fate or RateControlMode.Bbr;

    /// <summary>
    /// Validates the configuration and rejects fixed-rate <see cref="RateControlMode.Brutal"/> capacity claims.
    /// Use this at product/config boundaries before a FastTcp v2 session starts; the session constructor enforces the
    /// same rule for transports marked with <see cref="IStreamCoreFairRateRequiredTransport"/>.
    /// </summary>
    public static void EnsureFairCapacity(ProtocolConfig config)
    {
        ArgumentNullException.ThrowIfNull(config);
        config.Validate();
        if (!IsFairRateControlMode(config.RateControlMode))
            throw new ArgumentException(
                "FastTcp v2 carriers require a feedback-driven fair rate controller (Fate or Bbr); RateControlMode.Brutal is not allowed.",
                nameof(config));
    }
}
