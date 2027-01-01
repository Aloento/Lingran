namespace Lingran.FastTcp;

/// <summary>Congestion-control algorithms available to the experimental FastTCP endpoint.</summary>
public enum FastTcpCongestionControl
{
    /// <summary>RFC 5681 NewReno-style slow start, congestion avoidance and loss response.</summary>
    Reno,

    /// <summary>RFC 8312/9438-inspired CUBIC with a Reno-friendly estimate.</summary>
    Cubic,

    /// <summary>Negative control only: never reduces the flight size. Not a usable transport.</summary>
    Unbounded,
}

/// <summary>Configuration for the experimental, standalone <see cref="FastTcpStack"/>.</summary>
/// <remarks>
/// This is a research prototype for a user-space TCP terminator. It is not wired into the product,
/// does not implement every RFC 9293 corner and has no claim of interoperability with every TCP peer.
/// </remarks>
public sealed class FastTcpOptions
{
    /// <summary>Largest TCP payload emitted per segment. Default 1460 bytes (IPv4, 1500-byte MTU).</summary>
    public int MssBytes { get; init; } = 1460;

    /// <summary>Receive buffer used for window accounting. Default 1 MiB.</summary>
    public int ReceiveBufferBytes { get; init; } = 1 << 20;

    /// <summary>Maximum application bytes queued in the send path (pending plus in-flight). Default 1 MiB.</summary>
    public int SendBufferBytes { get; init; } = 1 << 20;

    /// <summary>Maximum live connections (handshakes plus established). Default 4096.</summary>
    public int MaxConnections { get; init; } = 4096;

    /// <summary>Maximum simultaneous half-open handshakes. Default 256.</summary>
    public int MaxPendingHandshakes { get; init; } = 256;

    /// <summary>Congestion-control algorithm. Default <see cref="FastTcpCongestionControl.Cubic"/>.</summary>
    public FastTcpCongestionControl CongestionControl { get; init; } = FastTcpCongestionControl.Cubic;

    /// <summary>Explicitly allow <see cref="FastTcpCongestionControl.Unbounded"/> for reproducible negative controls.</summary>
    public bool AllowUnboundedNegativeControl { get; init; }

    /// <summary>Initial congestion window in segments (RFC 6928 uses 10). Default 10.</summary>
    public int InitialCwndSegments { get; init; } = 10;

    /// <summary>Initial retransmission timeout in milliseconds. Default 1000.</summary>
    public int InitialRtoMs { get; init; } = 1000;

    /// <summary>Minimum retransmission timeout in milliseconds. Default 200.</summary>
    public int MinRtoMs { get; init; } = 200;

    /// <summary>Maximum retransmission timeout in milliseconds. Default 60000.</summary>
    public int MaxRtoMs { get; init; } = 60000;

    /// <summary>How many consecutive timeout retransmissions are attempted before the connection is aborted. Default 8.</summary>
    public int MaxRetransmissions { get; init; } = 8;

    /// <summary>Maximum out-of-order segments held per connection. Default 128.</summary>
    public int MaxOutOfOrderSegments { get; init; } = 128;

    /// <summary>Maximum receive window scale exponent. Default 14.</summary>
    public int MaxReceiveWindowShift { get; init; } = 14;

    /// <summary>Run the internal timer that polls retransmission deadlines. Default true; deterministic simulations disable it.</summary>
    public bool EnableTimers { get; init; } = true;

    /// <summary>Inner timer period in milliseconds. Default 5.</summary>
    public int TimerPeriodMs { get; init; } = 5;

    /// <summary>Validates every option before a stack is constructed.</summary>
    public void Validate()
    {
        if (MssBytes is < 256 or > 65495)
        {
            throw new ArgumentOutOfRangeException(nameof(MssBytes), MssBytes, "Must be between 256 and 65495.");
        }

        if (ReceiveBufferBytes is < 4096 or > 64 * 1024 * 1024)
        {
            throw new ArgumentOutOfRangeException(nameof(ReceiveBufferBytes), ReceiveBufferBytes, "Must be between 4 KiB and 64 MiB.");
        }

        if (SendBufferBytes is < 4096 or > 64 * 1024 * 1024)
        {
            throw new ArgumentOutOfRangeException(nameof(SendBufferBytes), SendBufferBytes, "Must be between 4 KiB and 64 MiB.");
        }

        if (MaxConnections is < 1 or > 65536)
        {
            throw new ArgumentOutOfRangeException(nameof(MaxConnections), MaxConnections, "Must be between 1 and 65536.");
        }

        if (MaxPendingHandshakes is < 1 or > 65536)
        {
            throw new ArgumentOutOfRangeException(nameof(MaxPendingHandshakes), MaxPendingHandshakes, "Must be between 1 and 65536.");
        }

        if (CongestionControl == FastTcpCongestionControl.Unbounded && !AllowUnboundedNegativeControl)
        {
            throw new InvalidOperationException("Unbounded congestion control is a negative control; set AllowUnboundedNegativeControl=true explicitly.");
        }

        if (InitialCwndSegments is < 1 or > 1024)
        {
            throw new ArgumentOutOfRangeException(nameof(InitialCwndSegments), InitialCwndSegments, "Must be between 1 and 1024.");
        }

        if (InitialRtoMs is < 1 or > 600000 || MinRtoMs is < 1 || MaxRtoMs < MinRtoMs || InitialRtoMs < MinRtoMs || InitialRtoMs > MaxRtoMs)
        {
            throw new ArgumentOutOfRangeException(nameof(InitialRtoMs), InitialRtoMs, "RTO values must satisfy MinRtoMs <= InitialRtoMs <= MaxRtoMs.");
        }

        if (MaxRetransmissions is < 1 or > 64)
        {
            throw new ArgumentOutOfRangeException(nameof(MaxRetransmissions), MaxRetransmissions, "Must be between 1 and 64.");
        }

        if (MaxOutOfOrderSegments is < 1 or > 65536)
        {
            throw new ArgumentOutOfRangeException(nameof(MaxOutOfOrderSegments), MaxOutOfOrderSegments, "Must be between 1 and 65536.");
        }

        if (MaxReceiveWindowShift is < 0 or > 14)
        {
            throw new ArgumentOutOfRangeException(nameof(MaxReceiveWindowShift), MaxReceiveWindowShift, "Must be between 0 and 14.");
        }

        if (TimerPeriodMs is < 1 or > 1000)
        {
            throw new ArgumentOutOfRangeException(nameof(TimerPeriodMs), TimerPeriodMs, "Must be between 1 and 1000 ms.");
        }
    }
}
