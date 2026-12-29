namespace Meziantou.Framework.MsQuic;

/// <summary>
/// Validation bounds for the MsQuic receive-window settings exposed by <see cref="MsQuicConnectionOptions"/>.
/// The upper bounds are product safety limits, not MsQuic limits; they keep one connection's
/// advertised receive capacity bounded while covering the high-throughput experiments.
/// </summary>
public static class MsQuicReceiveWindowLimits
{
    /// <summary>Smallest accepted stream receive window (4 KiB). Also the smallest accepted buffer and connection window.</summary>
    public const int MinimumStreamReceiveWindowBytes = 4 * 1024;
    /// <summary>Largest accepted stream receive window (64 MiB).</summary>
    public const int MaximumStreamReceiveWindowBytes = 64 * 1024 * 1024;
    /// <summary>Smallest accepted stream receive buffer (4 KiB, the MsQuic minimum).</summary>
    public const int MinimumStreamReceiveBufferBytes = 4 * 1024;
    /// <summary>Largest accepted stream receive buffer (16 MiB).</summary>
    public const int MaximumStreamReceiveBufferBytes = 16 * 1024 * 1024;
    /// <summary>Smallest accepted connection flow control window (4 KiB).</summary>
    public const int MinimumConnectionFlowControlWindowBytes = 4 * 1024;
    /// <summary>Largest accepted connection flow control window (256 MiB).</summary>
    public const int MaximumConnectionFlowControlWindowBytes = 256 * 1024 * 1024;

    /// <summary>Validates the optional receive-window settings before they are passed to MsQuic.</summary>
    /// <exception cref="ArgumentOutOfRangeException">A non-null value is outside its allowed range or is not a power of two where one is required.</exception>
    public static void Validate(int? streamReceiveWindowBytes, int? streamReceiveBufferBytes, int? connectionFlowControlWindowBytes)
    {
        if (streamReceiveWindowBytes is { } streamWindow)
        {
            if (!IsPowerOfTwo(streamWindow) || streamWindow < MinimumStreamReceiveWindowBytes || streamWindow > MaximumStreamReceiveWindowBytes)
                throw new ArgumentOutOfRangeException(nameof(streamReceiveWindowBytes), streamWindow, $"StreamReceiveWindowBytes must be a power of two between {MinimumStreamReceiveWindowBytes} and {MaximumStreamReceiveWindowBytes} bytes.");
        }

        if (streamReceiveBufferBytes is { } streamBuffer)
        {
            if (streamBuffer < MinimumStreamReceiveBufferBytes || streamBuffer > MaximumStreamReceiveBufferBytes)
                throw new ArgumentOutOfRangeException(nameof(streamReceiveBufferBytes), streamBuffer, $"StreamReceiveBufferBytes must be between {MinimumStreamReceiveBufferBytes} and {MaximumStreamReceiveBufferBytes} bytes.");
        }

        if (connectionFlowControlWindowBytes is { } connectionWindow)
        {
            if (!IsPowerOfTwo(connectionWindow) || connectionWindow < MinimumConnectionFlowControlWindowBytes || connectionWindow > MaximumConnectionFlowControlWindowBytes)
                throw new ArgumentOutOfRangeException(nameof(connectionFlowControlWindowBytes), connectionWindow, $"ConnectionFlowControlWindowBytes must be a power of two between {MinimumConnectionFlowControlWindowBytes} and {MaximumConnectionFlowControlWindowBytes} bytes.");
        }
    }

    private static bool IsPowerOfTwo(int value) => value > 0 && (value & (value - 1)) == 0;
}
