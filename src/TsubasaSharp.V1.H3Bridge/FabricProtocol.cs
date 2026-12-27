namespace TsubasaSharp.V1.H3Bridge;

/// <summary>Wire constants for the loopback TCP fabric protocol (version 1).</summary>
/// <remarks>
/// Each frame has an 8-byte big-endian header: one version byte, one frame-type byte, two zero
/// reserved bytes, and a 32-bit payload length. The first frame on a connection must be a JSON OPEN
/// frame; subsequent frames carry DATA payloads or an empty CLOSE frame. Authentication is an edge
/// concern and is never part of this protocol.
/// </remarks>
public static class FabricProtocol
{
    /// <summary>The only supported frame and OPEN document version.</summary>
    public const byte Version = 1;

    /// <summary>The fixed frame header length in bytes.</summary>
    public const int FrameHeaderSize = 8;

    /// <summary>The largest permitted OPEN payload in bytes.</summary>
    public const int MaxOpenPayloadSize = 1024;

    /// <summary>The largest permitted DATA payload in bytes, regardless of the lane limit.</summary>
    public const int MaxDatagramPayloadSize = 2048;

    /// <summary>The exact length of a lane identifier: 32 lowercase hexadecimal characters.</summary>
    public const int LaneIdLength = 32;

    /// <summary>The largest permitted subject or token identifier length.</summary>
    public const int MaxIdentityLength = 128;
}

/// <summary>The base class for terminal lane failures reported by <see cref="OpenedLane"/>.</summary>
public abstract class FabricLaneException : IOException
{
    /// <summary>Creates a lane exception with a diagnostic message.</summary>
    /// <param name="message">A message that never contains peer-supplied secret material.</param>
    protected FabricLaneException(string message)
        : base(message)
    {
    }

    /// <summary>Creates a lane exception with a diagnostic message and inner cause.</summary>
    /// <param name="message">A message that never contains peer-supplied secret material.</param>
    /// <param name="innerException">The underlying transport or parsing failure.</param>
    protected FabricLaneException(string message, Exception innerException)
        : base(message, innerException)
    {
    }
}

/// <summary>Raised when the peer violates the fabric framing, OPEN schema, or lane state rules.</summary>
public sealed class FabricProtocolException : FabricLaneException
{
    internal FabricProtocolException(string message)
        : base(message)
    {
    }

    internal FabricProtocolException(string message, Exception innerException)
        : base(message, innerException)
    {
    }
}

/// <summary>Raised when the fabric lane has ended, the transport was lost, or the listener stopped.</summary>
public sealed class FabricLaneClosedException : FabricLaneException
{
    internal FabricLaneClosedException(string message)
        : base(message)
    {
    }

    internal FabricLaneClosedException(string message, Exception innerException)
        : base(message, innerException)
    {
    }
}
