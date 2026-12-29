namespace TsubasaSharp.MsQuic;

/// <summary>Why a hybrid direct-MsQuic carrier could not be created.</summary>
public enum MsQuicDatagramUnavailableReason
{
    /// <summary>The QUIC connection did not negotiate RFC 9221 DATAGRAM support.</summary>
    NotNegotiated,
    /// <summary>The live peer DATAGRAM maximum is below the requested TS1 Mps.</summary>
    MaximumTooSmall,
}

/// <summary>
/// The explicit hybrid TS1 carrier cannot be created on this connection. Callers must surface this
/// failure; the carrier never downgrades to a stream-only or truncated-datagram path.
/// </summary>
public sealed class MsQuicDatagramUnavailableException : InvalidOperationException
{
    /// <summary>Creates an unavailable exception with a machine-readable reason.</summary>
    public MsQuicDatagramUnavailableException(MsQuicDatagramUnavailableReason reason, string message)
        : base(message)
    {
        Reason = reason;
    }

    /// <summary>The reason the DATAGRAM carrier is unavailable.</summary>
    public MsQuicDatagramUnavailableReason Reason { get; }
}
