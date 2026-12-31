namespace TsubasaSharp.QuicFec;

/// <summary>Flags carried in the 6-byte FecHello capability record.</summary>
[Flags]
public enum FecCapabilityFlags : byte
{
    /// <summary>No FEC flow type is offered.</summary>
    None = 0,
    /// <summary>TCP reliable ordered CDRL flows are offered.</summary>
    TcpFec = QuicFecProtocol.TcpFecFlag,
    /// <summary>UDP CDF associations are offered.</summary>
    UdpFec = QuicFecProtocol.UdpFecFlag,
    /// <summary>SYNC/REPORT_V2 raw-feedback semantics are required.</summary>
    FeedbackV2 = QuicFecProtocol.FeedbackV2Flag,
}

/// <summary>The 6-byte client or server FecHello record, big-endian on the wire.</summary>
public readonly record struct FecCapabilities(
    byte Version,
    FecCapabilityFlags Flags,
    byte MaxBlockK,
    byte MaxParityR,
    ushort MaxSymbolBytes)
{
    /// <summary>Returns true when TCP CDRL is offered.</summary>
    public bool SupportsTcp => (Flags & FecCapabilityFlags.TcpFec) != 0;

    /// <summary>Returns true when UDP CDF is offered.</summary>
    public bool SupportsUdp => (Flags & FecCapabilityFlags.UdpFec) != 0;

    /// <summary>Returns true when SYNC/REPORT_V2 feedback semantics were negotiated.</summary>
    public bool SupportsFeedbackV2 => (Flags & FecCapabilityFlags.FeedbackV2) != 0;

    /// <summary>Encodes this record into exactly 6 bytes after validating every field.</summary>
    public bool TryEncode(Span<byte> destination, out FecProtocolError error)
    {
        error = Validate();
        if (error != FecProtocolError.None) return false;
        if (destination.Length < QuicFecProtocol.HelloLength)
        {
            error = FecProtocolError.Truncated;
            return false;
        }
        destination[0] = Version;
        destination[1] = (byte)Flags;
        destination[2] = MaxBlockK;
        destination[3] = MaxParityR;
        destination[4] = (byte)(MaxSymbolBytes >> 8);
        destination[5] = (byte)MaxSymbolBytes;
        return true;
    }

    /// <summary>Strictly decodes exactly 6 bytes into a capability record.</summary>
    public static bool TryDecode(ReadOnlySpan<byte> source, out FecCapabilities capabilities, out FecProtocolError error)
    {
        capabilities = default;
        if (source.Length != QuicFecProtocol.HelloLength)
        {
            error = source.Length < QuicFecProtocol.HelloLength ? FecProtocolError.Truncated : FecProtocolError.InvalidLength;
            return false;
        }
        var decoded = new FecCapabilities(
            source[0],
            (FecCapabilityFlags)source[1],
            source[2],
            source[3],
            (ushort)((source[4] << 8) | source[5]));
        error = decoded.Validate();
        if (error != FecProtocolError.None) return false;
        capabilities = decoded;
        return true;
    }

    /// <summary>Validates version, reserved capability flags and numeric bounds.</summary>
    public FecProtocolError Validate()
    {
        if (Version != QuicFecProtocol.Version) return FecProtocolError.InvalidVersion;
        if (((byte)Flags & ~(QuicFecProtocol.TcpFecFlag | QuicFecProtocol.UdpFecFlag | QuicFecProtocol.FeedbackV2Flag)) != 0) return FecProtocolError.InvalidFlags;
        if (MaxBlockK is < QuicFecProtocol.MinHelloBlockK or > QuicFecProtocol.MaxHelloBlockK) return FecProtocolError.InvalidBlockSize;
        if (MaxParityR > CauchyReedSolomon.MaxParityR) return FecProtocolError.InvalidField;
        if (MaxSymbolBytes is < QuicFecProtocol.MinHelloSymbolBytes or > QuicFecProtocol.MaxHelloSymbolBytes) return FecProtocolError.InvalidSymbolSize;
        if (MaxBlockK + MaxParityR > CauchyReedSolomon.MaxTotalSymbols) return FecProtocolError.InvalidField;
        return FecProtocolError.None;
    }

    /// <summary>
    /// Intersects client and server capability records: flags are ANDed and each
    /// numeric limit is the minimum. A zero flag intersection is returned as
    /// <see cref="FecProtocolError.NoCommonCapability"/> so callers fail closed.
    /// </summary>
    public static bool TryNegotiate(in FecCapabilities client, in FecCapabilities server, out FecCapabilities negotiated, out FecProtocolError error)
    {
        negotiated = default;
        error = client.Validate();
        if (error != FecProtocolError.None) return false;
        error = server.Validate();
        if (error != FecProtocolError.None) return false;
        if (client.Version != server.Version)
        {
            error = FecProtocolError.InvalidVersion;
            return false;
        }
        var flags = (FecCapabilityFlags)((byte)client.Flags & (byte)server.Flags);
        if ((flags & (FecCapabilityFlags.TcpFec | FecCapabilityFlags.UdpFec)) == FecCapabilityFlags.None)
        {
            error = FecProtocolError.NoCommonCapability;
            return false;
        }
        // SYNC/REPORT_V2 is the TCP FEC feedback contract only. UDP-only profiles use
        // PLAIN/DATA/REPAIR frames and must remain negotiable without FeedbackV2; if the
        // intersection includes TCP FEC, both peers still need V2 or admission fails closed.
        if ((flags & FecCapabilityFlags.TcpFec) != 0
            && (!client.SupportsFeedbackV2 || !server.SupportsFeedbackV2))
        {
            error = FecProtocolError.MissingFeedbackV2;
            return false;
        }
        negotiated = new FecCapabilities(
            client.Version,
            flags,
            Math.Min(client.MaxBlockK, server.MaxBlockK),
            Math.Min(client.MaxParityR, server.MaxParityR),
            Math.Min(client.MaxSymbolBytes, server.MaxSymbolBytes));
        return true;
    }
}
