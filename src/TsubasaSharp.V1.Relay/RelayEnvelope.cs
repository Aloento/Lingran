using System.Buffers.Binary;
using System.Text;
using TsubasaSharp.V1.Identity;

namespace TsubasaSharp.V1.Relay;

/// <summary>Why a relay application envelope was refused. None means it was structurally valid.</summary>
public enum RelayEnvelopeError
{
    None = 0,
    TooShort = 1,
    InvalidLength = 2,
    InvalidMagic = 3,
    UnsupportedVersion = 4,
    UnsupportedType = 5,
    NonZeroFlags = 6,
    NonZeroReserved = 7,
    InvalidHeaderLength = 8,
    InvalidRouteLength = 9,
    InvalidHopCount = 10,
    InvalidIdentifier = 11,
    DuplicateHop = 12,
    HopRouteMismatch = 13,
    NonZeroPadding = 14,
}

/// <summary>
/// Provisional internal v1 application header written once at the start of every TS1 ReliableBytes
/// flow admitted by a relay. It is not TS1 wire framing and does not authenticate the payload.
/// The fixed encoded length is 176 bytes; the remaining flow bytes are opaque payload.
/// </summary>
public sealed class RelayEnvelope
{
    /// <summary>The fixed encoded header length in bytes.</summary>
    public const int HeaderLength = 176;

    /// <summary>The prefix needed to validate and read the declared header length.</summary>
    public const int PrefixLength = 16;

    /// <summary>The largest route accepted by the wire format.</summary>
    public const int MaxRouteHops = 6;

    /// <summary>The only supported envelope version.</summary>
    public const byte Version = 1;

    /// <summary>The only supported envelope type: an opaque ReliableBytes payload.</summary>
    public const byte ReliableBytesType = 1;

    private static ReadOnlySpan<byte> Magic => "TSRL"u8;

    private readonly RelayNodeId[] _route;
    private readonly IReadOnlyList<RelayNodeId> _routeView;

    private RelayEnvelope(RelayRouteId routeId, ShareRequestId requestId, RelayNodeId[] route)
    {
        RouteId = routeId;
        RequestId = requestId;
        _route = route;
        _routeView = Array.AsReadOnly(route);
    }

    /// <summary>The configured route identifier; never an address or a routing instruction by itself.</summary>
    public RelayRouteId RouteId { get; }

    /// <summary>The current hop, which must equal the first element of <see cref="Route"/>.</summary>
    public RelayNodeId HopId => _route[0];

    /// <summary>The end-to-end correlation identifier. Every hop sees it.</summary>
    public ShareRequestId RequestId { get; }

    /// <summary>The remaining ordered hop suffix, beginning with the current hop and ending at the destination.</summary>
    public IReadOnlyList<RelayNodeId> Route => _routeView;

    /// <summary>The final destination hop of this route.</summary>
    public RelayNodeId FinalHopId => _route[^1];

    /// <summary>Builds and validates a route that starts at the receiving hop and ends at the destination.</summary>
    /// <exception cref="ArgumentException">An identifier, route, or hop count is invalid.</exception>
    public static RelayEnvelope Create(RelayRouteId routeId, ShareRequestId requestId, IReadOnlyList<RelayNodeId> route)
    {
        ArgumentNullException.ThrowIfNull(route);
        if (routeId.IsEmpty)
        {
            throw new ArgumentException("The route identifier must be non-empty.", nameof(routeId));
        }

        if (requestId.IsEmpty)
        {
            throw new ArgumentException("The request identifier must be non-empty.", nameof(requestId));
        }

        if (route.Count is < 1 or > MaxRouteHops)
        {
            throw new ArgumentException($"A route must contain between 1 and {MaxRouteHops} hops.", nameof(route));
        }

        var copy = new RelayNodeId[route.Count];
        var seen = new HashSet<RelayNodeId>();
        for (int i = 0; i < copy.Length; i++)
        {
            RelayNodeId hop = route[i];
            if (hop.IsEmpty)
            {
                throw new ArgumentException("A route hop identifier must be non-empty.", nameof(route));
            }

            if (!seen.Add(hop))
            {
                throw new ArgumentException("A route may not repeat a hop.", nameof(route));
            }

            copy[i] = hop;
        }

        return new RelayEnvelope(routeId, requestId, copy);
    }

    /// <summary>Encodes the fixed 176-byte provisional v1 header.</summary>
    public byte[] Encode()
    {
        byte[] encoded = new byte[HeaderLength];
        Span<byte> span = encoded;
        Magic.CopyTo(span);
        span[4] = Version;
        span[5] = ReliableBytesType;
        span[6] = 0;
        span[7] = 0;
        BinaryPrimitives.WriteUInt16LittleEndian(span.Slice(8, 2), HeaderLength);
        int routeLength = _route.Length * 16;
        BinaryPrimitives.WriteUInt16LittleEndian(span.Slice(10, 2), (ushort)routeLength);
        RouteId.WriteTo(span.Slice(12, 16));
        HopId.WriteTo(span.Slice(28, 16));
        // Bytes 44..47 are the reserved u32 and remain zero.
        byte[] requestBytes = Convert.FromHexString(RequestId.Value);
        requestBytes.CopyTo(span.Slice(48, 32));
        for (int i = 0; i < _route.Length; i++)
        {
            _route[i].WriteTo(span.Slice(80 + (i * 16), 16));
        }

        return encoded;
    }

    /// <summary>
    /// Validates the first 16 bytes and returns the declared header length. This version accepts only
    /// the fixed 176-byte header, so callers can read the remaining bytes with confidence.
    /// </summary>
    public static bool TryReadHeaderLength(ReadOnlySpan<byte> prefix, out int headerLength, out RelayEnvelopeError error)
    {
        headerLength = 0;
        if (prefix.Length < PrefixLength)
        {
            error = RelayEnvelopeError.TooShort;
            return false;
        }

        if (prefix.Length > PrefixLength)
        {
            error = RelayEnvelopeError.InvalidLength;
            return false;
        }

        if (!prefix[..4].SequenceEqual(Magic))
        {
            error = RelayEnvelopeError.InvalidMagic;
            return false;
        }

        if (prefix[4] != Version)
        {
            error = RelayEnvelopeError.UnsupportedVersion;
            return false;
        }

        if (prefix[5] != ReliableBytesType)
        {
            error = RelayEnvelopeError.UnsupportedType;
            return false;
        }

        if (prefix[6] != 0)
        {
            error = RelayEnvelopeError.NonZeroFlags;
            return false;
        }

        if (prefix[7] != 0)
        {
            error = RelayEnvelopeError.NonZeroReserved;
            return false;
        }

        ushort declared = BinaryPrimitives.ReadUInt16LittleEndian(prefix.Slice(8, 2));
        if (declared != HeaderLength)
        {
            error = RelayEnvelopeError.InvalidHeaderLength;
            return false;
        }

        int routeLength = BinaryPrimitives.ReadUInt16LittleEndian(prefix.Slice(10, 2));
        if (routeLength < 16 || routeLength > MaxRouteHops * 16 || routeLength % 16 != 0)
        {
            error = RelayEnvelopeError.InvalidRouteLength;
            return false;
        }

        headerLength = declared;
        error = RelayEnvelopeError.None;
        return true;
    }

    /// <summary>Decodes exactly one complete 176-byte header and validates every field and padding byte.</summary>
    public static bool TryDecode(
        ReadOnlySpan<byte> encoded,
        out RelayEnvelope? envelope,
        out RelayEnvelopeError error)
    {
        envelope = null;
        if (encoded.Length < HeaderLength)
        {
            error = RelayEnvelopeError.TooShort;
            return false;
        }

        if (encoded.Length > HeaderLength)
        {
            error = RelayEnvelopeError.InvalidLength;
            return false;
        }

        if (!TryReadHeaderLength(encoded[..PrefixLength], out int headerLength, out error))
        {
            return false;
        }

        if (headerLength != HeaderLength)
        {
            error = RelayEnvelopeError.InvalidHeaderLength;
            return false;
        }

        if (BinaryPrimitives.ReadUInt32LittleEndian(encoded.Slice(44, 4)) != 0)
        {
            error = RelayEnvelopeError.NonZeroReserved;
            return false;
        }

        if (!RelayRouteId.TryFromBytes(encoded.Slice(12, 16), out RelayRouteId routeId) ||
            !RelayNodeId.TryFromBytes(encoded.Slice(28, 16), out RelayNodeId hopId))
        {
            error = RelayEnvelopeError.InvalidIdentifier;
            return false;
        }

        ReadOnlySpan<byte> requestBytes = encoded.Slice(48, 32);
        bool requestIsZero = true;
        foreach (byte value in requestBytes)
        {
            if (value != 0)
            {
                requestIsZero = false;
                break;
            }
        }

        if (requestIsZero)
        {
            error = RelayEnvelopeError.InvalidIdentifier;
            return false;
        }

        ShareRequestId requestId = ShareRequestId.FromBytes(requestBytes);
        int routeLength = BinaryPrimitives.ReadUInt16LittleEndian(encoded.Slice(10, 2));
        int hopCount = routeLength / 16;
        var route = new RelayNodeId[hopCount];
        var seen = new HashSet<RelayNodeId>();
        for (int i = 0; i < hopCount; i++)
        {
            if (!RelayNodeId.TryFromBytes(encoded.Slice(80 + (i * 16), 16), out RelayNodeId hop))
            {
                error = RelayEnvelopeError.InvalidIdentifier;
                return false;
            }

            if (!seen.Add(hop))
            {
                error = RelayEnvelopeError.DuplicateHop;
                return false;
            }

            route[i] = hop;
        }

        if (route[0] != hopId)
        {
            error = RelayEnvelopeError.HopRouteMismatch;
            return false;
        }

        for (int i = 80 + routeLength; i < HeaderLength; i++)
        {
            if (encoded[i] != 0)
            {
                error = RelayEnvelopeError.NonZeroPadding;
                return false;
            }
        }

        envelope = new RelayEnvelope(routeId, requestId, route);
        error = RelayEnvelopeError.None;
        return true;
    }

    /// <summary>Decodes one header or throws when it is invalid.</summary>
    public static RelayEnvelope Decode(ReadOnlySpan<byte> encoded)
    {
        if (!TryDecode(encoded, out RelayEnvelope? envelope, out RelayEnvelopeError error))
        {
            throw new ArgumentException($"Invalid relay envelope: {error}.", nameof(encoded));
        }

        return envelope!;
    }
}
