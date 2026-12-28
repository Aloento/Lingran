using System.Buffers.Binary;
using TsubasaSharp.V1.Identity;

namespace TsubasaSharp.V1.Relay.Tests;

public sealed class RelayEnvelopeTests
{
    private static byte[] Encode(params RelayNodeId[] hops) =>
        RelayEnvelope.Create(RelayRouteId.New(), ShareRequestId.New(), hops).Encode();

    private static void AssertError(byte[] encoded, RelayEnvelopeError expected)
    {
        Assert.False(RelayEnvelope.TryDecode(encoded, out RelayEnvelope? envelope, out RelayEnvelopeError error));
        Assert.Null(envelope);
        Assert.Equal(expected, error);
        Assert.Throws<ArgumentException>(() => RelayEnvelope.Decode(encoded));
    }

    [Fact]
    public void Round_trip_is_exactly_176_bytes_and_preserves_fields()
    {
        RelayRouteId routeId = RelayRouteId.New();
        ShareRequestId requestId = ShareRequestId.New();
        RelayNodeId a = RelayNodeId.New();
        RelayNodeId b = RelayNodeId.New();
        RelayEnvelope envelope = RelayEnvelope.Create(routeId, requestId, new[] { a, b });
        byte[] encoded = envelope.Encode();

        Assert.Equal(176, encoded.Length);
        Assert.True(RelayEnvelope.TryReadHeaderLength(encoded.AsSpan(0, 16), out int headerLength, out RelayEnvelopeError prefixError));
        Assert.Equal(176, headerLength);
        Assert.Equal(RelayEnvelopeError.None, prefixError);
        Assert.True(RelayEnvelope.TryDecode(encoded, out RelayEnvelope? decoded, out RelayEnvelopeError error));
        Assert.Equal(RelayEnvelopeError.None, error);
        Assert.NotNull(decoded);
        Assert.Equal(routeId, decoded.RouteId);
        Assert.Equal(requestId.Value, decoded.RequestId.Value);
        Assert.Equal(a, decoded.HopId);
        Assert.Equal(b, decoded.FinalHopId);
        Assert.True(decoded.Route.SequenceEqual(new[] { a, b }));
        Assert.Equal(encoded, decoded.Encode());
    }

    [Fact]
    public void Decode_rejects_length_magic_version_type_flags_reserved_and_length_fields()
    {
        byte[] encoded = Encode(RelayNodeId.New(), RelayNodeId.New());
        AssertError(encoded[..175], RelayEnvelopeError.TooShort);
        AssertError([.. encoded, 0], RelayEnvelopeError.InvalidLength);
        AssertError(Mutate(b => b[0] ^= 1), RelayEnvelopeError.InvalidMagic);
        AssertError(Mutate(b => b[4] = 2), RelayEnvelopeError.UnsupportedVersion);
        AssertError(Mutate(b => b[5] = 2), RelayEnvelopeError.UnsupportedType);
        AssertError(Mutate(b => b[6] = 1), RelayEnvelopeError.NonZeroFlags);
        AssertError(Mutate(b => b[7] = 1), RelayEnvelopeError.NonZeroReserved);
        AssertError(Mutate(b => BinaryPrimitives.WriteUInt16LittleEndian(b.AsSpan(8, 2), 177)), RelayEnvelopeError.InvalidHeaderLength);
        AssertError(Mutate(b => BinaryPrimitives.WriteUInt16LittleEndian(b.AsSpan(10, 2), 0)), RelayEnvelopeError.InvalidRouteLength);
        AssertError(Mutate(b => BinaryPrimitives.WriteUInt16LittleEndian(b.AsSpan(10, 2), 17)), RelayEnvelopeError.InvalidRouteLength);
        AssertError(Mutate(b => b[44] = 1), RelayEnvelopeError.NonZeroReserved);

        byte[] Mutate(Action<byte[]> change)
        {
            byte[] copy = encoded.ToArray();
            change(copy);
            return copy;
        }
    }

    [Fact]
    public void Decode_rejects_invalid_identifiers_duplicate_hop_hop_mismatch_and_trailing_bytes()
    {
        RelayNodeId a = RelayNodeId.New();
        RelayNodeId b = RelayNodeId.New();
        byte[] encoded = Encode(a, b);
        AssertError(Mutate(b => b.AsSpan(12, 16).Clear()), RelayEnvelopeError.InvalidIdentifier);
        AssertError(Mutate(b => b.AsSpan(28, 16).Clear()), RelayEnvelopeError.InvalidIdentifier);
        AssertError(Mutate(b => b.AsSpan(48, 32).Clear()), RelayEnvelopeError.InvalidIdentifier);
        AssertError(Mutate(b => b.AsSpan(96, 16).Clear()), RelayEnvelopeError.InvalidIdentifier);
        AssertError(Mutate(b => b.AsSpan(80, 16).CopyTo(b.AsSpan(96, 16))), RelayEnvelopeError.DuplicateHop);
        AssertError(Mutate(b => RelayNodeId.New().WriteTo(b.AsSpan(28, 16))), RelayEnvelopeError.HopRouteMismatch);
        AssertError(Mutate(b => b[175] = 1), RelayEnvelopeError.NonZeroPadding);

        byte[] Mutate(Action<byte[]> change)
        {
            byte[] copy = encoded.ToArray();
            change(copy);
            return copy;
        }
    }

    [Fact]
    public void Create_rejects_empty_duplicate_and_excessive_hops_and_missing_identifiers()
    {
        RelayNodeId a = RelayNodeId.New();
        RelayNodeId b = RelayNodeId.New();
        RelayNodeId[] tooMany = Enumerable.Range(0, 7).Select(_ => RelayNodeId.New()).ToArray();

        Assert.Throws<ArgumentException>(() => RelayEnvelope.Create(default, ShareRequestId.New(), new[] { a }));
        Assert.Throws<ArgumentException>(() => RelayEnvelope.Create(RelayRouteId.New(), ShareRequestId.New(), Array.Empty<RelayNodeId>()));
        Assert.Throws<ArgumentException>(() => RelayEnvelope.Create(RelayRouteId.New(), ShareRequestId.New(), new[] { a, a }));
        Assert.Throws<ArgumentException>(() => RelayEnvelope.Create(RelayRouteId.New(), ShareRequestId.New(), new[] { a, default(RelayNodeId) }));
        Assert.Throws<ArgumentException>(() => RelayEnvelope.Create(RelayRouteId.New(), ShareRequestId.New(), tooMany));
        Assert.Throws<ArgumentNullException>(() => RelayEnvelope.Create(RelayRouteId.New(), ShareRequestId.New(), null!));
    }
}