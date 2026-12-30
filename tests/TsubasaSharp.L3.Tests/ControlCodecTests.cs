using System.Net;

namespace TsubasaSharp.L3.Tests;

public sealed class ControlCodecTests
{
    private const string HelloHex = "010100030305dc";
    private const string OfferHex = "010200220000000000000001003c030005dc64400a02fd000010000000000000000000000002";
    private const string ConfirmHex = "010300080000000000000001";
    private const string ConfirmedHex = "010400080000000000000001";
    private const string RenewHex = "010500080000000000000001";
    private const string RenewedHex = "0106000a0000000000000001003c";
    private const string ByeHex = "0107000a00000000000000010001";
    private const string ErrorHex = "010800021204";
    private const string ErrorCloseHex = "010800021102";

    private static byte[] With(string hex, params (int Index, byte Value)[] changes)
    {
        byte[] bytes = TestHex.Bytes(hex);
        foreach ((int index, byte value) in changes)
        {
            bytes[index] = value;
        }

        return bytes;
    }

    [Fact]
    public void Golden_control_vectors_encode_and_decode_exactly()
    {
        (L3ControlMessage Message, string Hex)[] vectors =
        [
            (new L3Hello(3, 1500), HelloHex),
            (new L3Offer(1, 60, 3, 1500, IPAddress.Parse("100.64.10.2"), IPAddress.Parse("fd00:10::2")), OfferHex),
            (new L3Confirm(1), ConfirmHex),
            (new L3Confirmed(1), ConfirmedHex),
            (new L3Renew(1), RenewHex),
            (new L3Renewed(1, 60), RenewedHex),
            (new L3Bye(1, 1), ByeHex),
            (new L3Error(L3ErrorCodes.MtuRejected), ErrorHex),
            (new L3Error(L3CloseCodes.TunnelUnavailable), ErrorCloseHex),
        ];

        foreach ((L3ControlMessage message, string hex) in vectors)
        {
            byte[] encoded = L3ControlCodec.Encode(message);
            Assert.Equal(hex, TestHex.Text(encoded));
            Assert.True(L3ControlCodec.TryDecode(TestHex.Bytes(hex), out L3ControlMessage? decoded, out L3ProtocolError error), hex);
            Assert.Equal(L3ProtocolError.None, error);
            Assert.Equal(message, decoded);
        }
    }

    [Fact]
    public void Encode_writes_digits_and_length_prefix_correctly()
    {
        Assert.Equal("01 01 00 03 03 05 dc".Replace(" ", string.Empty), TestHex.Text(L3ControlCodec.Encode(new L3Hello(3, 1500))));
        Assert.Equal(L3ControlCodec.MaxFrameLength, L3ControlCodec.Encode(new L3Offer(1, 60, 3, 1500, IPAddress.Parse("100.64.10.2"), IPAddress.Parse("fd00:10::2"))).Length);
    }

    [Fact]
    public void DecodeFromStream_handles_partial_frames_and_concatenation()
    {
        byte[] first = L3ControlCodec.Encode(new L3Hello(3, 1500));
        byte[] second = L3ControlCodec.Encode(new L3Confirm(42));
        byte[] third = L3ControlCodec.Encode(new L3Error(L3ErrorCodes.LeaseNotFound));
        byte[] all = [.. first, .. second, .. third];

        for (int prefix = 0; prefix < first.Length; prefix++)
        {
            Assert.False(L3ControlCodec.TryDecodeFromStream(first.AsSpan(0, prefix), out _, out int consumed, out L3ProtocolError error));
            Assert.Equal(L3ProtocolError.NeedMoreData, error);
            Assert.Equal(0, consumed);
        }

        int offset = 0;
        List<L3ControlMessage> messages = [];
        while (offset < all.Length)
        {
            if (!L3ControlCodec.TryDecodeFromStream(all.AsSpan(offset), out L3ControlMessage? message, out int consumed, out L3ProtocolError error))
            {
                Assert.Fail("decode failed: " + error);
            }

            Assert.True(consumed > 0);
            messages.Add(message!);
            offset += consumed;
        }

        Assert.Equal(offset, all.Length);
        Assert.Equal(3, messages.Count);
        Assert.Equal(new L3Hello(3, 1500), messages[0]);
        Assert.Equal(new L3Confirm(42), messages[1]);
        Assert.Equal(new L3Error(L3ErrorCodes.LeaseNotFound), messages[2]);
    }

    [Fact]
    public void DecodeFromStream_fails_fast_for_invalid_version_type_or_length()
    {
        Assert.False(L3ControlCodec.TryDecodeFromStream([0x02], out _, out _, out L3ProtocolError versionError));
        Assert.Equal(L3ProtocolError.UnsupportedVersion, versionError);
        Assert.False(L3ControlCodec.TryDecodeFromStream([0x01, 0x09], out _, out _, out L3ProtocolError typeError));
        Assert.Equal(L3ProtocolError.UnknownFrameType, typeError);
        Assert.False(L3ControlCodec.TryDecodeFromStream([0x01, 0x03, 0x00, 0x09], out _, out _, out L3ProtocolError lengthError));
        Assert.Equal(L3ProtocolError.LengthMismatch, lengthError);
        Assert.False(L3ControlCodec.TryDecodeFromStream([0x01, 0x03, 0x00, 0x08, 0x00], out _, out _, out L3ProtocolError needMore));
        Assert.Equal(L3ProtocolError.NeedMoreData, needMore);
    }

    [Fact]
    public void Decode_rejects_every_malformed_shape_with_protocol_violation()
    {
        (string Name, byte[] Frame, L3ProtocolError Error)[] cases =
        [
            ("empty", [], L3ProtocolError.Truncated),
            ("two bytes", [0x01, 0x01], L3ProtocolError.Truncated),
            ("short header", [0x01, 0x01, 0x00], L3ProtocolError.Truncated),
            ("short body", TestHex.Bytes(HelloHex)[..6], L3ProtocolError.Truncated),
            ("bad version", With(HelloHex, (0, 0x02)), L3ProtocolError.UnsupportedVersion),
            ("unknown type", With(HelloHex, (1, 0x09), (2, 0x00), (3, 0x00)), L3ProtocolError.UnknownFrameType),
            ("type zero", With(HelloHex, (1, 0x00), (2, 0x00), (3, 0x00)), L3ProtocolError.UnknownFrameType),
            ("declared length wrong", With(HelloHex, (2, 0x00), (3, 0x04)), L3ProtocolError.LengthMismatch),
            ("declared length huge", With(HelloHex, (2, 0x00), (3, 0x40)), L3ProtocolError.LengthMismatch),
            ("trailing bytes", [.. TestHex.Bytes(HelloHex), 0x00], L3ProtocolError.TrailingBytes),
            ("hello family zero", With(HelloHex, (4, 0x00)), L3ProtocolError.InvalidFamilyMask),
            ("hello family unknown bit", With(HelloHex, (4, 0x04)), L3ProtocolError.InvalidFamilyMask),
            ("hello mtu low", With(HelloHex, (5, 0x04), (6, 0xFF)), L3ProtocolError.InvalidMtu),
            ("hello mtu high", With(HelloHex, (5, 0x05), (6, 0xDD)), L3ProtocolError.InvalidMtu),
            ("offer lease zero", With(OfferHex, (11, 0x00)), L3ProtocolError.InvalidLeaseId),
            ("offer family zero", With(OfferHex, (14, 0x00)), L3ProtocolError.InvalidFamilyMask),
            ("offer family unknown bit", With(OfferHex, (14, 0x04)), L3ProtocolError.InvalidFamilyMask),
            ("offer reserved nonzero", With(OfferHex, (15, 0x01)), L3ProtocolError.ReservedNonZero),
            ("offer ttl zero", With(OfferHex, (12, 0x00), (13, 0x00)), L3ProtocolError.InvalidTtl),
            ("offer ttl high", With(OfferHex, (12, 0x01), (13, 0x2D)), L3ProtocolError.InvalidTtl),
            ("offer mtu low", With(OfferHex, (16, 0x04), (17, 0xFF)), L3ProtocolError.InvalidMtu),
            ("offer mtu high", With(OfferHex, (16, 0x05), (17, 0xDD)), L3ProtocolError.InvalidMtu),
            ("offer ipv4 absent but nonzero", With(OfferHex, (14, 0x02)), L3ProtocolError.InvalidAddress),
            ("offer ipv6 absent but nonzero", With(OfferHex, (14, 0x01)), L3ProtocolError.InvalidAddress),
            ("offer ipv4 zero", With(OfferHex, (18, 0x00), (19, 0x00), (20, 0x00), (21, 0x00)), L3ProtocolError.InvalidAddress),
            ("offer ipv4 multicast", With(OfferHex, (18, 0xE0), (19, 0x00), (20, 0x00), (21, 0x01)), L3ProtocolError.InvalidAddress),
            ("offer ipv4 class E", With(OfferHex, (18, 0xF0), (19, 0x00), (20, 0x00), (21, 0x01)), L3ProtocolError.InvalidAddress),
            ("offer ipv4 this-network", With(OfferHex, (18, 0x00), (19, 0x01), (20, 0x02), (21, 0x03)), L3ProtocolError.InvalidAddress),
            ("offer ipv4 family mismatch", With(OfferHex, (14, 0x02)), L3ProtocolError.InvalidAddress),
            ("offer ipv6 zero", With(OfferHex, (22, 0x00), (23, 0x00), (24, 0x00), (25, 0x00), (26, 0x00), (27, 0x00), (28, 0x00), (29, 0x00), (30, 0x00), (31, 0x00), (32, 0x00), (33, 0x00), (34, 0x00), (35, 0x00), (36, 0x00), (37, 0x00)), L3ProtocolError.InvalidAddress),
            ("offer ipv6 multicast", With(OfferHex, (22, 0xFF), (23, 0x02), (24, 0x00), (25, 0x00), (26, 0x00), (27, 0x00), (28, 0x00), (29, 0x00), (30, 0x00), (31, 0x00), (32, 0x00), (33, 0x00), (34, 0x00), (35, 0x00), (36, 0x00), (37, 0x01)), L3ProtocolError.InvalidAddress),
            ("offer ipv6 mapped ipv4", With(OfferHex, (22, 0x00), (23, 0x00), (24, 0x00), (25, 0x00), (26, 0x00), (27, 0x00), (28, 0x00), (29, 0x00), (30, 0x00), (31, 0x00), (32, 0xFF), (33, 0xFF), (34, 0x08), (35, 0x08), (36, 0x08), (37, 0x08)), L3ProtocolError.InvalidAddress),
            ("confirm lease zero", TestHex.Bytes("010300080000000000000000"), L3ProtocolError.InvalidLeaseId),
            ("confirmed lease zero", TestHex.Bytes("010400080000000000000000"), L3ProtocolError.InvalidLeaseId),
            ("renew lease zero", TestHex.Bytes("010500080000000000000000"), L3ProtocolError.InvalidLeaseId),
            ("renewed lease zero", TestHex.Bytes("0106000a0000000000000000003c"), L3ProtocolError.InvalidLeaseId),
            ("renewed ttl zero", With(RenewedHex, (12, 0x00), (13, 0x00)), L3ProtocolError.InvalidTtl),
            ("renewed ttl high", With(RenewedHex, (12, 0x01), (13, 0x2D)), L3ProtocolError.InvalidTtl),
            ("bye lease zero", TestHex.Bytes("0107000a00000000000000000001"), L3ProtocolError.InvalidLeaseId),
            ("error code zero", TestHex.Bytes("010800020000"), L3ProtocolError.InvalidErrorCode),
            ("error code unknown", TestHex.Bytes("010800029999"), L3ProtocolError.InvalidErrorCode),
        ];

        foreach ((string name, byte[] frame, L3ProtocolError expected) in cases)
        {
            bool result = L3ControlCodec.TryDecode(frame, out L3ControlMessage? message, out L3ProtocolError error);
            Assert.False(result, name);
            Assert.Null(message);
            Assert.True(error == expected, name + ": expected " + expected + " got " + error);
            Assert.Equal(L3CloseCodes.ProtocolViolation, error.ToCloseCode());
        }
    }

    [Fact]
    public void Boundary_values_roundtrip()
    {
        L3ControlMessage[] messages =
        [
            new L3Hello(1, 1280),
            new L3Hello(2, 1500),
            new L3Hello(3, 1400),
            new L3Offer(42, 1, 1, 1280, IPAddress.Parse("100.64.10.9"), IPAddress.IPv6Any),
            new L3Offer(43, 300, 2, 1500, IPAddress.Any, IPAddress.Parse("fd00:10::9")),
            new L3Offer(44, 60, 3, 1500, IPAddress.Parse("10.0.0.2"), IPAddress.Parse("fd00::2")),
            new L3Renewed(7, 1),
            new L3Renewed(7, 300),
            new L3Bye(9, 0),
            new L3Bye(9, 65535),
            new L3Error(L3CloseCodes.AuthenticationRejected),
            new L3Error(L3CloseCodes.ProtocolViolation),
            new L3Error(L3CloseCodes.ServerShutdown),
            new L3Error(L3CloseCodes.HandlerFailure),
            new L3Error(L3CloseCodes.LeaseExpired),
            new L3Error(L3CloseCodes.ClientShutdown),
            new L3Error(L3ErrorCodes.LeaseStateInvalid),
            new L3Error(L3ErrorCodes.AddressPoolExhausted),
            new L3Error(L3ErrorCodes.FamilyUnavailable),
            new L3Error(L3ErrorCodes.GatewayUnavailable),
            new L3Error(L3ErrorCodes.PolicyDenied),
        ];

        foreach (L3ControlMessage message in messages)
        {
            byte[] encoded = L3ControlCodec.Encode(message);
            Assert.True(L3ControlCodec.TryDecode(encoded, out L3ControlMessage? decoded, out L3ProtocolError error), error.ToString());
            Assert.Equal(message, decoded);
        }
    }

    [Fact]
    public void Encode_rejects_invalid_messages()
    {
        IPAddress v4 = IPAddress.Parse("100.64.10.2");
        IPAddress v6 = IPAddress.Parse("fd00:10::2");
        L3ControlMessage[] invalid =
        [
            new L3Hello(0, 1500),
            new L3Hello(4, 1500),
            new L3Hello(3, 1279),
            new L3Hello(3, 1501),
            new L3Confirm(0),
            new L3Confirmed(0),
            new L3Renew(0),
            new L3Renewed(0, 60),
            new L3Renewed(1, 0),
            new L3Renewed(1, 301),
            new L3Bye(0, 0),
            new L3Error(0),
            new L3Error(0x9999),
            new L3Offer(0, 60, 3, 1500, v4, v6),
            new L3Offer(1, 0, 3, 1500, v4, v6),
            new L3Offer(1, 301, 3, 1500, v4, v6),
            new L3Offer(1, 60, 0, 1500, v4, v6),
            new L3Offer(1, 60, 4, 1500, v4, v6),
            new L3Offer(1, 60, 3, 1279, v4, v6),
            new L3Offer(1, 60, 3, 1501, v4, v6),
            new L3Offer(1, 60, 1, 1500, v4, v6),
            new L3Offer(1, 60, 2, 1500, v4, v6),
            new L3Offer(1, 60, 3, 1500, IPAddress.Any, v6),
            new L3Offer(1, 60, 3, 1500, v4, IPAddress.IPv6Any),
            new L3Offer(1, 60, 3, 1500, IPAddress.Parse("224.0.0.1"), v6),
            new L3Offer(1, 60, 3, 1500, v4, IPAddress.Parse("ff02::1")),
            new L3Offer(1, 60, 3, 1500, v4, IPAddress.Parse("::ffff:8.8.8.8")),
            new L3Offer(1, 60, 1, 1500, IPAddress.Parse("fd00::2"), IPAddress.IPv6Any),
        ];

        foreach (L3ControlMessage message in invalid)
        {
            Assert.Throws<ArgumentException>(() => L3ControlCodec.Encode(message));
        }

        Assert.Throws<ArgumentNullException>(() => L3ControlCodec.Encode(null!));
    }

    [Fact]
    public void TryEncode_requires_exact_buffer_and_matches_Encode()
    {
        byte[] expected = L3ControlCodec.Encode(new L3Renewed(5, 30));
        byte[] destination = new byte[expected.Length];
        Assert.True(L3ControlCodec.TryEncode(new L3Renewed(5, 30), destination, out int written, out L3ProtocolError error));
        Assert.Equal(L3ProtocolError.None, error);
        Assert.Equal(expected.Length, written);
        Assert.Equal(expected, destination);
        Assert.Throws<ArgumentException>(() => L3ControlCodec.TryEncode(new L3Renewed(5, 30), destination.AsSpan(0, expected.Length - 1), out _, out _));
    }
}
