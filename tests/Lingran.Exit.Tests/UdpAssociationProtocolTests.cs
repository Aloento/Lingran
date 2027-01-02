using System.Buffers.Binary;
using System.Net;
using System.Security.Cryptography;

namespace Lingran.Exit.Tests;

public sealed class UdpAssociationProtocolTests
{
    private static byte[] Key(byte seed = 0x21) => Enumerable.Range(0, UdpAssociationProtocol.KeyBytes).Select(i => (byte)(seed + i)).ToArray();

    [Fact]
    public void Open_request_roundtrips_ipv4_and_ipv6()
    {
        var ipv4 = new UdpExitRequest(IPAddress.Parse("192.0.2.10"), 5353);
        byte[] encoded4 = UdpAssociationProtocol.EncodeOpenRequest(ipv4);
        Assert.Equal(UdpAssociationProtocol.MinControlRequestLength, encoded4.Length);
        Assert.True(UdpAssociationProtocol.TryDecodeOpenRequest(encoded4, out UdpExitRequest? decoded4, out UdpAssociationProtocolError error4));
        Assert.Equal(UdpAssociationProtocolError.None, error4);
        Assert.Equal(ipv4, decoded4);

        var ipv6 = new UdpExitRequest(IPAddress.Parse("2001:db8::1"), 53);
        byte[] encoded6 = UdpAssociationProtocol.EncodeOpenRequest(ipv6);
        Assert.Equal(UdpAssociationProtocol.MaxControlRequestLength, encoded6.Length);
        Assert.True(UdpAssociationProtocol.TryDecodeOpenRequest(encoded6, out UdpExitRequest? decoded6, out UdpAssociationProtocolError error6));
        Assert.Equal(UdpAssociationProtocolError.None, error6);
        Assert.Equal(ipv6, decoded6);
    }

    [Fact]
    public void Open_request_rejects_every_malformed_shape()
    {
        byte[] valid = UdpAssociationProtocol.EncodeOpenRequest(new UdpExitRequest(IPAddress.Parse("192.0.2.10"), 5353));

        AssertRejected([], UdpAssociationProtocolError.Truncated);
        AssertRejected(valid[..1], UdpAssociationProtocolError.Truncated);
        AssertRejected(valid[..2], UdpAssociationProtocolError.Truncated);
        AssertRejected(valid[..3], UdpAssociationProtocolError.Truncated);
        AssertRejected(valid[..8], UdpAssociationProtocolError.Truncated);
        AssertRejected([.. valid, 0], UdpAssociationProtocolError.TrailingData);
        AssertRejected([(byte)(UdpAssociationProtocol.WireVersion + 1), .. valid[1..]], UdpAssociationProtocolError.UnsupportedVersion);
        AssertRejected([valid[0], (byte)(UdpAssociationProtocol.ControlOpenKind + 1), .. valid[2..]], UdpAssociationProtocolError.InvalidKind);
        AssertRejected([valid[0], valid[1], 5, .. valid[3..]], UdpAssociationProtocolError.UnsupportedAddressFamily);

        byte[] zeroPort = (byte[])valid.Clone();
        zeroPort[3] = 0;
        zeroPort[4] = 0;
        AssertRejected(zeroPort, UdpAssociationProtocolError.InvalidPort);

        byte[] wildcard = (byte[])valid.Clone();
        Array.Clear(wildcard, UdpAssociationProtocol.ControlRequestPrefixLength, 4);
        AssertRejected(wildcard, UdpAssociationProtocolError.InvalidDestination);

        byte[] multicast = (byte[])valid.Clone();
        multicast[UdpAssociationProtocol.ControlRequestPrefixLength] = 224;
        AssertRejected(multicast, UdpAssociationProtocolError.InvalidDestination);

        Assert.Throws<ArgumentException>(() => UdpAssociationProtocol.EncodeOpenRequest(new UdpExitRequest(IPAddress.Any, 53)));
        Assert.Throws<ArgumentException>(() => UdpAssociationProtocol.EncodeOpenRequest(new UdpExitRequest(IPAddress.Parse("224.0.0.1"), 53)));
    }

    private static void AssertRejected(byte[] encoded, UdpAssociationProtocolError expected)
    {
        Assert.False(UdpAssociationProtocol.TryDecodeOpenRequest(encoded, out UdpExitRequest? request, out UdpAssociationProtocolError error));
        Assert.Equal(expected, error);
        Assert.Null(request);
    }

    [Fact]
    public void Response_roundtrips_success_and_failures()
    {
        byte[] c2s = Key(0x11);
        byte[] s2c = Key(0x81);
        byte[] success = UdpAssociationProtocol.EncodeSuccessResponse(0x0102030405060708UL, c2s, s2c);
        Assert.Equal(UdpAssociationProtocol.ControlSuccessResponseLength, success.Length);
        Assert.True(UdpAssociationProtocol.TryDecodeResponse(success, out UdpExitStatus status, out ulong id, out byte[]? decodedC2S, out byte[]? decodedS2C, out UdpAssociationProtocolError error));
        Assert.Equal(UdpAssociationProtocolError.None, error);
        Assert.Equal(UdpExitStatus.Success, status);
        Assert.Equal(0x0102030405060708UL, id);
        Assert.Equal(c2s, decodedC2S);
        Assert.Equal(s2c, decodedS2C);

        foreach (UdpExitStatus failure in Enum.GetValues<UdpExitStatus>().Where(static value => value != UdpExitStatus.Success))
        {
            byte[] encoded = UdpAssociationProtocol.EncodeFailureResponse(failure);
            Assert.Equal(UdpAssociationProtocol.ControlResponsePrefixLength, encoded.Length);
            Assert.True(UdpAssociationProtocol.TryDecodeResponse(encoded, out UdpExitStatus decoded, out ulong failureId, out byte[]? failureC2S, out byte[]? failureS2C, out UdpAssociationProtocolError failureError));
            Assert.Equal(UdpAssociationProtocolError.None, failureError);
            Assert.Equal(failure, decoded);
            Assert.Equal(0UL, failureId);
            Assert.Null(failureC2S);
            Assert.Null(failureS2C);
        }

        Assert.Throws<ArgumentOutOfRangeException>(() => UdpAssociationProtocol.EncodeFailureResponse(UdpExitStatus.Success));
        Assert.Throws<ArgumentOutOfRangeException>(() => UdpAssociationProtocol.EncodeSuccessResponse(0, c2s, s2c));
        Assert.Throws<ArgumentException>(() => UdpAssociationProtocol.EncodeSuccessResponse(1, c2s[..31], s2c));
        Assert.Throws<ArgumentException>(() => UdpAssociationProtocol.EncodeSuccessResponse(1, c2s, s2c[..31]));
    }

    [Fact]
    public void Response_decoder_rejects_malformed_shapes()
    {
        byte[] c2s = Key();
        byte[] s2c = Key(0x71);
        byte[] success = UdpAssociationProtocol.EncodeSuccessResponse(9, c2s, s2c);
        byte[] failure = UdpAssociationProtocol.EncodeFailureResponse(UdpExitStatus.Denied);

        AssertResponseRejected([], UdpAssociationProtocolError.Truncated);
        AssertResponseRejected([UdpAssociationProtocol.WireVersion], UdpAssociationProtocolError.Truncated);
        AssertResponseRejected([(byte)(UdpAssociationProtocol.WireVersion + 1), 0], UdpAssociationProtocolError.UnsupportedVersion);
        AssertResponseRejected([UdpAssociationProtocol.WireVersion, 0xFE], UdpAssociationProtocolError.UnknownStatus);
        AssertResponseRejected([.. failure, 0], UdpAssociationProtocolError.TrailingData);
        AssertResponseRejected(success[..^1], UdpAssociationProtocolError.Truncated);
        AssertResponseRejected([.. success, 0], UdpAssociationProtocolError.TrailingData);
        byte[] zeroId = (byte[])success.Clone();
        Array.Clear(zeroId, UdpAssociationProtocol.ControlResponsePrefixLength, UdpAssociationProtocol.AssociationIdBytes);
        AssertResponseRejected(zeroId, UdpAssociationProtocolError.InvalidAssociation);
    }

    private static void AssertResponseRejected(byte[] encoded, UdpAssociationProtocolError expected)
    {
        Assert.False(UdpAssociationProtocol.TryDecodeResponse(encoded, out _, out _, out byte[]? c2s, out byte[]? s2c, out UdpAssociationProtocolError error));
        Assert.Equal(expected, error);
        Assert.Null(c2s);
        Assert.Null(s2c);
    }

    [Fact]
    public void Datagram_roundtrips_at_plaintext_boundaries()
    {
        byte[] key = Key();
        foreach (int length in new[] { 0, 1, 512, UdpAssociationProtocol.MaxPlaintextPayloadBytes })
        {
            byte[] payload = new byte[length];
            for (int i = 0; i < length; i++) payload[i] = (byte)(i * 7 + length);
            byte[] packet = UdpAssociationProtocol.EncodeDatagram(42, UdpDatagramDirection.ClientToServer, 7, payload, key);
            Assert.Equal(UdpAssociationProtocol.DatagramHeaderLength + length + UdpAssociationProtocol.AuthenticationTagBytes, packet.Length);
            Assert.True(UdpAssociationProtocol.HasDatagramMagic(packet));
            Assert.Equal("LRUD"u8.ToArray(), packet[..4]);
            Assert.True(UdpAssociationProtocol.TryOpenDatagram(packet, key, UdpDatagramDirection.ClientToServer, out ulong id, out ulong counter, out byte[]? decoded, out UdpAssociationProtocolError error));
            Assert.Equal(UdpAssociationProtocolError.None, error);
            Assert.Equal(42UL, id);
            Assert.Equal(7UL, counter);
            Assert.Equal(payload, decoded);
        }

        Assert.Equal(UdpAssociationProtocol.MaxDatagramMessageLength, UdpAssociationProtocol.MaxPlaintextPayloadBytes + UdpAssociationProtocol.DatagramHeaderLength + UdpAssociationProtocol.AuthenticationTagBytes);
        Assert.Throws<ArgumentOutOfRangeException>(() => UdpAssociationProtocol.EncodeDatagram(1, UdpDatagramDirection.ClientToServer, 1, new byte[UdpAssociationProtocol.MaxPlaintextPayloadBytes + 1], key));
        Assert.Throws<ArgumentOutOfRangeException>(() => UdpAssociationProtocol.EncodeDatagram(0, UdpDatagramDirection.ClientToServer, 1, ReadOnlyMemory<byte>.Empty, key));
        Assert.Throws<ArgumentOutOfRangeException>(() => UdpAssociationProtocol.EncodeDatagram(1, UdpDatagramDirection.ClientToServer, 0, ReadOnlyMemory<byte>.Empty, key));
        Assert.Throws<ArgumentOutOfRangeException>(() => UdpAssociationProtocol.EncodeDatagram(1, (UdpDatagramDirection)3, 1, ReadOnlyMemory<byte>.Empty, key));
        Assert.Throws<ArgumentException>(() => UdpAssociationProtocol.EncodeDatagram(1, UdpDatagramDirection.ClientToServer, 1, ReadOnlyMemory<byte>.Empty, key[..31]));
        Assert.Throws<ArgumentException>(() => UdpAssociationProtocol.TryOpenDatagram(new byte[60], key[..31], UdpDatagramDirection.ClientToServer, out _, out _, out _, out _));
    }

    [Fact]
    public void Datagram_authenticates_header_payload_and_context()
    {
        byte[] key = Key();
        byte[] payload = "authenticated-datagram"u8.ToArray();
        byte[] packet = UdpAssociationProtocol.EncodeDatagram(0x1122334455667788UL, UdpDatagramDirection.ClientToServer, 3, payload, key);

        AssertOpenRejected(packet, key, UdpDatagramDirection.ServerToClient, UdpAssociationProtocolError.InvalidKind);
        AssertOpenRejected(packet, Key(0x99), UdpDatagramDirection.ClientToServer, UdpAssociationProtocolError.AuthenticationFailed);
        AssertOpenRejected(packet[..^1], key, UdpDatagramDirection.ClientToServer, UdpAssociationProtocolError.LengthMismatch);
        AssertOpenRejected([.. packet, 0], key, UdpDatagramDirection.ClientToServer, UdpAssociationProtocolError.LengthMismatch);
        AssertOpenRejected(packet[..^1], key, UdpDatagramDirection.ClientToServer, UdpAssociationProtocolError.LengthMismatch);

        byte[] tamperedPayload = (byte[])packet.Clone();
        tamperedPayload[UdpAssociationProtocol.DatagramHeaderLength] ^= 1;
        AssertOpenRejected(tamperedPayload, key, UdpDatagramDirection.ClientToServer, UdpAssociationProtocolError.AuthenticationFailed);

        byte[] tamperedTag = (byte[])packet.Clone();
        tamperedTag[^1] ^= 1;
        AssertOpenRejected(tamperedTag, key, UdpDatagramDirection.ClientToServer, UdpAssociationProtocolError.AuthenticationFailed);

        byte[] tamperedMagic = (byte[])packet.Clone();
        tamperedMagic[0] = (byte)'X';
        AssertOpenRejected(tamperedMagic, key, UdpDatagramDirection.ClientToServer, UdpAssociationProtocolError.InvalidKind);

        byte[] tamperedDirection = (byte[])packet.Clone();
        tamperedDirection[4] = (byte)UdpDatagramDirection.ServerToClient;
        AssertOpenRejected(tamperedDirection, key, UdpDatagramDirection.ClientToServer, UdpAssociationProtocolError.InvalidKind);

        byte[] tamperedLength = (byte[])packet.Clone();
        tamperedLength[UdpAssociationProtocol.DatagramHeaderLength - 1] ^= 1;
        AssertOpenRejected(tamperedLength, key, UdpDatagramDirection.ClientToServer, UdpAssociationProtocolError.LengthMismatch);

        foreach (int offset in new[] { 5, 10, 13, 15, 20 })
        {
            byte[] tamperedHeader = (byte[])packet.Clone();
            tamperedHeader[offset] ^= 1;
            AssertOpenRejected(tamperedHeader, key, UdpDatagramDirection.ClientToServer, UdpAssociationProtocolError.AuthenticationFailed);
        }

        byte[] wrongAssociation = (byte[])packet.Clone();
        wrongAssociation[5] ^= 1;
        wrongAssociation[4] = (byte)UdpDatagramDirection.ClientToServer;
        Assert.False(UdpAssociationProtocol.TryOpenDatagram(wrongAssociation, key, UdpDatagramDirection.ClientToServer, out _, out _, out byte[]? wrongPayload, out UdpAssociationProtocolError wrongError));
        Assert.Equal(UdpAssociationProtocolError.AuthenticationFailed, wrongError);
        Assert.Null(wrongPayload);
    }

    [Fact]
    public void Datagram_open_rejects_invalid_fields_and_extreme_lengths()
    {
        byte[] key = Key();
        byte[] packet = UdpAssociationProtocol.EncodeDatagram(1, UdpDatagramDirection.ServerToClient, 1, "x"u8.ToArray(), key);
        AssertOpenRejected([], key, UdpDatagramDirection.ServerToClient, UdpAssociationProtocolError.Truncated);
        AssertOpenRejected(new byte[UdpAssociationProtocol.DatagramHeaderLength + UdpAssociationProtocol.AuthenticationTagBytes - 1], key, UdpDatagramDirection.ServerToClient, UdpAssociationProtocolError.Truncated);
        AssertOpenRejected(new byte[UdpAssociationProtocol.MaxDatagramMessageLength + 1], key, UdpDatagramDirection.ServerToClient, UdpAssociationProtocolError.Oversized);

        byte[] zeroId = (byte[])packet.Clone();
        Array.Clear(zeroId, 5, UdpAssociationProtocol.AssociationIdBytes);
        AssertOpenRejected(zeroId, key, UdpDatagramDirection.ServerToClient, UdpAssociationProtocolError.InvalidAssociation);

        byte[] zeroCounter = (byte[])packet.Clone();
        Array.Clear(zeroCounter, 5 + UdpAssociationProtocol.AssociationIdBytes, UdpAssociationProtocol.CounterBytes);
        AssertOpenRejected(zeroCounter, key, UdpDatagramDirection.ServerToClient, UdpAssociationProtocolError.InvalidCounter);

        Assert.False(UdpAssociationProtocol.HasDatagramMagic("LRU"u8));
        Assert.True(UdpAssociationProtocol.HasDatagramMagic("LRUD"u8));
    }

    [Fact]
    public void Datagram_ciphertext_depends_on_direction_counter_and_key()
    {
        byte[] key = Key();
        byte[] payload = "same-payload"u8.ToArray();
        byte[] a = UdpAssociationProtocol.EncodeDatagram(1, UdpDatagramDirection.ClientToServer, 1, payload, key);
        byte[] b = UdpAssociationProtocol.EncodeDatagram(1, UdpDatagramDirection.ClientToServer, 2, payload, key);
        byte[] c = UdpAssociationProtocol.EncodeDatagram(1, UdpDatagramDirection.ServerToClient, 1, payload, key);
        byte[] d = UdpAssociationProtocol.EncodeDatagram(1, UdpDatagramDirection.ClientToServer, 1, payload, Key(0x33));
        int start = UdpAssociationProtocol.DatagramHeaderLength;
        int end = start + payload.Length;
        Assert.NotEqual(a.AsSpan(start, payload.Length).ToArray(), b.AsSpan(start, payload.Length).ToArray());
        Assert.NotEqual(a.AsSpan(start, payload.Length).ToArray(), d.AsSpan(start, payload.Length).ToArray());
        // Direction is authenticated as associated data: same key and counter produces a different tag.
        Assert.Equal(a.AsSpan(start, payload.Length).ToArray(), c.AsSpan(start, payload.Length).ToArray());
        Assert.NotEqual(a.AsSpan(end).ToArray(), c.AsSpan(end).ToArray());
        Assert.NotEqual(a, c);
    }

    private static void AssertOpenRejected(byte[] packet, byte[] key, UdpDatagramDirection direction, UdpAssociationProtocolError expected)
    {
        Assert.False(UdpAssociationProtocol.TryOpenDatagram(packet, key, direction, out _, out _, out byte[]? payload, out UdpAssociationProtocolError error));
        Assert.Equal(expected, error);
        Assert.Null(payload);
    }

    [Fact]
    public void Replay_window_accepts_fresh_out_of_order_counters_and_rejects_duplicates()
    {
        var window = new UdpReplayWindow();
        Assert.False(window.TryAccept(0));
        Assert.True(window.TryAccept(1));
        Assert.True(window.TryAccept(3));
        Assert.False(window.TryAccept(3));
        Assert.True(window.TryAccept(2));
        Assert.False(window.TryAccept(1));
        Assert.True(window.TryAccept(64));

        var edge = new UdpReplayWindow();
        Assert.True(edge.TryAccept(65));
        Assert.False(edge.TryAccept(1));
        Assert.True(edge.TryAccept(2));
        Assert.False(edge.TryAccept(2));
        Assert.True(edge.TryAccept(64));
        Assert.False(edge.TryAccept(65));
        Assert.True(edge.TryAccept(66));
        Assert.False(edge.TryAccept(2));
        Assert.True(edge.TryAccept(3));
        Assert.False(edge.TryAccept(3));

        var jump = new UdpReplayWindow();
        Assert.True(jump.TryAccept(1));
        Assert.True(jump.TryAccept(ulong.MaxValue - 1));
        Assert.False(jump.TryAccept(1));
        Assert.True(jump.TryAccept(ulong.MaxValue));
        Assert.False(jump.TryAccept(ulong.MaxValue - 1));
    }
}
