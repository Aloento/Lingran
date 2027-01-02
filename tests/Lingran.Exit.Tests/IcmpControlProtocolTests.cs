using System.Net;
using System.Security.Cryptography;

namespace Lingran.Exit.Tests;

public sealed class IcmpControlProtocolTests
{
    [Fact]
    public void Icmp_open_roundtrips_ipv4_and_ipv6_as_portless_kind_3()
    {
        var ipv4 = new IcmpExitRequest(IPAddress.Parse("192.0.2.10"));
        byte[] encoded4 = UdpAssociationProtocol.EncodeIcmpOpenRequest(ipv4);
        Assert.Equal(7, encoded4.Length);
        Assert.Equal(UdpAssociationProtocol.MinIcmpControlRequestLength, encoded4.Length);
        Assert.Equal(UdpAssociationProtocol.WireVersion, encoded4[0]);
        Assert.Equal((byte)3, encoded4[1]);
        Assert.Equal((byte)4, encoded4[2]);
        Assert.True(UdpAssociationProtocol.TryDecodeIcmpOpenRequest(encoded4, out IcmpExitRequest? decoded4, out UdpAssociationProtocolError error4));
        Assert.Equal(UdpAssociationProtocolError.None, error4);
        Assert.Equal(ipv4, decoded4);
        Assert.False(UdpAssociationProtocol.TryDecodeOpenRequest(encoded4, out _, out UdpAssociationProtocolError asUdp));
        Assert.Equal(UdpAssociationProtocolError.InvalidKind, asUdp);

        var ipv6 = new IcmpExitRequest(IPAddress.Parse("2001:db8::1"));
        byte[] encoded6 = UdpAssociationProtocol.EncodeIcmpOpenRequest(ipv6);
        Assert.Equal(19, encoded6.Length);
        Assert.Equal(UdpAssociationProtocol.MaxIcmpControlRequestLength, encoded6.Length);
        Assert.True(UdpAssociationProtocol.TryDecodeIcmpOpenRequest(encoded6, out IcmpExitRequest? decoded6, out UdpAssociationProtocolError error6));
        Assert.Equal(UdpAssociationProtocolError.None, error6);
        Assert.Equal(ipv6, decoded6);
    }

    [Fact]
    public void Icmp_open_rejects_every_malformed_shape()
    {
        byte[] valid = UdpAssociationProtocol.EncodeIcmpOpenRequest(new IcmpExitRequest(IPAddress.Parse("192.0.2.10")));
        byte[] valid6 = UdpAssociationProtocol.EncodeIcmpOpenRequest(new IcmpExitRequest(IPAddress.Parse("2001:db8::1")));
        AssertRejected([], UdpAssociationProtocolError.Truncated);
        AssertRejected(valid[..1], UdpAssociationProtocolError.Truncated);
        AssertRejected(valid[..2], UdpAssociationProtocolError.Truncated);
        AssertRejected(valid[..6], UdpAssociationProtocolError.Truncated);
        AssertRejected(valid6[..18], UdpAssociationProtocolError.Truncated);
        AssertRejected([.. valid, 0], UdpAssociationProtocolError.TrailingData);
        AssertRejected([(byte)(UdpAssociationProtocol.WireVersion + 1), .. valid[1..]], UdpAssociationProtocolError.UnsupportedVersion);
        AssertRejected([valid[0], UdpAssociationProtocol.ControlOpenKind, .. valid[2..]], UdpAssociationProtocolError.InvalidKind);
        AssertRejected([valid[0], UdpAssociationProtocol.ControlIcmpOpenKind, 5, .. valid[3..]], UdpAssociationProtocolError.UnsupportedAddressFamily);
        byte[] wildcard = (byte[])valid.Clone();
        Array.Clear(wildcard, UdpAssociationProtocol.IcmpControlRequestPrefixLength, 4);
        AssertRejected(wildcard, UdpAssociationProtocolError.InvalidDestination);
        byte[] multicast = (byte[])valid.Clone();
        multicast[UdpAssociationProtocol.IcmpControlRequestPrefixLength] = 224;
        AssertRejected(multicast, UdpAssociationProtocolError.InvalidDestination);
        byte[] linkLocal6 = (byte[])valid6.Clone();
        linkLocal6[UdpAssociationProtocol.IcmpControlRequestPrefixLength] = 0xFE;
        linkLocal6[UdpAssociationProtocol.IcmpControlRequestPrefixLength + 1] = 0x80;
        AssertRejected(linkLocal6, UdpAssociationProtocolError.InvalidDestination);
        byte[] mapped = IPAddress.Parse("::ffff:192.0.2.10").GetAddressBytes();
        byte[] mappedOpen = new byte[UdpAssociationProtocol.MaxIcmpControlRequestLength];
        mappedOpen[0] = UdpAssociationProtocol.WireVersion;
        mappedOpen[1] = UdpAssociationProtocol.ControlIcmpOpenKind;
        mappedOpen[2] = 6;
        mapped.CopyTo(mappedOpen, UdpAssociationProtocol.IcmpControlRequestPrefixLength);
        AssertRejected(mappedOpen, UdpAssociationProtocolError.InvalidDestination);
        Assert.Throws<ArgumentNullException>(() => UdpAssociationProtocol.EncodeIcmpOpenRequest(null!));
        byte[] udpOpen = UdpAssociationProtocol.EncodeOpenRequest(new UdpExitRequest(IPAddress.Loopback, 53));
        Assert.False(UdpAssociationProtocol.TryDecodeIcmpOpenRequest(udpOpen, out IcmpExitRequest? udpDecoded, out UdpAssociationProtocolError udpError));
        Assert.Null(udpDecoded);
        Assert.Equal(UdpAssociationProtocolError.InvalidKind, udpError);
    }

    private static void AssertRejected(byte[] encoded, UdpAssociationProtocolError expected)
    {
        Assert.False(UdpAssociationProtocol.TryDecodeIcmpOpenRequest(encoded, out IcmpExitRequest? request, out UdpAssociationProtocolError error));
        Assert.Equal(expected, error);
        Assert.Null(request);
    }

    [Fact]
    public void Reusable_cipher_matches_static_codec_and_rejects_tampering()
    {
        byte[] c2s = Enumerable.Range(0, 32).Select(i => (byte)(0x10 + i)).ToArray();
        byte[] s2c = Enumerable.Range(0, 32).Select(i => (byte)(0x80 + i)).ToArray();
        using var client = new UdpAssociationCipher(c2s, s2c);
        using var server = new UdpAssociationCipher(s2c, c2s);
        byte[] payload = "native-datagram-cipher-roundtrip"u8.ToArray();
        byte[] buffer = new byte[UdpAssociationProtocol.MaxDatagramMessageLength];
        int length = client.Encrypt(buffer, 0x0102030405060708UL, UdpDatagramDirection.ClientToServer, 42, payload);
        byte[] expected = UdpAssociationProtocol.EncodeDatagram(0x0102030405060708UL, UdpDatagramDirection.ClientToServer, 42, payload, c2s);
        Assert.Equal(expected.Length, length);
        Assert.Equal(expected, buffer.AsSpan(0, length).ToArray());

        byte[] plaintext = new byte[UdpAssociationProtocol.MaxPlaintextPayloadBytes];
        Assert.True(server.TryDecrypt(buffer.AsSpan(0, length), UdpDatagramDirection.ClientToServer, plaintext, out ulong id, out ulong counter, out int decodedLength, out UdpAssociationProtocolError error));
        Assert.Equal(UdpAssociationProtocolError.None, error);
        Assert.Equal(0x0102030405060708UL, id);
        Assert.Equal(42UL, counter);
        Assert.Equal(payload, plaintext.AsSpan(0, decodedLength).ToArray());

        Assert.True(UdpAssociationProtocol.TryOpenDatagram(buffer.AsSpan(0, length), c2s, UdpDatagramDirection.ClientToServer, out ulong staticId, out ulong staticCounter, out byte[]? staticPayload, out _));
        Assert.Equal(id, staticId);
        Assert.Equal(counter, staticCounter);
        Assert.Equal(payload, staticPayload);

        Assert.False(server.TryDecrypt(buffer.AsSpan(0, length), UdpDatagramDirection.ServerToClient, plaintext, out _, out _, out _, out UdpAssociationProtocolError wrongDirection));
        Assert.Equal(UdpAssociationProtocolError.InvalidKind, wrongDirection);

        byte[] tampered = (byte[])buffer[..length].Clone();
        tampered[^1] ^= 0x01;
        Assert.False(server.TryDecrypt(tampered, UdpDatagramDirection.ClientToServer, plaintext, out _, out _, out _, out UdpAssociationProtocolError authFailed));
        Assert.Equal(UdpAssociationProtocolError.AuthenticationFailed, authFailed);
        Assert.All(plaintext.AsSpan(0, payload.Length).ToArray(), value => Assert.Equal(0, value));

        byte[] headerTampered = (byte[])buffer[..length].Clone();
        headerTampered[5] ^= 0x01;
        Assert.False(server.TryDecrypt(headerTampered, UdpDatagramDirection.ClientToServer, plaintext, out _, out _, out _, out UdpAssociationProtocolError headerAuthFailed));
        Assert.Equal(UdpAssociationProtocolError.AuthenticationFailed, headerAuthFailed);

        Assert.False(server.TryDecrypt(buffer.AsSpan(0, length - 1), UdpDatagramDirection.ClientToServer, plaintext, out _, out _, out _, out UdpAssociationProtocolError truncatedPayload));
        Assert.Equal(UdpAssociationProtocolError.LengthMismatch, truncatedPayload);
        Assert.False(server.TryDecrypt(buffer.AsSpan(0, UdpAssociationProtocol.DatagramHeaderLength + UdpAssociationProtocol.AuthenticationTagBytes - 1), UdpDatagramDirection.ClientToServer, plaintext, out _, out _, out _, out UdpAssociationProtocolError truncated));
        Assert.Equal(UdpAssociationProtocolError.Truncated, truncated);

        byte[] mismatch = (byte[])buffer[..length].Clone();
        mismatch[5 + UdpAssociationProtocol.AssociationIdBytes + UdpAssociationProtocol.CounterBytes + 1] ^= 0x01;
        Assert.False(server.TryDecrypt(mismatch, UdpDatagramDirection.ClientToServer, plaintext, out _, out _, out _, out UdpAssociationProtocolError lengthMismatch));
        Assert.Equal(UdpAssociationProtocolError.LengthMismatch, lengthMismatch);

        byte[] zeroCounter = (byte[])buffer[..length].Clone();
        Array.Clear(zeroCounter, 5 + UdpAssociationProtocol.AssociationIdBytes, UdpAssociationProtocol.CounterBytes);
        Assert.False(server.TryDecrypt(zeroCounter, UdpDatagramDirection.ClientToServer, plaintext, out _, out _, out _, out UdpAssociationProtocolError invalidCounter));
        Assert.Equal(UdpAssociationProtocolError.InvalidCounter, invalidCounter);

        byte[] notMagic = (byte[])buffer[..length].Clone();
        notMagic[0] = (byte)'X';
        Assert.False(server.TryDecrypt(notMagic, UdpDatagramDirection.ClientToServer, plaintext, out _, out _, out _, out UdpAssociationProtocolError invalidKind));
        Assert.Equal(UdpAssociationProtocolError.InvalidKind, invalidKind);

        Assert.Throws<ArgumentException>(() => client.Encrypt(new byte[10], 1, UdpDatagramDirection.ClientToServer, 1, payload));
        Assert.Throws<ArgumentOutOfRangeException>(() => client.Encrypt(buffer, 0, UdpDatagramDirection.ClientToServer, 1, payload));
        Assert.Throws<ArgumentOutOfRangeException>(() => client.Encrypt(buffer, 1, UdpDatagramDirection.ClientToServer, 0, payload));
        Assert.Throws<ArgumentException>(() => new UdpAssociationCipher(c2s.AsSpan(0, 31), s2c));
        client.Dispose();
        Assert.Throws<ObjectDisposedException>(() => client.Encrypt(buffer, 1, UdpDatagramDirection.ClientToServer, 1, payload));
    }

    [Fact]
    public void Echo_packet_builder_and_matcher_handle_ipv4_and_ipv6()
    {
        byte[] payload = "echo-cookie-123"u8.ToArray();
        IPAddress v4Source = IPAddress.Parse("192.0.2.1");
        IPAddress v4Destination = IPAddress.Parse("192.0.2.2");
        byte[] request = new byte[IcmpEchoPacket.HeaderLength + payload.Length];
        int built = IcmpEchoPacket.BuildRequest(request, v4Source, v4Destination, 0x1234, 7, payload, computeChecksum: true);
        Assert.Equal(request.Length, built);
        Assert.Equal((byte)8, request[0]);
        Assert.Equal((byte)0, request[1]);
        Assert.Equal((byte)0x12, request[4]);
        Assert.Equal((byte)0x34, request[5]);
        Assert.Equal((byte)0, request[6]);
        Assert.Equal((byte)7, request[7]);
        Assert.Equal(payload, request.AsSpan(8).ToArray());
        Assert.Equal(0, IcmpEchoPacket.ComputeChecksum(request));

        byte[] reply = (byte[])request.Clone();
        reply[0] = 0;
        reply[2] = 0;
        reply[3] = 0;
        ushort checksum = IcmpEchoPacket.ComputeChecksum(reply);
        reply[2] = (byte)(checksum >> 8);
        reply[3] = (byte)checksum;
        Assert.True(IcmpEchoPacket.TryParseReply(reply, false, false, v4Destination, 0x1234, true, 7, payload, out ReadOnlyMemory<byte> parsed));
        Assert.Equal(payload, parsed.ToArray());
        Assert.False(IcmpEchoPacket.TryParseReply(reply, false, false, v4Destination, 0x1235, true, 7, payload, out _));
        Assert.True(IcmpEchoPacket.TryParseReply(reply, false, false, v4Destination, 0, false, 7, payload, out _));
        Assert.False(IcmpEchoPacket.TryParseReply(reply, false, false, v4Destination, 0x1234, true, 8, payload, out _));
        Assert.False(IcmpEchoPacket.TryParseReply(reply, false, false, v4Destination, 0x1234, true, 7, "other"u8, out _));
        Assert.False(IcmpEchoPacket.TryParseReply(request, false, false, v4Destination, 0x1234, true, 7, payload, out _));
        byte[] badChecksum = (byte[])reply.Clone();
        badChecksum[2] ^= 0x01;
        Assert.False(IcmpEchoPacket.TryParseReply(badChecksum, false, false, v4Destination, 0x1234, true, 7, payload, out _));

        byte[] ipv4Header = new byte[20];
        ipv4Header[0] = 0x45;
        ipv4Header[9] = 1;
        v4Source.GetAddressBytes().CopyTo(ipv4Header, 12);
        byte[] raw4 = [.. ipv4Header, .. reply];
        Assert.True(IcmpEchoPacket.TryParseReply(raw4, true, false, v4Source, 0x1234, true, 7, payload, out ReadOnlyMemory<byte> rawParsed));
        Assert.Equal(payload, rawParsed.ToArray());
        Assert.False(IcmpEchoPacket.TryParseReply(raw4, true, false, v4Destination, 0x1234, true, 7, payload, out _));
        byte[] ipv4WithOptions = new byte[24];
        ipv4Header.CopyTo(ipv4WithOptions, 0);
        ipv4WithOptions[0] = 0x46;
        byte[] raw4Options = [.. ipv4WithOptions, .. reply];
        Assert.True(IcmpEchoPacket.TryParseReply(raw4Options, true, false, v4Source, 0x1234, true, 7, payload, out _));

        IPAddress v6Source = IPAddress.Parse("2001:db8::1");
        IPAddress v6Destination = IPAddress.Parse("2001:db8::2");
        byte[] request6 = new byte[IcmpEchoPacket.HeaderLength + payload.Length];
        int built6 = IcmpEchoPacket.BuildRequest(request6, v6Source, v6Destination, 0x4321, 9, payload, computeChecksum: true);
        Assert.Equal(request6.Length, built6);
        Assert.Equal((byte)128, request6[0]);
        Assert.NotEqual(0, (request6[2] << 8) | request6[3]);
        request6[0] = 129;
        request6[2] = 0;
        request6[3] = 0;
        ushort computed6 = IcmpEchoPacket.ComputeIpv6Checksum(v6Destination, v6Source, request6);
        Assert.NotEqual(0, computed6);
        request6[2] = (byte)(computed6 >> 8);
        request6[3] = (byte)computed6;
        Assert.True(IcmpEchoPacket.TryParseReply(request6, false, false, v6Source, 0x4321, true, 9, payload, out ReadOnlyMemory<byte> parsed6));
        Assert.Equal(payload, parsed6.ToArray());
        Assert.False(IcmpEchoPacket.TryParseReply(request6, false, false, v6Source, 0x4322, true, 9, payload, out _));
        byte[] ipv6Header = new byte[40];
        ipv6Header[0] = 0x60;
        ipv6Header[6] = 58;
        v6Source.GetAddressBytes().CopyTo(ipv6Header, 8);
        byte[] raw6 = [.. ipv6Header, .. request6];
        Assert.True(IcmpEchoPacket.TryParseReply(raw6, false, true, v6Source, 0x4321, true, 9, payload, out _));
        Assert.False(IcmpEchoPacket.TryParseReply(raw6, false, true, v6Destination, 0x4321, true, 9, payload, out _));
    }
}