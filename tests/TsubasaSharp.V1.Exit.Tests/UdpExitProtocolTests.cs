using System.Net;
using System.Net.Sockets;

namespace TsubasaSharp.V1.Exit.Tests;

public sealed class UdpExitProtocolTests
{
    [Fact]
    public void Open_codec_roundtrips_exact_ipv4_and_ipv6_wire_bytes()
    {
        var v4 = new UdpExitRequest(IPAddress.Parse("203.0.113.10"), 443);
        byte[] v4Wire = UdpExitProtocol.EncodeOpen(v4);
        Assert.Equal(new byte[] { 1, 1, 4, 1, 187, 203, 0, 113, 10 }, v4Wire);
        Assert.True(UdpExitProtocol.TryDecodeClientMessage(v4Wire, out UdpExitClientMessage? v4Message, out UdpExitProtocolError v4Error));
        Assert.Equal(UdpExitProtocolError.None, v4Error);
        Assert.Equal(v4, Assert.IsType<UdpExitClientMessage.Open>(v4Message).Request);

        var v6 = new UdpExitRequest(IPAddress.Parse("2001:db8::1"), 5353);
        byte[] v6Wire = UdpExitProtocol.EncodeOpen(v6);
        Assert.Equal(21, v6Wire.Length);
        Assert.Equal(new byte[] { 1, 1, 6, 0x14, 0xE9 }, v6Wire[..5]);
        Assert.Equal(v6.DestinationAddress.GetAddressBytes(), v6Wire[5..]);
        Assert.True(UdpExitProtocol.TryDecodeClientMessage(v6Wire, out UdpExitClientMessage? v6Message, out UdpExitProtocolError v6Error));
        Assert.Equal(UdpExitProtocolError.None, v6Error);
        Assert.Equal(v6, Assert.IsType<UdpExitClientMessage.Open>(v6Message).Request);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(1)]
    [InlineData(17)]
    [InlineData(UdpExitProtocol.MaxDatagramPayloadBytes)]
    public void Data_roundtrips_all_boundaries_and_preserves_empty_payload(int length)
    {
        byte[] payload = new byte[length];
        for (int i = 0; i < payload.Length; i++)
            payload[i] = (byte)(i * 31 + 7);

        byte[] wire = UdpExitProtocol.EncodeData(payload);
        Assert.Equal(length + 2, wire.Length);
        Assert.Equal(new byte[] { 1, 2 }, wire[..2]);
        Assert.True(UdpExitProtocol.TryDecodeClientMessage(wire, out UdpExitClientMessage? message, out UdpExitProtocolError error));
        Assert.Equal(UdpExitProtocolError.None, error);
        Assert.Equal(payload, Assert.IsType<UdpExitClientMessage.Data>(message).Payload.ToArray());

        Assert.True(UdpExitProtocol.TryDecodeServerMessage(wire, out UdpExitServerMessage? server, out error));
        Assert.Equal(UdpExitProtocolError.None, error);
        Assert.Equal(payload, Assert.IsType<UdpExitServerMessage.Data>(server).Payload.ToArray());
    }

    [Fact]
    public void Data_codec_enforces_the_hard_payload_bound_on_both_encode_and_decode()
    {
        Assert.Equal(UdpExitProtocol.MaxDataMessageLength, UdpExitProtocol.EncodeData(new byte[UdpExitProtocol.MaxDatagramPayloadBytes]).Length);
        Assert.Throws<ArgumentOutOfRangeException>(() => UdpExitProtocol.EncodeData(new byte[UdpExitProtocol.MaxDatagramPayloadBytes + 1]));

        byte[] oversize = new byte[UdpExitProtocol.MaxDataMessageLength + 1];
        oversize[0] = 1;
        oversize[1] = 2;
        Assert.False(UdpExitProtocol.TryDecodeClientMessage(oversize, out UdpExitClientMessage? client, out UdpExitProtocolError clientError));
        Assert.Null(client);
        Assert.Equal(UdpExitProtocolError.Oversized, clientError);
        Assert.False(UdpExitProtocol.TryDecodeServerMessage(oversize, out UdpExitServerMessage? server, out UdpExitProtocolError serverError));
        Assert.Null(server);
        Assert.Equal(UdpExitProtocolError.Oversized, serverError);
    }

    [Fact]
    public void Close_and_every_status_roundtrip_exactly()
    {
        byte[] close = UdpExitProtocol.EncodeClose();
        Assert.Equal(new byte[] { 1, 3 }, close);
        Assert.True(UdpExitProtocol.TryDecodeClientMessage(close, out UdpExitClientMessage? closeMessage, out _));
        Assert.IsType<UdpExitClientMessage.Close>(closeMessage);

        foreach (UdpExitStatus status in Enum.GetValues<UdpExitStatus>())
        {
            byte[] wire = UdpExitProtocol.EncodeStatus(status);
            Assert.Equal(new byte[] { 1, 0x81, (byte)status }, wire);
            Assert.True(UdpExitProtocol.TryDecodeServerMessage(wire, out UdpExitServerMessage? message, out UdpExitProtocolError error));
            Assert.Equal(UdpExitProtocolError.None, error);
            Assert.Equal(status, Assert.IsType<UdpExitServerMessage.StatusMessage>(message).Status);
        }
    }

    [Fact]
    public void Client_codec_rejects_truncation_trailing_data_zero_port_and_wrong_family()
    {
        byte[] valid = UdpExitProtocol.EncodeOpen(new UdpExitRequest(IPAddress.Loopback, 53));
        byte[] zeroPort = (byte[])valid.Clone();
        zeroPort[3] = 0;
        zeroPort[4] = 0;
        byte[][] invalid =
        [
            [],
            [1],
            [2],
            [1, 1, 4, 0, 53, 127, 0, 0],
            valid[..^1],
            [.. valid, 0],
            [1, 1, 5, 0, 53, 127, 0, 0, 1],
            zeroPort,
            [1, 0x63],
            [1, 0x81, 0],
            [1, 3, 0],
        ];
        UdpExitProtocolError[] expected =
        [
            UdpExitProtocolError.Truncated,
            UdpExitProtocolError.Truncated,
            UdpExitProtocolError.UnsupportedVersion,
            UdpExitProtocolError.Truncated,
            UdpExitProtocolError.Truncated,
            UdpExitProtocolError.TrailingData,
            UdpExitProtocolError.UnsupportedAddressFamily,
            UdpExitProtocolError.InvalidPort,
            UdpExitProtocolError.InvalidKind,
            UdpExitProtocolError.InvalidKind,
            UdpExitProtocolError.TrailingData,
        ];

        for (int i = 0; i < invalid.Length; i++)
        {
            Assert.False(UdpExitProtocol.TryDecodeClientMessage(invalid[i], out UdpExitClientMessage? message, out UdpExitProtocolError error), $"Case {i} was accepted.");
            Assert.Null(message);
            Assert.Equal(expected[i], error);
        }
    }

    [Fact]
    public void Server_codec_requires_exact_status_and_only_server_kinds()
    {
        (byte[] Wire, UdpExitProtocolError Error)[] cases =
        [
            ([1, 0x81], UdpExitProtocolError.Truncated),
            ([1, 0x81, 0], UdpExitProtocolError.None),
            ([1, 0x81, 8], UdpExitProtocolError.UnknownStatus),
            ([1, 0x81, 255], UdpExitProtocolError.UnknownStatus),
            ([1, 0x81, 0, 0], UdpExitProtocolError.TrailingData),
            ([1, 3], UdpExitProtocolError.InvalidKind),
            ([1, 1, 4, 0, 53, 127, 0, 0, 1], UdpExitProtocolError.InvalidKind),
        ];
        foreach ((byte[] wire, UdpExitProtocolError wanted) in cases)
        {
            bool decoded = UdpExitProtocol.TryDecodeServerMessage(wire, out UdpExitServerMessage? message, out UdpExitProtocolError error);
            Assert.Equal(wanted == UdpExitProtocolError.None, decoded);
            Assert.Equal(wanted, error);
            if (!decoded)
                Assert.Null(message);
        }

        Assert.Throws<ArgumentOutOfRangeException>(() => UdpExitProtocol.EncodeStatus((UdpExitStatus)8));
    }

    [Fact]
    public void Open_codec_rejects_wildcard_multicast_broadcast_mapped_link_local_and_scoped_destinations()
    {
        static byte[] Wire(byte family, IPAddress address)
        {
            byte[] addressBytes = address.GetAddressBytes();
            byte[] wire = new byte[5 + addressBytes.Length];
            wire[0] = 1;
            wire[1] = 1;
            wire[2] = family;
            wire[3] = 0x14;
            wire[4] = 0xE9;
            addressBytes.CopyTo(wire, 5);
            return wire;
        }

        IPAddress[] rejected =
        [
            IPAddress.Any,
            IPAddress.Parse("0.1.2.3"),
            IPAddress.Parse("224.0.0.1"),
            IPAddress.Parse("255.255.255.255"),
            IPAddress.IPv6Any,
            IPAddress.Parse("ff02::1"),
            IPAddress.Parse("fe80::1"),
            IPAddress.Parse("::ffff:127.0.0.1"),
        ];
        foreach (IPAddress address in rejected)
        {
            byte family = address.AddressFamily == AddressFamily.InterNetwork ? (byte)4 : (byte)6;
            Assert.Equal(UdpExitProtocolError.InvalidDestination, UdpExitProtocol.ValidateDestinationAddress(address));
            Assert.False(UdpExitProtocol.TryDecodeClientMessage(Wire(family, address), out UdpExitClientMessage? message, out UdpExitProtocolError error), address.ToString());
            Assert.Null(message);
            Assert.Equal(UdpExitProtocolError.InvalidDestination, error);
            Assert.Throws<ArgumentException>(() => new UdpExitRequest(address, 5353));
        }

        IPAddress scoped = IPAddress.Parse("2001:db8::1");
        scoped.ScopeId = 1;
        Assert.Equal(UdpExitProtocolError.InvalidDestination, UdpExitProtocol.ValidateDestinationAddress(scoped));
        Assert.Equal(UdpExitProtocolError.InvalidDestination, UdpExitProtocol.ValidateDestinationAddress(IPAddress.Parse("fe80::1%1")));
        Assert.Throws<ArgumentException>(() => new UdpExitRequest(scoped, 5353));
    }

    [Fact]
    public void Request_requires_numeric_address_and_valid_port_while_loopback_and_documentation_ranges_work()
    {
        Assert.Equal(UdpExitProtocolError.None, UdpExitProtocol.ValidateDestinationAddress(IPAddress.Loopback));
        Assert.Equal(UdpExitProtocolError.None, UdpExitProtocol.ValidateDestinationAddress(IPAddress.IPv6Loopback));
        Assert.Equal(UdpExitProtocolError.None, UdpExitProtocol.ValidateDestinationAddress(IPAddress.Parse("169.254.10.20")));
        Assert.Equal(UdpExitProtocolError.None, UdpExitProtocol.ValidateDestinationAddress(IPAddress.Parse("203.0.113.10")));
        Assert.Equal(UdpExitProtocolError.None, UdpExitProtocol.ValidateDestinationAddress(IPAddress.Parse("2001:db8::1")));
        Assert.Throws<ArgumentNullException>(() => new UdpExitRequest(null!, 53));
        Assert.Throws<ArgumentOutOfRangeException>(() => new UdpExitRequest(IPAddress.Loopback, 0));
        Assert.Throws<ArgumentOutOfRangeException>(() => new UdpExitRequest(IPAddress.Loopback, 65536));
        Assert.Throws<ArgumentNullException>(() => UdpExitProtocol.ValidateDestinationAddress(null!));
        Assert.Equal(65535, new UdpExitRequest(IPAddress.Loopback, 65535).DestinationPort);
        Assert.Equal(1, new UdpExitRequest(IPAddress.Loopback, 1).DestinationPort);
    }
}
