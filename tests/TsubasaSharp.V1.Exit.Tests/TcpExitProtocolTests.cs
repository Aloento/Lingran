using System.Net;

namespace TsubasaSharp.V1.Exit.Tests;

public sealed class TcpExitProtocolTests
{
    [Fact]
    public void IPv4_request_has_exact_wire_bytes_and_round_trips()
    {
        var request = new TcpExitRequest(IPAddress.Parse("203.0.113.10"), 443);

        byte[] encoded = TcpExitProtocol.EncodeRequest(request);

        Assert.Equal(new byte[] { 1, 1, 4, 0x01, 0xBB, 203, 0, 113, 10 }, encoded);
        Assert.Equal(TcpExitProtocol.MinRequestLength, encoded.Length);
        Assert.True(TcpExitProtocol.TryDecodeRequest(encoded, out TcpExitRequest? decoded, out TcpExitProtocolError error));
        Assert.Equal(TcpExitProtocolError.None, error);
        TcpExitRequest valid = Assert.IsType<TcpExitRequest>(decoded);
        Assert.Equal(IPAddress.Parse("203.0.113.10"), valid.DestinationAddress);
        Assert.Equal(443, valid.DestinationPort);
    }

    [Fact]
    public void IPv6_request_has_exact_wire_bytes_and_round_trips()
    {
        IPAddress address = IPAddress.Parse("2001:db8::10");
        var request = new TcpExitRequest(address, 65535);
        byte[] expected = new byte[21];
        expected[0] = 1;
        expected[1] = 1;
        expected[2] = 6;
        expected[3] = 0xFF;
        expected[4] = 0xFF;
        address.GetAddressBytes().CopyTo(expected, 5);

        byte[] encoded = TcpExitProtocol.EncodeRequest(request);

        Assert.Equal(expected, encoded);
        Assert.Equal(TcpExitProtocol.MaxRequestLength, encoded.Length);
        Assert.True(TcpExitProtocol.TryDecodeRequest(encoded, out TcpExitRequest? decoded, out TcpExitProtocolError error));
        Assert.Equal(TcpExitProtocolError.None, error);
        TcpExitRequest valid = Assert.IsType<TcpExitRequest>(decoded);
        Assert.Equal(address, valid.DestinationAddress);
        Assert.Equal(65535, valid.DestinationPort);
    }

    [Theory]
    [InlineData("127.0.0.1", 1)]
    [InlineData("127.0.0.1", 65535)]
    [InlineData("::1", 443)]
    [InlineData("192.0.2.1", 80)]
    [InlineData("198.51.100.20", 8080)]
    [InlineData("203.0.113.10", 443)]
    [InlineData("2001:db8::10", 8443)]
    public void Loopback_and_documentation_destinations_are_supported(string address, int port)
    {
        IPAddress ip = IPAddress.Parse(address);

        Assert.Equal(TcpExitProtocolError.None, TcpExitProtocol.ValidateDestinationAddress(ip));
        var request = new TcpExitRequest(ip, port);
        byte[] encoded = TcpExitProtocol.EncodeRequest(request);
        Assert.True(TcpExitProtocol.TryDecodeRequest(encoded, out TcpExitRequest? decoded, out TcpExitProtocolError error));
        Assert.Equal(TcpExitProtocolError.None, error);
        Assert.Equal(request, decoded);
    }

    [Theory]
    [InlineData("0.0.0.0")]
    [InlineData("0.0.0.1")]
    [InlineData("255.255.255.255")]
    [InlineData("224.0.0.1")]
    [InlineData("239.255.255.250")]
    [InlineData("::")]
    [InlineData("ff02::1")]
    [InlineData("::ffff:127.0.0.1")]
    public void Wildcard_multicast_broadcast_and_mapped_destinations_are_rejected(string address)
    {
        IPAddress ip = IPAddress.Parse(address);

        Assert.Equal(TcpExitProtocolError.InvalidDestination, TcpExitProtocol.ValidateDestinationAddress(ip));
        Assert.Throws<ArgumentException>(() => new TcpExitRequest(ip, 443));
    }

    [Theory]
    [InlineData("240.0.0.1")]
    [InlineData("250.1.2.3")]
    public void Reserved_class_e_destinations_are_rejected(string address)
    {
        IPAddress ip = IPAddress.Parse(address);

        Assert.Equal(TcpExitProtocolError.InvalidDestination, TcpExitProtocol.ValidateDestinationAddress(ip));
        Assert.Throws<ArgumentException>(() => new TcpExitRequest(ip, 443));
    }

    [Theory]
    [InlineData(0)]
    [InlineData(65536)]
    [InlineData(-1)]
    public void Ports_outside_the_tcp_range_are_rejected(int port)
    {
        Assert.Throws<ArgumentOutOfRangeException>(() => new TcpExitRequest(IPAddress.Loopback, port));
    }

    [Fact]
    public void Malformed_request_headers_are_rejected_with_specific_errors()
    {
        byte[] validV4 = TcpExitProtocol.EncodeRequest(new TcpExitRequest(IPAddress.Parse("203.0.113.10"), 443));
        byte[] validV6 = TcpExitProtocol.EncodeRequest(new TcpExitRequest(IPAddress.Parse("2001:db8::10"), 65535));
        byte[] prefix = validV4[..TcpExitProtocol.RequestPrefixLength];

        AssertRequestRejected(Array.Empty<byte>(), TcpExitProtocolError.Truncated, "empty");
        AssertRequestRejected(new byte[] { 1 }, TcpExitProtocolError.Truncated, "version only");
        AssertRequestRejected(new byte[] { 1, 1 }, TcpExitProtocolError.Truncated, "kind only");
        AssertRequestRejected(new byte[] { 1, 1, 4 }, TcpExitProtocolError.Truncated, "family only");
        AssertRequestRejected(new byte[] { 1, 1, 4, 1 }, TcpExitProtocolError.Truncated, "partial port");
        AssertRequestRejected(prefix, TcpExitProtocolError.Truncated, "prefix only");
        AssertRequestRejected(validV4[..^1], TcpExitProtocolError.Truncated, "IPv4 missing last byte");
        AssertRequestRejected(validV6[..^1], TcpExitProtocolError.Truncated, "IPv6 missing last byte");
        AssertRequestRejected(validV6[..9], TcpExitProtocolError.Truncated, "IPv6 truncated after IPv4 length");

        byte[] unsupportedVersion = validV4.ToArray();
        unsupportedVersion[0] = 2;
        AssertRequestRejected(unsupportedVersion, TcpExitProtocolError.UnsupportedVersion, "version 2");
        AssertRequestRejected(new byte[] { 2 }, TcpExitProtocolError.UnsupportedVersion, "version 2 short");

        byte[] invalidKind = validV4.ToArray();
        invalidKind[1] = 2;
        AssertRequestRejected(invalidKind, TcpExitProtocolError.InvalidKind, "kind 2");

        byte[] unsupportedFamily = validV4.ToArray();
        unsupportedFamily[2] = 5;
        AssertRequestRejected(unsupportedFamily, TcpExitProtocolError.UnsupportedAddressFamily, "family 5");

        byte[] zeroPort = validV4.ToArray();
        zeroPort[3] = 0;
        zeroPort[4] = 0;
        AssertRequestRejected(zeroPort, TcpExitProtocolError.InvalidPort, "port zero");

        byte[] trailing = new byte[validV4.Length + 1];
        validV4.CopyTo(trailing, 0);
        AssertRequestRejected(trailing, TcpExitProtocolError.TrailingData, "IPv4 trailing byte");

        byte[] oversized = new byte[TcpExitProtocol.MaxRequestLength + 1];
        validV4.CopyTo(oversized, 0);
        AssertRequestRejected(oversized, TcpExitProtocolError.Oversized, "over maximum length");

        byte[] zeroAddress = validV4.ToArray();
        Array.Clear(zeroAddress, TcpExitProtocol.RequestPrefixLength, 4);
        AssertRequestRejected(zeroAddress, TcpExitProtocolError.InvalidDestination, "IPv4 unspecified");

        byte[] mappedAddress = validV6.ToArray();
        IPAddress.Parse("::ffff:127.0.0.1").GetAddressBytes().CopyTo(mappedAddress, TcpExitProtocol.RequestPrefixLength);
        AssertRequestRejected(mappedAddress, TcpExitProtocolError.InvalidDestination, "IPv4-mapped IPv6");

        byte[] multicastV6 = validV6.ToArray();
        IPAddress.Parse("ff02::1").GetAddressBytes().CopyTo(multicastV6, TcpExitProtocol.RequestPrefixLength);
        AssertRequestRejected(multicastV6, TcpExitProtocolError.InvalidDestination, "IPv6 multicast");
    }

    [Fact]
    public void Response_headers_round_trip_for_every_defined_status()
    {
        foreach (TcpExitStatus status in Enum.GetValues<TcpExitStatus>())
        {
            byte[] encoded = TcpExitProtocol.EncodeResponse(status);

            Assert.Equal(TcpExitProtocol.ResponseLength, encoded.Length);
            Assert.Equal(TcpExitProtocol.Version, encoded[0]);
            Assert.Equal((byte)status, encoded[1]);
            Assert.True(TcpExitProtocol.TryDecodeResponse(encoded, out TcpExitStatus decoded, out TcpExitProtocolError error));
            Assert.Equal(TcpExitProtocolError.None, error);
            Assert.Equal(status, decoded);
        }
    }

    [Fact]
    public void Malformed_response_headers_are_rejected_with_specific_errors()
    {
        AssertResponseRejected(Array.Empty<byte>(), TcpExitProtocolError.Truncated, "empty");
        AssertResponseRejected(new byte[] { 2 }, TcpExitProtocolError.UnsupportedVersion, "wrong version short");
        AssertResponseRejected(new byte[] { 2, 0 }, TcpExitProtocolError.UnsupportedVersion, "wrong version");
        AssertResponseRejected(new byte[] { 1 }, TcpExitProtocolError.Truncated, "status missing");
        AssertResponseRejected(new byte[] { 1, 0, 0 }, TcpExitProtocolError.TrailingData, "trailing byte");
        AssertResponseRejected(new byte[] { 1, 200 }, TcpExitProtocolError.UnknownStatus, "unknown status");
        AssertResponseRejected(new byte[] { 1, 255 }, TcpExitProtocolError.UnknownStatus, "reserved status");
        Assert.Throws<ArgumentOutOfRangeException>(() => TcpExitProtocol.EncodeResponse((TcpExitStatus)200));
    }

    [Fact]
    public void Versioned_wire_sizes_are_exact()
    {
        Assert.Equal(1, TcpExitProtocol.Version);
        Assert.Equal(1, TcpExitProtocol.ConnectKind);
        Assert.Equal(5, TcpExitProtocol.RequestPrefixLength);
        Assert.Equal(2, TcpExitProtocol.ResponseLength);
        Assert.Equal(9, TcpExitProtocol.MinRequestLength);
        Assert.Equal(21, TcpExitProtocol.MaxRequestLength);
    }

    private static void AssertRequestRejected(byte[] encoded, TcpExitProtocolError expected, string label)
    {
        bool decoded = TcpExitProtocol.TryDecodeRequest(encoded, out TcpExitRequest? request, out TcpExitProtocolError error);
        Assert.False(decoded, label);
        Assert.Null(request);
        Assert.Equal(expected, error);
    }

    private static void AssertResponseRejected(byte[] encoded, TcpExitProtocolError expected, string label)
    {
        bool decoded = TcpExitProtocol.TryDecodeResponse(encoded, out TcpExitStatus status, out TcpExitProtocolError error);
        Assert.False(decoded, label);
        Assert.Equal(default, status);
        Assert.Equal(expected, error);
    }
}
