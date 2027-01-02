using System.Net;
using System.Net.Sockets;
using Lingran.Exit;

namespace Lingran.Exit.Tests;

public sealed class IcmpExitProtocolTests
{
    [Theory]
    [InlineData("203.0.113.10", 7)]
    [InlineData("2001:db8::10", 19)]
    public void Open_roundtrips_for_ipv4_and_ipv6(string text, int expectedLength)
    {
        var request = new IcmpExitRequest(IPAddress.Parse(text));
        byte[] encoded = IcmpExitProtocol.EncodeOpen(request);
        Assert.Equal(expectedLength, encoded.Length);
        Assert.True(IcmpExitProtocol.TryDecodeClientMessage(encoded, out IcmpExitClientMessage? message, out IcmpExitProtocolError error));
        Assert.Equal(IcmpExitProtocolError.None, error);
        var open = Assert.IsType<IcmpExitClientMessage.Open>(message);
        Assert.Equal(request, open.Request);
    }

    [Fact]
    public void Data_roundtrips_empty_and_maximum_payloads_in_both_directions()
    {
        foreach (byte[] payload in new[] { Array.Empty<byte>(), new byte[IcmpExitProtocol.MaxEchoPayloadBytes], Enumerable.Range(0, 257).Select(i => (byte)i).ToArray() })
        {
            byte[] client = IcmpExitProtocol.EncodeData(payload);
            Assert.True(IcmpExitProtocol.TryDecodeClientMessage(client, out IcmpExitClientMessage? clientMessage, out IcmpExitProtocolError clientError));
            Assert.Equal(IcmpExitProtocolError.None, clientError);
            Assert.Equal(payload, Assert.IsType<IcmpExitClientMessage.Data>(clientMessage).Payload.ToArray());

            byte[] server = IcmpExitProtocol.EncodeData(payload);
            Assert.True(IcmpExitProtocol.TryDecodeServerMessage(server, out IcmpExitServerMessage? serverMessage, out IcmpExitProtocolError serverError));
            Assert.Equal(IcmpExitProtocolError.None, serverError);
            Assert.Equal(payload, Assert.IsType<IcmpExitServerMessage.Data>(serverMessage).Payload.ToArray());
        }
    }

    [Fact]
    public void Data_rejects_payload_above_limit()
    {
        Assert.Throws<ArgumentOutOfRangeException>(() => IcmpExitProtocol.EncodeData(new byte[IcmpExitProtocol.MaxEchoPayloadBytes + 1]));
    }

    [Fact]
    public void Close_is_exact_two_bytes()
    {
        byte[] encoded = IcmpExitProtocol.EncodeClose();
        Assert.True(IcmpExitProtocol.TryDecodeClientMessage(encoded, out IcmpExitClientMessage? message, out IcmpExitProtocolError error));
        Assert.Equal(IcmpExitProtocolError.None, error);
        Assert.IsType<IcmpExitClientMessage.Close>(message);
        Assert.False(IcmpExitProtocol.TryDecodeClientMessage([.. encoded, 0], out _, out IcmpExitProtocolError trailing));
        Assert.Equal(IcmpExitProtocolError.TrailingData, trailing);
    }

    [Fact]
    public void Status_roundtrips_and_rejects_unknown_status()
    {
        byte[] encoded = IcmpExitProtocol.EncodeStatus(UdpExitStatus.Denied);
        Assert.True(IcmpExitProtocol.TryDecodeServerMessage(encoded, out IcmpExitServerMessage? message, out IcmpExitProtocolError error));
        Assert.Equal(IcmpExitProtocolError.None, error);
        Assert.Equal(UdpExitStatus.Denied, Assert.IsType<IcmpExitServerMessage.StatusMessage>(message).Status);
        Assert.False(IcmpExitProtocol.TryDecodeServerMessage([1, IcmpExitProtocol.StatusKind, 0x7F], out _, out IcmpExitProtocolError unknown));
        Assert.Equal(IcmpExitProtocolError.UnknownStatus, unknown);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(1)]
    [InlineData(3)]
    public void Decoder_rejects_bad_frames(int kind)
    {
        byte[] malformed = kind switch
        {
            0 => [],
            1 => [IcmpExitProtocol.Version],
            _ => [IcmpExitProtocol.Version, IcmpExitProtocol.OpenKind],
        };
        Assert.False(IcmpExitProtocol.TryDecodeClientMessage(malformed, out _, out _));
        Assert.False(IcmpExitProtocol.TryDecodeServerMessage(malformed, out _, out _));
    }

    [Fact]
    public void Decoder_rejects_version_kind_trailing_and_bad_family()
    {
        Assert.Equal(IcmpExitProtocolError.UnsupportedVersion, DecodeClientError([2, IcmpExitProtocol.CloseKind]));
        Assert.Equal(IcmpExitProtocolError.InvalidKind, DecodeClientError([1, 9]));
        Assert.Equal(IcmpExitProtocolError.UnsupportedAddressFamily, DecodeClientError([1, IcmpExitProtocol.OpenKind, 5, 1, 2, 3]));
        Assert.Equal(IcmpExitProtocolError.TrailingData, DecodeClientError([1, IcmpExitProtocol.OpenKind, 4, 203, 0, 113, 10, 0]));
        Assert.Equal(IcmpExitProtocolError.InvalidKind, DecodeServerReceiveClientError([1, IcmpExitProtocol.OpenKind, 4, 203, 0, 113, 10]));
    }

    [Theory]
    [InlineData("0.0.0.0")]
    [InlineData("224.0.0.1")]
    [InlineData("255.255.255.255")]
    [InlineData("::")]
    [InlineData("::ffff:203.0.113.10")]
    [InlineData("ff02::1")]
    [InlineData("fe80::1")]
    public void Request_rejects_invalid_destinations(string text)
    {
        Assert.Throws<ArgumentException>(() => new IcmpExitRequest(IPAddress.Parse(text)));
    }

    private static IcmpExitProtocolError DecodeClientError(byte[] encoded)
    {
        Assert.False(IcmpExitProtocol.TryDecodeClientMessage(encoded, out _, out IcmpExitProtocolError error));
        return error;
    }

    private static IcmpExitProtocolError DecodeServerReceiveClientError(byte[] encoded)
    {
        Assert.False(IcmpExitProtocol.TryDecodeServerMessage(encoded, out _, out IcmpExitProtocolError error));
        return error;
    }
}
