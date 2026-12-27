using System.Net;
using System.Security.Cryptography;
using TsubasaSharp.Carrier;
using TsubasaSharp.Crypto;
using TsubasaSharp.L3Vpn;
using TsubasaSharp.Obfs;
using TsubasaSharp.Protocol;
using Xunit;

namespace TsubasaSharp.Client.Relay.Tests;

public sealed class RelayLatestOnlyTests
{
    private static readonly IPEndPoint Loopback = new(IPAddress.Loopback, 443);

    [Theory]
    [InlineData(CarrierKind.Udp)]
    [InlineData(CarrierKind.FakeTcp)]
    public void Default_UsesPublicLatestStreamAndDatagramCapabilities(CarrierKind carrier)
    {
        var options = new RelayStreamClientOptions();
        ulong required = RelayStreamClient.RequiredCapabilities(options, carrier);
        ulong offered = RelayStreamClient.OfferedCapabilities(options, carrier, autoSelection: true);
        Assert.Equal(ProtocolV2.CapStream | ProtocolV2.CapDatagram | ProtocolV2.Cap310 | ProtocolV2.Cap312, required);
        Assert.Equal(ProtocolV2.CapPq | required | ProtocolV2.CapWaits | ProtocolV2.CapDatagramPacket | ProtocolV2.CapProbed, offered);
        Assert.Equal(0x2C8199UL, offered);
        Assert.Equal(0UL, offered & ProtocolV2.PrivateCapabilitiesMask);
        Assert.Equal(0UL, offered & (ProtocolV2.CapCarry | ProtocolV2.CapHops | ProtocolV2.CapBack));
        Assert.Equal(0UL, offered & ProtocolV2.UnimplementedUpstreamCapabilities);
    }

    [Fact]
    public void UseUpstreamStreamsSwitch_IsRemoved_LatestStreamsAreAlwaysOn()
    {
        Assert.Null(typeof(RelayStreamClientOptions).GetProperty("UseUpstreamStreams"));
        Assert.Null(typeof(RelayStreamClientOptions).GetProperty("UseLatestStreams"));
    }

    [Fact]
    public async Task Connect_RejectsRetiredPrivateL3Option_WithoutOpeningASocket()
    {
        byte[] psk = RandomNumberGenerator.GetBytes(32);
        var options = new RelayStreamClientOptions { L3Datagrams = new TunnelDatagramRailOptions() };
        NotSupportedException error = await Assert.ThrowsAsync<NotSupportedException>(() =>
            RelayStreamClient.ConnectAsync(Loopback, psk, options: options).AsTask());
        Assert.Contains("retired", error.Message, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task Connect_RejectsUnsupportedObfsCarrierAndInvalidLookNamesBeforeNetworking()
    {
        byte[] psk = RandomNumberGenerator.GetBytes(32);
        using var obfs = new ObfsCodec(psk);
        await Assert.ThrowsAsync<NotSupportedException>(() => RelayStreamClient.ConnectAsync(
            Loopback, psk, obfs, new RelayStreamClientOptions { Carrier = CarrierSelectionMode.FakeTcp }).AsTask());
        await Assert.ThrowsAsync<NotSupportedException>(() => RelayStreamClient.ConnectAsync(
            Loopback, psk, options: new RelayStreamClientOptions { PostQuantum = PostQuantumPolicy.Disabled }).AsTask());
        await Assert.ThrowsAsync<ArgumentException>(() => RelayStreamClient.ConnectAsync(
            Loopback, psk, options: new RelayStreamClientOptions { LookName = "bad name" }).AsTask());
        await Assert.ThrowsAsync<ArgumentException>(() => RelayStreamClient.ConnectAsync(
            Loopback, psk, options: new RelayStreamClientOptions { LookName = "127.0.0.1" }).AsTask());
        await Assert.ThrowsAsync<ArgumentException>(() => RelayStreamClient.ConnectAsync(
            Loopback, psk, obfs, new RelayStreamClientOptions { LookName = "cloudflare.com" }).AsTask());
        await Assert.ThrowsAsync<ArgumentOutOfRangeException>(() =>
            RelayStreamClient.ConnectAsync(Loopback, psk, options: new RelayStreamClientOptions { Paths = 0 }).AsTask());
        await Assert.ThrowsAsync<ArgumentOutOfRangeException>(() =>
            RelayStreamClient.ConnectAsync(Loopback, psk, options: new RelayStreamClientOptions { Paths = 17 }).AsTask());
    }

    [Fact]
    public async Task Connect_RejectsMalformedArgumentsBeforeTouchingTheNetwork()
    {
        byte[] psk = RandomNumberGenerator.GetBytes(32);
        await Assert.ThrowsAsync<ArgumentException>(() =>
            RelayStreamClient.ConnectAsync(new IPEndPoint(IPAddress.Loopback, 0), psk).AsTask());
        await Assert.ThrowsAsync<ArgumentException>(() =>
            RelayStreamClient.ConnectAsync(Loopback, new byte[31]).AsTask());
        using var cts = new CancellationTokenSource();
        cts.Cancel();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
            RelayStreamClient.ConnectAsync(Loopback, psk, options: new RelayStreamClientOptions { PostQuantum = PostQuantumPolicy.Required }, ct: cts.Token).AsTask());
    }
}
