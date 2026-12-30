using System.Net;
using System.Security.Cryptography.X509Certificates;
using TsubasaSharp.Auth;
using TsubasaSharp.Config;
using TsubasaSharp.Entry;
using TsubasaSharp.Exit;
using TsubasaSharp.MsQuic;
using TsubasaSharp.MsQuic.Hosting;

namespace TsubasaSharp.QuicStreams.Tests;

public sealed class QuicStreamDatagramUnitTests
{
    [Fact]
    public void Datagram_wire_constants_and_control_tag_match_the_profile()
    {
        Assert.Equal((byte)0x02, QuicStreamDatagramProtocol.ControlStreamTag);
        Assert.Equal((byte)1, QuicStreamDatagramProtocol.Version);
        Assert.Equal((byte)2, QuicStreamDatagramProtocol.DataKind);
        Assert.Equal(6, QuicStreamDatagramProtocol.DatagramHeaderLength);
        Assert.Equal(32, QuicStreamDatagramProtocol.ReceiveQueueCapacity);
        Assert.Equal(1, UdpExitProtocol.Version);
        Assert.Equal(2, UdpExitProtocol.DataKind);
    }

    [Fact]
    public void Control_open_is_one_tag_byte_followed_by_the_unchanged_udp_exit_open()
    {
        var v4 = new UdpExitRequest(IPAddress.Parse("203.0.113.10"), 5353);
        byte[] encoded4 = QuicStreamDatagramProtocol.EncodeControlOpen(v4);
        Assert.Equal(10, encoded4.Length);
        Assert.Equal(0x02, encoded4[0]);
        Assert.Equal(UdpExitProtocol.EncodeOpen(v4), encoded4[1..]);
        Assert.True(QuicStreamDatagramProtocol.TryDecodeControlOpen(encoded4, out UdpExitRequest? decoded4, out UdpExitProtocolError error4));
        Assert.Equal(UdpExitProtocolError.None, error4);
        Assert.NotNull(decoded4);
        Assert.Equal(v4.DestinationAddress, decoded4!.DestinationAddress);
        Assert.Equal(v4.DestinationPort, decoded4.DestinationPort);

        var v6 = new UdpExitRequest(IPAddress.Parse("2001:db8::53"), 443);
        byte[] encoded6 = QuicStreamDatagramProtocol.EncodeControlOpen(v6);
        Assert.Equal(22, encoded6.Length);
        Assert.Equal(UdpExitProtocol.EncodeOpen(v6), encoded6[1..]);
        Assert.True(QuicStreamDatagramProtocol.TryDecodeControlOpen(encoded6, out UdpExitRequest? decoded6, out _));
        Assert.Equal(v6.DestinationAddress, decoded6!.DestinationAddress);
        Assert.Equal(v6.DestinationPort, decoded6.DestinationPort);
    }

    [Fact]
    public void Control_open_decoder_rejects_bad_tag_malformed_and_trailing_bytes()
    {
        var request = new UdpExitRequest(IPAddress.Parse("198.51.100.7"), 53);
        byte[] valid = QuicStreamDatagramProtocol.EncodeControlOpen(request);
        Assert.False(QuicStreamDatagramProtocol.TryDecodeControlOpen([], out _, out UdpExitProtocolError empty));
        Assert.Equal(UdpExitProtocolError.Truncated, empty);
        byte[] wrongTag = (byte[])valid.Clone();
        wrongTag[0] = 0x03;
        Assert.False(QuicStreamDatagramProtocol.TryDecodeControlOpen(wrongTag, out _, out UdpExitProtocolError tagError));
        Assert.Equal(UdpExitProtocolError.InvalidKind, tagError);
        Assert.False(QuicStreamDatagramProtocol.TryDecodeControlOpen(valid.AsSpan(0, valid.Length - 1), out _, out _));
        byte[] trailing = [.. valid, 0x00];
        Assert.False(QuicStreamDatagramProtocol.TryDecodeControlOpen(trailing, out _, out UdpExitProtocolError trailingError));
        Assert.Equal(UdpExitProtocolError.TrailingData, trailingError);
        byte[] badVersion = (byte[])valid.Clone();
        badVersion[1] = 2;
        Assert.False(QuicStreamDatagramProtocol.TryDecodeControlOpen(badVersion, out _, out _));
        byte[] dataKind = (byte[])valid.Clone();
        dataKind[2] = UdpExitProtocol.DataKind;
        Assert.False(QuicStreamDatagramProtocol.TryDecodeControlOpen(dataKind, out _, out _));
        byte[] zeroPort = (byte[])valid.Clone();
        zeroPort[4] = 0;
        zeroPort[5] = 0;
        Assert.False(QuicStreamDatagramProtocol.TryDecodeControlOpen(zeroPort, out _, out _));
    }

    [Fact]
    public void Datagram_header_is_big_endian_flow_id_version_and_kind()
    {
        byte[] payload = [0xDE, 0xAD, 0xBE, 0xEF, 0x00];
        byte[] encoded = QuicStreamDatagramProtocol.EncodeDatagram(0x01020304u, payload);
        Assert.Equal(11, encoded.Length);
        Assert.Equal(new byte[] { 0x01, 0x02, 0x03, 0x04, 0x01, 0x02 }, encoded[..6]);
        Assert.Equal(payload, encoded[6..]);
        Assert.True(QuicStreamDatagramProtocol.TryDecodeDatagram(encoded, out uint flowId, out int offset));
        Assert.Equal(0x01020304u, flowId);
        Assert.Equal(6, offset);
        Assert.Equal(payload, encoded.AsSpan(offset).ToArray());

        byte[] empty = QuicStreamDatagramProtocol.EncodeDatagram(uint.MaxValue, []);
        Assert.Equal(6, empty.Length);
        Assert.True(QuicStreamDatagramProtocol.TryDecodeDatagram(empty, out uint emptyFlow, out int emptyOffset));
        Assert.Equal(uint.MaxValue, emptyFlow);
        Assert.Equal(6, emptyOffset);

        Assert.False(QuicStreamDatagramProtocol.TryDecodeDatagram(encoded.AsSpan(0, 5), out _, out _));
        byte[] badVersion = (byte[])encoded.Clone();
        badVersion[4] = 2;
        Assert.False(QuicStreamDatagramProtocol.TryDecodeDatagram(badVersion, out _, out _));
        byte[] badKind = (byte[])encoded.Clone();
        badKind[5] = 3;
        Assert.False(QuicStreamDatagramProtocol.TryDecodeDatagram(badKind, out _, out _));
        Assert.Throws<ArgumentOutOfRangeException>(() =>
            QuicStreamDatagramProtocol.EncodeDatagram(1, new byte[UdpExitProtocol.MaxDatagramPayloadBytes + 1]));
    }

    [Fact]
    public void Datagram_header_writer_matches_the_encoder_without_allocating()
    {
        byte[] encoded = QuicStreamDatagramProtocol.EncodeDatagram(0xA1B2C3D4u, "payload"u8.ToArray());
        Span<byte> header = stackalloc byte[QuicStreamDatagramProtocol.DatagramHeaderLength];
        QuicStreamDatagramProtocol.WriteDatagramHeader(0xA1B2C3D4u, header);
        Assert.Equal(encoded[..6], header.ToArray());
        Assert.Throws<ArgumentException>(() =>
        {
            Span<byte> tooSmall = stackalloc byte[5];
            QuicStreamDatagramProtocol.WriteDatagramHeader(1, tooSmall);
        });
    }

    [Fact]
    public async Task Datagram_queue_bounds_drop_oldest_and_drains_after_completion()
    {
        var queue = new UdpDatagramQueue(2);
        Assert.True(queue.TryEnqueue([1], out bool droppedFirst));
        Assert.False(droppedFirst);
        Assert.True(queue.TryEnqueue([2], out bool droppedSecond));
        Assert.False(droppedSecond);
        Assert.True(queue.TryEnqueue([3], out bool droppedThird));
        Assert.True(droppedThird);
        Assert.Equal(1, queue.Dropped);

        (byte[] Buffer, int Length)? first = await queue.ReceiveAsync(CancellationToken.None);
        Assert.NotNull(first);
        Assert.Equal(new byte[] { 2 }, first!.Value.Buffer.AsSpan(0, first.Value.Length).ToArray());
        UdpDatagramQueue.Return(first.Value.Buffer);
        queue.Complete();
        Assert.False(queue.TryEnqueue([4]));
        (byte[] Buffer, int Length)? second = await queue.ReceiveAsync(CancellationToken.None);
        Assert.NotNull(second);
        Assert.Equal(new byte[] { 3 }, second!.Value.Buffer.AsSpan(0, second.Value.Length).ToArray());
        UdpDatagramQueue.Return(second.Value.Buffer);
        Assert.Null(await queue.ReceiveAsync(CancellationToken.None));
    }

    [Fact]
    public async Task Datagram_queue_wakes_waiter_handles_cancellation_and_rejects_second_waiter()
    {
        var queue = new UdpDatagramQueue(1);
        using (var cancelFirst = new CancellationTokenSource())
        {
            ValueTask<(byte[] Buffer, int Length)?> canceled = queue.ReceiveAsync(cancelFirst.Token);
            Assert.Throws<InvalidOperationException>(() => queue.ReceiveAsync(CancellationToken.None));
            cancelFirst.Cancel();
            await Assert.ThrowsAnyAsync<OperationCanceledException>(async () => await canceled);
        }

        using var waitCancel = new CancellationTokenSource();
        ValueTask<(byte[] Buffer, int Length)?> waiting = queue.ReceiveAsync(waitCancel.Token);
        Assert.False(waiting.IsCompleted);
        Assert.True(queue.TryEnqueue("wake"u8));
        (byte[] Buffer, int Length)? item = await waiting;
        Assert.NotNull(item);
        Assert.Equal("wake"u8.ToArray(), item!.Value.Buffer.AsSpan(0, item.Value.Length).ToArray());
        UdpDatagramQueue.Return(item.Value.Buffer);

        ValueTask<(byte[] Buffer, int Length)?> completedWait = queue.ReceiveAsync(waitCancel.Token);
        queue.CompleteAndDrain();
        Assert.Null(await completedWait);
    }

    [Fact]
    public void Maximum_udp_payload_accounts_for_the_six_byte_header_and_65507_cap()
    {
        Assert.Equal(0, QuicStreamDatagramProtocol.GetMaxUdpPayload(0));
        Assert.Equal(0, QuicStreamDatagramProtocol.GetMaxUdpPayload(6));
        Assert.Equal(1, QuicStreamDatagramProtocol.GetMaxUdpPayload(7));
        Assert.Equal(1194, QuicStreamDatagramProtocol.GetMaxUdpPayload(1200));
        Assert.Equal(65507, QuicStreamDatagramProtocol.GetMaxUdpPayload(65513));
        Assert.Equal(65507, QuicStreamDatagramProtocol.GetMaxUdpPayload(65514));
        Assert.Equal(65507, QuicStreamDatagramProtocol.GetMaxUdpPayload(int.MaxValue));
    }

    [Fact]
    public async Task Socket_udp_exit_connector_defaults_to_explicit_4mib_and_validates_buffer_bounds()
    {
        var defaults = new SocketUdpExitConnector();
        Assert.Equal(4 * 1024 * 1024, defaults.SocketReceiveBufferBytes);
        var explicitConnector = new SocketUdpExitConnector(256 * 1024);
        Assert.Equal(256 * 1024, explicitConnector.SocketReceiveBufferBytes);
        Assert.Throws<ArgumentOutOfRangeException>(() => new SocketUdpExitConnector(64 * 1024 - 1));
        Assert.Throws<ArgumentOutOfRangeException>(() => new SocketUdpExitConnector(16 * 1024 * 1024 + 1));

        await using IUdpExitConnection connection = await explicitConnector.ConnectAsync(
            new UdpExitRequest(IPAddress.Loopback, 9), CancellationToken.None);
        Assert.IsType<IPEndPoint>(connection.LocalEndPoint);
        await connection.DisposeAsync();
    }

    [Fact]
    public void Udp_options_defaults_match_retired_udp_exit_service_options_and_validate_bounds()
    {
        var options = new QuicStreamUdpOptions();
        Assert.Equal(65507, options.MaxDatagramPayloadBytes);
        Assert.Equal(16, options.MaxPendingDatagramsPerFlow);
        Assert.Equal(TimeSpan.FromSeconds(5), options.OpenTimeout);
        Assert.Equal(TimeSpan.FromSeconds(5), options.AuthorizationTimeout);
        Assert.Equal(TimeSpan.FromSeconds(10), options.ConnectTimeout);
        Assert.Equal(TimeSpan.FromMinutes(1), options.IdleTimeout);
        Assert.Equal(TimeSpan.FromMinutes(5), options.MaxFlowLifetime);
        Assert.Equal(TimeSpan.FromSeconds(5), options.CleanupTimeout);
        options.Validate();

        Assert.Throws<ArgumentOutOfRangeException>(() => (options with { MaxDatagramPayloadBytes = 0 }).Validate());
        Assert.Throws<ArgumentOutOfRangeException>(() => (options with { MaxDatagramPayloadBytes = 65508 }).Validate());
        Assert.Throws<ArgumentOutOfRangeException>(() => (options with { MaxPendingDatagramsPerFlow = 0 }).Validate());
        Assert.Throws<ArgumentOutOfRangeException>(() => (options with { MaxPendingDatagramsPerFlow = 1025 }).Validate());
        Assert.Throws<ArgumentOutOfRangeException>(() => (options with { OpenTimeout = TimeSpan.Zero }).Validate());
        Assert.Throws<ArgumentOutOfRangeException>(() => (options with { AuthorizationTimeout = TimeSpan.Zero }).Validate());
        Assert.Throws<ArgumentOutOfRangeException>(() => (options with { ConnectTimeout = TimeSpan.Zero }).Validate());
        Assert.Throws<ArgumentOutOfRangeException>(() => (options with { IdleTimeout = TimeSpan.Zero }).Validate());
        Assert.Throws<ArgumentOutOfRangeException>(() => (options with { MaxFlowLifetime = TimeSpan.Zero }).Validate());
        Assert.Throws<ArgumentOutOfRangeException>(() => (options with { CleanupTimeout = TimeSpan.Zero }).Validate());
        (options with { MaxDatagramPayloadBytes = 1, MaxPendingDatagramsPerFlow = 1024, IdleTimeout = TimeSpan.FromMilliseconds(250), MaxFlowLifetime = TimeSpan.FromMilliseconds(500) }).Validate();
    }

    [Fact]
    public void Server_and_client_options_default_udp_off_and_enable_datagram_negotiation_when_requested()
    {
        using var certificates = SyntheticCertFixture.Create("localhost");
        var tokens = new BearerTokenService(new InMemoryBearerTokenStore());
        var server = new QuicStreamServerOptions
        {
            ServerCertificate = certificates.Leaf,
            Authenticator = tokens,
            EnableDatagrams = true,
            UdpOptions = new QuicStreamUdpOptions { MaxPendingDatagramsPerFlow = 4, IdleTimeout = TimeSpan.FromMilliseconds(700) },
            UdpAuthorizer = new TestUdpAuthorizer(),
            UdpConnector = new TestUdpExitConnector(),
        };
        server.Validate();
        Assert.Throws<ArgumentException>(() => (server with { Profile = QuicStreamProfile.Http3Exit }).Validate());
        (server with { Profile = QuicStreamProfile.Http3Exit, EnableDatagrams = false }).Validate();
        Assert.True(server.EnableDatagrams);
        Assert.False(new QuicStreamServerOptions().EnableDatagrams);
        Assert.False(new QuicStreamClientOptions().EnableDatagrams);
        Assert.Same(DenyAllUdpExitAuthorizer.Instance, new QuicStreamServerOptions().UdpAuthorizer);
        Assert.IsType<SocketUdpExitConnector>(new QuicStreamServerOptions().UdpConnector);
        Assert.Throws<ArgumentException>(() => (server with { UdpAuthorizer = null! }).Validate());
        Assert.Throws<ArgumentException>(() => (server with { UdpConnector = null! }).Validate());
        Assert.Throws<ArgumentException>(() => (server with { UdpOptions = null! }).Validate());
        Assert.Throws<ArgumentOutOfRangeException>(() => (server with { UdpOptions = new QuicStreamUdpOptions { MaxPendingDatagramsPerFlow = 0 } }).Validate());

        var withCertificate = server.WithServerCertificate(certificates.Leaf, null);
        Assert.True(withCertificate.EnableDatagrams);
        Assert.Same(server.UdpOptions, withCertificate.UdpOptions);
        Assert.Same(server.UdpAuthorizer, withCertificate.UdpAuthorizer);
        Assert.Same(server.UdpConnector, withCertificate.UdpConnector);

        Meziantou.Framework.MsQuic.MsQuicServerConnectionOptions disabledServer = QuicStreamSessionServer.CreateConnectionOptions(new QuicStreamServerOptions
        {
            ServerCertificate = certificates.Leaf,
            Authenticator = tokens,
        });
        Assert.False(disabledServer.EnableDatagrams);
        Assert.Equal(32, disabledServer.ReceivedDatagramQueueCapacity);
        Meziantou.Framework.MsQuic.MsQuicServerConnectionOptions enabledServer = QuicStreamSessionServer.CreateConnectionOptions(server);
        Assert.True(enabledServer.EnableDatagrams);
        Assert.Equal(32, enabledServer.ReceivedDatagramQueueCapacity);

        var validator = new MsQuicStrictCertificateValidator([certificates.Root], "localhost", TimeProvider.System);
        var clientEnabled = new QuicStreamClientOptions { TrustRoots = [certificates.Root], EnableDatagrams = true };
        clientEnabled.Validate();
        Assert.Throws<ArgumentException>(() => new QuicStreamClientOptions { Profile = QuicStreamProfile.Http3Exit, TrustRoots = [certificates.Root], EnableDatagrams = true }.Validate());
        new QuicStreamClientOptions { Profile = QuicStreamProfile.Http3Exit, TrustRoots = [certificates.Root] }.Validate();
        var remote = new IPEndPoint(IPAddress.Loopback, 4433);
        Meziantou.Framework.MsQuic.MsQuicClientConnectionOptions clientConnection = QuicStreamExitSession.CreateClientConnectionOptions(
            remote, "localhost", clientEnabled, validator);
        Assert.True(clientConnection.EnableDatagrams);
        Assert.Equal(32, clientConnection.ReceivedDatagramQueueCapacity);
        Meziantou.Framework.MsQuic.MsQuicClientConnectionOptions defaultClient = QuicStreamExitSession.CreateClientConnectionOptions(
            remote, "localhost", new QuicStreamClientOptions { TrustRoots = [certificates.Root] }, validator);
        Assert.False(defaultClient.EnableDatagrams);
        Assert.Throws<ArgumentException>(() => new QuicStreamClientOptions { UdpOptions = null! }.Validate());
        Assert.Throws<ArgumentOutOfRangeException>(() => new QuicStreamClientOptions
        {
            UdpOptions = new QuicStreamUdpOptions { MaxPendingDatagramsPerFlow = 0 },
        }.Validate());
    }

    [Theory]
    [InlineData(UdpExitStatus.Denied, EntryFlowFailure.Denied)]
    [InlineData(UdpExitStatus.ConnectFailed, EntryFlowFailure.Unavailable)]
    [InlineData(UdpExitStatus.Timeout, EntryFlowFailure.Timeout)]
    [InlineData(UdpExitStatus.LimitExceeded, EntryFlowFailure.Unavailable)]
    [InlineData(UdpExitStatus.InvalidRequest, EntryFlowFailure.InvalidTarget)]
    [InlineData(UdpExitStatus.Unreachable, EntryFlowFailure.Unavailable)]
    [InlineData(UdpExitStatus.SocketFailed, EntryFlowFailure.Unavailable)]
    [InlineData((UdpExitStatus)99, EntryFlowFailure.Unavailable)]
    public void Udp_exit_status_mapping_matches_the_entry_failure_contract(UdpExitStatus status, EntryFlowFailure expected)
    {
        EntryFlowDispatchException mapped = QuicStreamExitErrors.MapUdp(status);
        Assert.Equal(expected, mapped.Failure);
    }
}
