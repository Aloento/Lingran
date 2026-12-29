using System.Net;
using System.Security.Authentication;
using Meziantou.Framework.MsQuic;
using TsubasaSharp.Session;
using TsubasaSharp.TS1;

namespace TsubasaSharp.MsQuic.Tests;

[Collection(MsQuicNativeCollection.Name)]
public sealed class MsQuicTuningNativeTests
{
    [MsQuicFact]
    public async Task Receive_windows_congestion_control_and_statistics_work_on_both_peers()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(45));
        CancellationToken ct = timeout.Token;
        MsQuicTestTransport.AssertRuntime();
        using SyntheticCertFixture fixture = SyntheticCertFixture.Create();

        var serverOptions = MsQuicTestTransport.MakeServerOptions(fixture.Leaf);
        serverOptions.StreamReceiveWindowBytes = 8 * 1024 * 1024;
        serverOptions.StreamReceiveBufferBytes = 64 * 1024;
        serverOptions.ConnectionFlowControlWindowBytes = 32 * 1024 * 1024;
        serverOptions.CongestionControlAlgorithm = MsQuicCongestionControlAlgorithm.Bbr;

        var listenerOptions = new MsQuicListenerOptions
        {
            ListenEndPoint = new IPEndPoint(IPAddress.Loopback, 0),
            ConnectionOptionsCallback = (_, _) => ValueTask.FromResult(serverOptions),
        };
        listenerOptions.ApplicationProtocols.Add(MsQuicTestTransport.Alpn);
        await using MsQuicListener listener = await MsQuicListener.ListenAsync(listenerOptions, ct);

        var validator = new StrictCertificateValidator(fixture.Root, fixture.Leaf);
        Task<MsQuicConnection> acceptTask = listener.AcceptConnectionAsync(ct).AsTask();
        MsQuicClientConnectionOptions clientOptions = MsQuicTestTransport.MakeClientOptions(listener.LocalEndPoint, validator);
        clientOptions.StreamReceiveWindowBytes = 16 * 1024 * 1024;
        clientOptions.StreamReceiveBufferBytes = 1024 * 1024;
        clientOptions.ConnectionFlowControlWindowBytes = 64 * 1024 * 1024;
        clientOptions.CongestionControlAlgorithm = MsQuicCongestionControlAlgorithm.Bbr;

        await using MsQuicConnection client = await MsQuicConnection.ConnectAsync(clientOptions, ct);
        await using MsQuicConnection server = await acceptTask.WaitAsync(TimeSpan.FromSeconds(15), ct);
        Assert.Equal(MsQuicTestTransport.Alpn, client.NegotiatedApplicationProtocol);
        Assert.Equal(MsQuicTestTransport.Alpn, server.NegotiatedApplicationProtocol);

        await using MsQuicStream clientStream = await client.OpenOutboundStreamAsync(MsQuicStreamType.Bidirectional, ct);
        await using MsQuicTs1Carrier clientCarrier = MsQuicTs1Carrier.CreateReliableStream(
            client, clientStream, 1200, Ts1CarrierSecurityEvidence.Tls13Authenticated);
        var clientObserver = new RecordingObserver();
        clientCarrier.Attach(clientObserver);
        clientCarrier.StartReceiving();

        Task<MsQuicStream> acceptStreamTask = server.AcceptInboundStreamAsync(ct).AsTask();
        var packet = new byte[1200];
        for (int i = 0; i < packet.Length; i++) packet[i] = (byte)i;
        Assert.Equal(Ts1CarrierSendResult.Accepted, await clientCarrier.SendPacketAsync(packet, ct));

        await using MsQuicStream serverStream = await acceptStreamTask.WaitAsync(TimeSpan.FromSeconds(15), ct);
        await using MsQuicTs1Carrier serverCarrier = MsQuicTs1Carrier.CreateReliableStream(
            server, serverStream, 1200, Ts1CarrierSecurityEvidence.Tls13Authenticated);
        var serverObserver = new RecordingObserver();
        serverCarrier.Attach(serverObserver);
        serverCarrier.StartReceiving();
        Assert.Equal(packet, await serverObserver.ReadPacketAsync(ct));

        Assert.True(await MsQuicTestTransport.WaitUntilAsync(
            () => clientCarrier.TryGetConnectionStatistics(out _) && serverCarrier.TryGetConnectionStatistics(out _),
            TimeSpan.FromSeconds(5), ct));
        Assert.True(clientCarrier.TryGetConnectionStatistics(out MsQuicConnectionStatisticsSnapshot? clientSnapshot));
        Assert.NotNull(clientSnapshot);
        Assert.True(clientSnapshot.StreamBytesSent > 0);
        Assert.True(clientSnapshot.BytesSent > 0);
        Assert.True(clientSnapshot.SmoothedRoundTripTime >= TimeSpan.Zero);
        Assert.True(clientSnapshot.CapturedAt > DateTimeOffset.MinValue);
        Assert.Null(clientSnapshot.ConnectionId);

        Assert.True(serverCarrier.TryGetConnectionStatistics(out MsQuicConnectionStatisticsSnapshot? serverSnapshot));
        Assert.NotNull(serverSnapshot);
        Assert.True(serverSnapshot.StreamBytesReceived > 0);
        Assert.True(serverSnapshot.BytesReceived > 0);
        Assert.Null(serverSnapshot.ConnectionId);

        await clientCarrier.DisposeAsync();
        Assert.False(clientCarrier.TryGetConnectionStatistics(out _));
        await serverCarrier.DisposeAsync();
        Assert.False(serverCarrier.TryGetConnectionStatistics(out _));
    }
}
