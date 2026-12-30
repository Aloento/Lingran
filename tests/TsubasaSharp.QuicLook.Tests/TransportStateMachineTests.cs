using System.Text;
using TsubasaSharp.QuicLook;

namespace TsubasaSharp.QuicLook.Tests;

public sealed class TransportStateMachineTests
{
    private static SyntheticServerOptions StreamOptions => new(
        InitialMaxStreamsBidi: 10,
        InitialMaxStreamsUni: 3,
        InitialMaxData: 1_048_576,
        InitialMaxStreamDataBidiRemote: 65_536,
        InitialMaxStreamDataUni: 65_536);

    [Fact]
    public void MaxStreamsAndStreamsBlocked_EncodeAndDecodeDirections()
    {
        QuicMaxStreamsFrame maxBidi = Assert.IsType<QuicMaxStreamsFrame>(QuicFrameParser.Parse(QuicFrameParser.BuildMaxStreamsFrame(true, 7))[0]);
        Assert.True(maxBidi.Bidirectional);
        Assert.Equal(7UL, maxBidi.MaximumStreams);
        QuicMaxStreamsFrame maxUni = Assert.IsType<QuicMaxStreamsFrame>(QuicFrameParser.Parse(QuicFrameParser.BuildMaxStreamsFrame(false, 9))[0]);
        Assert.False(maxUni.Bidirectional);
        Assert.Equal(9UL, maxUni.MaximumStreams);
        QuicStreamsBlockedFrame blockedBidi = Assert.IsType<QuicStreamsBlockedFrame>(QuicFrameParser.Parse(QuicFrameParser.BuildStreamsBlockedFrame(true, 11))[0]);
        Assert.True(blockedBidi.Bidirectional);
        Assert.Equal(11UL, blockedBidi.StreamLimit);
        QuicStreamsBlockedFrame blockedUni = Assert.IsType<QuicStreamsBlockedFrame>(QuicFrameParser.Parse(QuicFrameParser.BuildStreamsBlockedFrame(false, 13))[0]);
        Assert.False(blockedUni.Bidirectional);
        Assert.Equal(13UL, blockedUni.StreamLimit);
        QuicMaxStreamsFrame parsedBidi = Assert.IsType<QuicMaxStreamsFrame>(QuicFrameParser.Parse(new byte[] { 0x12, 0x05 })[0]);
        Assert.True(parsedBidi.Bidirectional);
        QuicMaxStreamsFrame parsedUni = Assert.IsType<QuicMaxStreamsFrame>(QuicFrameParser.Parse(new byte[] { 0x13, 0x05 })[0]);
        Assert.False(parsedUni.Bidirectional);
        QuicStreamsBlockedFrame parsedBlockedBidi = Assert.IsType<QuicStreamsBlockedFrame>(QuicFrameParser.Parse(new byte[] { 0x16, 0x05 })[0]);
        Assert.True(parsedBlockedBidi.Bidirectional);
        QuicStreamsBlockedFrame parsedBlockedUni = Assert.IsType<QuicStreamsBlockedFrame>(QuicFrameParser.Parse(new byte[] { 0x17, 0x05 })[0]);
        Assert.False(parsedBlockedUni.Bidirectional);
    }

    [Fact]
    public async Task ForgedApplicationFramesAtInitialAndHandshake_AreIgnoredAndKeysDiscarded()
    {
        var serverOptions = StreamOptions with { SendForgedInitialBeforeFinished = true, SendForgedHandshakeBeforeFinished = true };
        using var server = new SyntheticQuicServer(serverOptions);
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(12));
        await using LookQuicConnection connection = await LookQuicConnection.ConnectAsync(
            "127.0.0.1", server.Port, server.CreateClientOptions(), cancellationToken: cts.Token);
        SyntheticServerOutcome outcome = await server.Completion.WaitAsync(TimeSpan.FromSeconds(5));
        Assert.True(outcome.ClientFinishedValid);
        Assert.True(outcome.HandshakeDoneSent);
        Assert.True(connection.InitialKeysDiscardedForTests);
        Assert.True(connection.HandshakeKeysDiscardedForTests);
        Assert.False(connection.IsClosed);
        await using LookQuicStream stream = await connection.OpenBidirectionalStreamAsync(cts.Token);
        Assert.Equal(0UL, stream.Id);
    }

    [Fact]
    public async Task ForgedInitialAndHandshakePacketsAfterHandshake_AreIgnoredCoveringApplications()
    {
        using var server = new SyntheticQuicServer(StreamOptions);
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(12));
        await using LookQuicConnection connection = await LookQuicConnection.ConnectAsync(
            "127.0.0.1", server.Port, server.CreateClientOptions(), cancellationToken: cts.Token);
        Assert.True(connection.InitialKeysDiscardedForTests);
        Assert.True(connection.HandshakeKeysDiscardedForTests);
        server.SendServerInitialPacket(SyntheticQuicServer.BuildForbiddenFramesPlaintext(1200));
        server.SendServerHandshakePacket(SyntheticQuicServer.BuildForbiddenFramesPlaintext(160));
        await Task.Delay(150);
        Assert.False(connection.IsClosed);
        Assert.True(connection.InitialKeysDiscardedForTests);
        Assert.True(connection.HandshakeKeysDiscardedForTests);
        await using LookQuicStream stream = await connection.OpenBidirectionalStreamAsync(cts.Token);
        Assert.Equal(0UL, stream.Id);
    }

    [Fact]
    public async Task DisposingStreamWithUnreadData_ReleasesConnectionReceiveCredit()
    {
        using var server = new SyntheticQuicServer(StreamOptions);
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(12));
        await using LookQuicConnection connection = await LookQuicConnection.ConnectAsync(
            "127.0.0.1", server.Port, server.CreateClientOptions(), cancellationToken: cts.Token);
        LookQuicStream stream = await connection.OpenBidirectionalStreamAsync(cts.Token);
        server.SendServerOneRttPacket(QuicFrameParser.BuildStreamFrame(0, 0, false, new byte[128]));
        byte[] buffer = new byte[32];
        int read = await stream.ReadAsync(buffer, cts.Token);
        Assert.Equal(32, read);
        Assert.Equal(32UL, connection.LocalConnectionConsumedBytesForTests);
        await stream.DisposeAsync();
        await WaitUntilAsync(() => connection.LocalConnectionConsumedBytesForTests == 128UL, cts.Token);
        Assert.Equal(128UL, connection.LocalConnectionConsumedBytesForTests);
    }

    [Fact]
    public async Task ResetStream_ReleasesUnreadReceiveCredit()
    {
        using var server = new SyntheticQuicServer(StreamOptions);
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(12));
        await using LookQuicConnection connection = await LookQuicConnection.ConnectAsync(
            "127.0.0.1", server.Port, server.CreateClientOptions(), cancellationToken: cts.Token);
        await using LookQuicStream stream = await connection.OpenBidirectionalStreamAsync(cts.Token);
        byte[] frames = [.. QuicFrameParser.BuildStreamFrame(0, 0, false, new byte[128]), .. QuicFrameParser.BuildResetStreamFrame(0, 7, 128)];
        server.SendServerOneRttPacket(frames);
        await WaitUntilAsync(() => connection.LocalConnectionConsumedBytesForTests == 128UL, cts.Token);
        Assert.Equal(128UL, connection.LocalConnectionConsumedBytesForTests);
        Assert.False(connection.IsClosed);
    }

    private static async Task WaitUntilAsync(Func<bool> condition, CancellationToken cancellationToken)
    {
        while (!condition())
        {
            await Task.Delay(10, cancellationToken);
        }
    }
}
