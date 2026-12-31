using System.Diagnostics;
using System.Net;
using System.Reflection;
using System.Text;
using TsubasaSharp.QuicLook;

namespace TsubasaSharp.QuicLook.Tests;

public sealed class KeepAliveIdleTests
{
    private static SyntheticServerOptions ResumeOptions => new(
        InitialMaxStreamsBidi: 10,
        InitialMaxStreamsUni: 3,
        InitialMaxData: 1_048_576,
        InitialMaxStreamDataBidiRemote: 65_536,
        InitialMaxStreamDataUni: 65_536,
        Http3Mode: SyntheticHttp3Mode.KeepAliveResume,
        MaxIdleTimeoutMs: 30_000);

    [Fact]
    public async Task KeepAlivePing_PreservesOneHttp3RequestStreamAcrossMoreThan30SecondsIdle()
    {
        using var server = new SyntheticQuicServer(ResumeOptions);
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(55));
        await using LookHttp3Client client = await LookHttp3Client.ConnectAsync(
            IPAddress.Loopback, server.Port, server.CreateClientOptions(),
            new LookQuicConnectionOptions { HandshakeTimeout = TimeSpan.FromSeconds(10) }, cts.Token);

        await using LookHttp3Request request = await client.OpenRequestAsync("POST", "localhost", "/tunnel", cancellationToken: cts.Token);
        LookHttp3ResponseHeaders headers = await request.ResponseHeaders.WaitAsync(cts.Token);
        Assert.Equal(200, headers.StatusCode);
        byte[] buffer = new byte[16];
        int firstRead = await request.ReadDataAsync(buffer, cts.Token);
        Assert.Equal("first", Encoding.ASCII.GetString(buffer, 0, firstRead));
        Assert.Equal(1, server.RequestStreamsHandled);

        var idle = Stopwatch.StartNew();
        await Task.Delay(TimeSpan.FromMilliseconds(30_500), cts.Token);
        Assert.True(idle.Elapsed > TimeSpan.FromSeconds(30));
        Assert.False(client.Connection.IsClosed,
            "The same HTTP/3 connection closed during the >30 s idle gap. Failure: " + client.Connection.FailureForTests?.Message);
        Assert.Null(client.FatalError);
        Assert.True(server.ClientPingFramesObserved >= 1, "No keepalive PING reached the server during the idle gap.");
        Assert.InRange(client.Connection.KeepAlivePingsSentForTests, 1, 3);
        Assert.False(client.Connection.KeepAlivePingOutstandingForTests, "The keepalive PING was not acknowledged by the peer.");

        server.SendKeepAliveResumeChunk();
        int secondRead = await request.ReadDataAsync(buffer, cts.Token);
        Assert.Equal("second", Encoding.ASCII.GetString(buffer, 0, secondRead));
        Assert.Equal(0, await request.ReadDataAsync(buffer, cts.Token));
        Assert.Equal(1, server.RequestStreamsHandled);
        Assert.False(client.Connection.IsClosed);
        Assert.Null(client.FatalError);
    }

    [Fact]
    public async Task KeepAlivePing_WithoutPeerAck_DoesNotPreventIdleTimeoutExpiry()
    {
        using var server = new SyntheticQuicServer(new SyntheticServerOptions(
            InitialMaxStreamsBidi: 10,
            InitialMaxStreamsUni: 3,
            InitialMaxData: 1_048_576,
            InitialMaxStreamDataBidiRemote: 65_536,
            InitialMaxStreamDataUni: 65_536));
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        await using LookQuicConnection connection = await LookQuicConnection.ConnectAsync(
            "127.0.0.1", server.Port, server.CreateClientOptions(),
            new LookQuicConnectionOptions { IdleTimeout = TimeSpan.FromMilliseconds(400) }, cts.Token);
        while (!connection.IsClosed)
        {
            await Task.Delay(10, cts.Token);
            if (cts.IsCancellationRequested) Assert.Fail("The connection did not expire at its idle timeout.");
        }
        Assert.Contains("idle timeout expired", connection.FailureForTests?.Message, StringComparison.Ordinal);
        Assert.True(connection.KeepAlivePingsSentForTests >= 1, "The client did not attempt a bounded keepalive PING before expiry.");
    }

    [Fact]
    public async Task KeepAlivePing_CoalescedWithOtherFrames_ClearsOutstandingWhenAcked()
    {
        using var server = new SyntheticQuicServer(new SyntheticServerOptions());
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        await using LookQuicConnection connection = await LookQuicConnection.ConnectAsync(
            "127.0.0.1", server.Port, server.CreateClientOptions(),
            new LookQuicConnectionOptions { HandshakeTimeout = TimeSpan.FromSeconds(10) }, cts.Token);

        lock (GetGate(connection))
        {
            // A coalesced packet carries PING together with control frames or stream data, so
            // KeepAliveOnly is false while CarriesKeepAlivePing is true. ACK handling must still
            // clear the one-outstanding-PING gate; otherwise no later keepalive PING can ever be sent.
            // Isolate the injected packet as the only outstanding app-space packet and assert while
            // still holding the gate lock, so the sender/timer threads cannot consume the state first.
            InstallOnlySentPacketLocked(connection, new SentPacketState(77, CarriesKeepAlivePing: true, KeepAliveOnly: false));
            SetField(connection, "_keepAlivePingOutstanding", true);
            AckPacket(connection, 77);
            Assert.False(connection.KeepAlivePingOutstandingForTests,
                "ACKing a packet that carried PING with other frames left the keepalive PING outstanding forever.");
            Assert.Null(connection.FailureForTests);
        }
    }

    [Fact]
    public async Task KeepAlivePing_CoalescedWithOtherFrames_IsRequeuedByPto()
    {
        using var server = new SyntheticQuicServer(new SyntheticServerOptions());
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        await using LookQuicConnection connection = await LookQuicConnection.ConnectAsync(
            "127.0.0.1", server.Port, server.CreateClientOptions(),
            new LookQuicConnectionOptions { HandshakeTimeout = TimeSpan.FromSeconds(10) }, cts.Token);

        lock (GetGate(connection))
        {
            // The production PTO path always probes _appSpace.OldestSent. Install the injected packet
            // as the sole/oldest outstanding packet so real traffic cannot change which packet is probed.
            InstallOnlySentPacketLocked(connection, new SentPacketState(88, CarriesKeepAlivePing: true, KeepAliveOnly: false));
            SetField(connection, "_keepAlivePingOutstanding", true);
            SetField(connection, "_keepAlivePingPending", false);
            InvokePrivate(connection, "PtoResendUnackedLocked");
            // Still under the gate lock: once released, the sender thread may immediately emit the
            // replacement PING and clear _keepAlivePingPending before an unlocked assertion can read it.
            Assert.True(connection.KeepAlivePingPendingForTests,
                "PTO requeue of a packet carrying PING with other frames did not schedule a replacement keepalive PING.");
            Assert.Null(connection.FailureForTests);
        }
    }

    private readonly record struct SentPacketState(ulong PacketNumber, bool CarriesKeepAlivePing, bool KeepAliveOnly);

    private static object GetGate(LookQuicConnection connection)
        => typeof(LookQuicConnection).GetField("_gate", BindingFlags.Instance | BindingFlags.NonPublic)!.GetValue(connection)!;

    private static void SetField(LookQuicConnection connection, string name, object value)
        => typeof(LookQuicConnection).GetField(name, BindingFlags.Instance | BindingFlags.NonPublic)!.SetValue(connection, value);

    private static void InvokePrivate(LookQuicConnection connection, string name, params object[] arguments)
        => typeof(LookQuicConnection).GetMethod(name, BindingFlags.Instance | BindingFlags.NonPublic)!.Invoke(connection, arguments);

    private static void InstallOnlySentPacketLocked(LookQuicConnection connection, SentPacketState state)
    {
        Type connectionType = typeof(LookQuicConnection);
        Type spaceType = connectionType.GetNestedType("PacketSpace", BindingFlags.NonPublic)!;
        object space = connectionType.GetField("_appSpace", BindingFlags.Instance | BindingFlags.NonPublic)!.GetValue(connection)!;
        Type sentType = connectionType.GetNestedType("SentPacket", BindingFlags.NonPublic)!;
        object sent = Activator.CreateInstance(sentType, nonPublic: true)!;
        sentType.GetProperty("PacketNumber", BindingFlags.Instance | BindingFlags.NonPublic)!.SetValue(sent, state.PacketNumber);
        sentType.GetProperty("AckEliciting", BindingFlags.Instance | BindingFlags.NonPublic)!.SetValue(sent, true);
        sentType.GetProperty("Size", BindingFlags.Instance | BindingFlags.NonPublic)!.SetValue(sent, 1200);
        sentType.GetProperty("KeepAliveOnly", BindingFlags.Instance | BindingFlags.NonPublic)!.SetValue(sent, state.KeepAliveOnly);
        sentType.GetProperty("CarriesKeepAlivePing", BindingFlags.Instance | BindingFlags.NonPublic)?.SetValue(sent, state.CarriesKeepAlivePing);
        // Test-only isolation from the live connection: the injected packet is the entire sent set and
        // therefore unambiguously _appSpace.OldestSent for the PTO probe. The connection is disposed by
        // the test immediately after the locked call.
        spaceType.GetField("OldestSent", BindingFlags.Instance | BindingFlags.NonPublic)!.SetValue(space, sent);
        spaceType.GetField("NewestSent", BindingFlags.Instance | BindingFlags.NonPublic)!.SetValue(space, sent);
        spaceType.GetField("SentCount", BindingFlags.Instance | BindingFlags.NonPublic)!.SetValue(space, 1);
    }

    private static void AckPacket(LookQuicConnection connection, ulong packetNumber)
    {
        Type connectionType = typeof(LookQuicConnection);
        Type spaceType = connectionType.GetNestedType("PacketSpace", BindingFlags.NonPublic)!;
        object space = connectionType.GetField("_appSpace", BindingFlags.Instance | BindingFlags.NonPublic)!.GetValue(connection)!;
        Type rangeType = connectionType.GetNestedType("AckRangeValue", BindingFlags.NonPublic)!;
        object range = Activator.CreateInstance(rangeType,
            BindingFlags.Instance | BindingFlags.Public | BindingFlags.NonPublic, null,
            new object[] { packetNumber, packetNumber }, null)!;
        MethodInfo process = connectionType.GetMethod("ProcessAckRangesLocked", BindingFlags.Instance | BindingFlags.NonPublic,
            null, [spaceType, typeof(ulong), rangeType], null)!;
        process.Invoke(connection, [space, packetNumber, range]);
    }
}
