using System.Diagnostics;
using System.Net;
using System.Net.Security;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Threading.Channels;
using Meziantou.Framework.MsQuic;
using TsubasaSharp.Session;

namespace TsubasaSharp.V1.MsQuic.Tests;

internal static class MsQuicTestTransport
{
    public static SslApplicationProtocol Alpn { get; } = new("ts1-msquic-direct/1");

    public static void AssertRuntime()
    {
        Assert.True(MsQuicLibrary.IsSupported, "MsQuic is not supported: " + MsQuicLibrary.NotSupportedReason);
        Assert.Equal("2.6.5", MsQuicLibrary.Version?.ToString() ?? "(none)");
        Assert.False(MsQuicLibrary.UsesSchannel, "These tests require the MsQuic OpenSSL runtime, not Schannel.");
    }

    public static MsQuicServerConnectionOptions MakeServerOptions(X509Certificate2 leaf) => new()
    {
        EnableDatagrams = true,
        IdleTimeout = TimeSpan.FromSeconds(30),
        ReceivedDatagramQueueCapacity = 64,
        ServerAuthenticationOptions = new SslServerAuthenticationOptions
        {
            ServerCertificate = leaf,
            ApplicationProtocols = [Alpn],
            EnabledSslProtocols = SslProtocols.Tls13,
        },
    };

    public static MsQuicClientConnectionOptions MakeClientOptions(
        IPEndPoint remote,
        StrictCertificateValidator validator,
        string host = SyntheticCertFixture.Hostname) => new()
    {
        RemoteEndPoint = remote,
        EnableDatagrams = true,
        IdleTimeout = TimeSpan.FromSeconds(30),
        ReceivedDatagramQueueCapacity = 64,
        CongestionControlAlgorithm = MsQuicCongestionControlAlgorithm.Cubic,
        ClientAuthenticationOptions = new SslClientAuthenticationOptions
        {
            ApplicationProtocols = [Alpn],
            TargetHost = host,
            EnabledSslProtocols = SslProtocols.Tls13,
            RemoteCertificateValidationCallback = validator.Callback,
        },
    };

    public static async Task<MsQuicListener> StartListenerAsync(X509Certificate2 leaf, CancellationToken ct)
    {
        var options = new MsQuicListenerOptions
        {
            ListenEndPoint = new IPEndPoint(IPAddress.Loopback, 0),
            ConnectionOptionsCallback = (_, _) => ValueTask.FromResult(MakeServerOptions(leaf)),
        };
        options.ApplicationProtocols.Add(Alpn);
        return await MsQuicListener.ListenAsync(options, ct);
    }

    public static async Task<MsQuicConnectionPair> ConnectPairAsync(
        MsQuicListener listener,
        SyntheticCertFixture fixture,
        CancellationToken ct)
    {
        var validator = new StrictCertificateValidator(fixture.Root, fixture.Leaf);
        Task<MsQuicConnection> acceptTask = listener.AcceptConnectionAsync(ct).AsTask();
        MsQuicConnection? client = null;
        MsQuicConnection? server = null;
        try
        {
            client = await MsQuicConnection.ConnectAsync(MakeClientOptions(listener.LocalEndPoint, validator), ct);
            server = await acceptTask.WaitAsync(TimeSpan.FromSeconds(15), ct);
            Assert.Equal(Alpn, client.NegotiatedApplicationProtocol);
            Assert.Equal(Alpn, server.NegotiatedApplicationProtocol);
            Assert.Equal(1, validator.Accepted);
            Assert.True(validator.Calls >= 1);
            Assert.NotNull(client.RemoteCertificate);
            Assert.Equal(fixture.LeafSha256, Convert.ToHexString(SHA256.HashData(client.RemoteCertificate.RawData)));
            bool negotiated = await WaitUntilAsync(
                () => client.IsDatagramSendEnabled && server.IsDatagramSendEnabled &&
                      client.MaxDatagramSendSize > 0 && server.MaxDatagramSendSize > 0,
                TimeSpan.FromSeconds(5), ct);
            Assert.True(negotiated, "QUIC DATAGRAM was not negotiated for both endpoints.");
            return new MsQuicConnectionPair { Client = client, Server = server, Validator = validator };
        }
        catch
        {
            if (client is not null) await client.DisposeAsync();
            if (server is not null) await server.DisposeAsync();
            throw;
        }
    }

    public static async Task<bool> WaitUntilAsync(Func<bool> condition, TimeSpan timeout, CancellationToken ct)
    {
        var stopwatch = Stopwatch.StartNew();
        while (!condition() && stopwatch.Elapsed < timeout)
        {
            await Task.Delay(10, ct);
        }

        return condition();
    }
}

internal sealed class MsQuicConnectionPair
{
    public required MsQuicConnection Client { get; init; }
    public required MsQuicConnection Server { get; init; }
    public required StrictCertificateValidator Validator { get; init; }
}

internal sealed class RecordingObserver : ITs1CarrierObserver
{
    private readonly Channel<byte[]> _packets = Channel.CreateUnbounded<byte[]>();
    private readonly TaskCompletionSource<Ts1CarrierClosure> _closed =
        new(TaskCreationOptions.RunContinuationsAsynchronously);
    private int _closedCalls;

    public Task<Ts1CarrierClosure> Closed => _closed.Task;
    public int ClosedCalls => Volatile.Read(ref _closedCalls);

    public void OnPacket(ReadOnlyMemory<byte> packet) => _packets.Writer.TryWrite(packet.ToArray());

    public void OnClosed(Ts1CarrierClosure closure)
    {
        Interlocked.Increment(ref _closedCalls);
        _closed.TrySetResult(closure);
    }

    public ValueTask<byte[]> ReadPacketAsync(CancellationToken ct) => _packets.Reader.ReadAsync(ct);

    public bool TryReadPacket(out byte[]? packet) => _packets.Reader.TryRead(out packet);
}
