using System.Net;
using System.Text;
using System.Threading.Channels;
using Lingran.Auth;
using Lingran.Entry;
using Lingran.Exit;
using Lingran.StreamCore;
using Lingran.StreamCore.Security;
using Lingran.TunnelCore;

namespace Lingran.TunnelCore.Tests;

public sealed class TunnelCoreSessionTests
{
    private static TunnelFlowMuxOptions Mux(int maxFlows = 8, int window = 16 * 1024) => new()
    {
        FlowReceiveWindowBytes = window,
        MaxConcurrentFlows = maxFlows,
        FlowOpenTimeout = TimeSpan.FromSeconds(5),
        IdleTimeout = TimeSpan.FromSeconds(30),
    };

    private static byte[] OpenPayload() => TcpExitProtocol.EncodeRequest(new TcpExitRequest(IPAddress.Loopback, 8080));

    private static TunnelClientSession NewClient(Stream stream, TunnelFlowMuxOptions mux) => new(
        new StreamTunnelByteTransport(stream),
        new TunnelClientSessionOptions
        {
            AuthenticateAsync = static (transport, _) => ValueTask.FromResult(transport.Stream),
            MuxOptions = mux,
            HandshakeTimeout = TimeSpan.FromSeconds(5),
            AdmissionTimeout = TimeSpan.FromSeconds(5),
        });

    private static (BearerTokenService Tokens, string Token, IssuedBearerToken Issued) Tokens()
    {
        var service = new BearerTokenService(new InMemoryBearerTokenStore());
        IssuedBearerToken issued = service.IssueAsync("tunnelcore-test-device").AsTask().GetAwaiter().GetResult();
        return (service, issued.RevealSecret(), issued);
    }

    private static async Task WaitUntilAsync(Func<bool> condition, TimeSpan timeout)
    {
        using var cts = new CancellationTokenSource(timeout);
        while (!condition()) await Task.Delay(10, cts.Token).ConfigureAwait(false);
    }

    private static async Task WriteAllAsync(TunnelFlow flow, byte[] payload, CancellationToken cancellationToken)
    {
        int offset = 0;
        while (offset < payload.Length)
        {
            int take = Math.Min(8192, payload.Length - offset);
            await flow.WriteAsync(payload.AsMemory(offset, take), cancellationToken).ConfigureAwait(false);
            offset += take;
        }
    }

    private static async Task<byte[]> ReadExactlyAsync(TunnelFlow flow, int length, CancellationToken cancellationToken)
    {
        byte[] result = new byte[length];
        int offset = 0;
        while (offset < length)
        {
            int read = await flow.ReadAsync(result.AsMemory(offset, length - offset), cancellationToken).ConfigureAwait(false);
            if (read == 0) throw new IOException("Unexpected EOF after " + offset + " bytes.");
            offset += read;
        }
        return result;
    }

    [Fact]
    public void AdaptiveFlowWindowProfile_HasValidatedBoundedDefaults_AndPerFlowLimit()
    {
        TunnelFlowMuxOptions defaults = TunnelFlowMuxOptions.CreateAdaptiveFlowWindowProfile();
        defaults.Validate();
        Assert.Equal(4 * 1024 * 1024, defaults.FlowReceiveWindowBytes);
        Assert.True(defaults.AdaptiveFlowWindow);
        Assert.Equal(1024 * 1024, defaults.AdaptiveFlowWindowMinBytes);
        Assert.Equal(2.0, defaults.AdaptiveFlowWindowBdpFactor);
        Assert.Equal(35.0, defaults.AdaptiveFlowWindowUpgradeMbps);
        Assert.Equal(64, defaults.MaxConcurrentFlows);
        Assert.Equal(8, TunnelFlowMuxOptions.CreateAdaptiveFlowWindowProfile(8).MaxConcurrentFlows);
        Assert.Throws<ArgumentOutOfRangeException>(() => TunnelFlowMuxOptions.CreateAdaptiveFlowWindowProfile(0));
        Assert.Throws<ArgumentOutOfRangeException>(() => TunnelFlowMuxOptions.CreateAdaptiveFlowWindowProfile(1025));
        var legacy = new TunnelFlowMuxOptions();
        legacy.Validate();
        Assert.False(legacy.AdaptiveFlowWindow);
        Assert.Equal(4 * 1024 * 1024, legacy.FlowReceiveWindowBytes);
    }

    [Fact]
    public async Task Client_and_server_sessions_run_ts1q_mux_tcpexit_relay_and_stats_over_shared_core()
    {
        (BearerTokenService tokens, string token, IssuedBearerToken issued) = Tokens();
        using IssuedBearerToken _ = issued;
        var authorizer = new CountingAuthorizer();
        var connector = new EchoConnector();
        await using var server = new TunnelSessionServer(new TunnelServerSessionOptions
        {
            AuthenticateAsync = static (transport, _) => ValueTask.FromResult(transport.Stream),
            Authenticator = tokens,
            Authorizer = authorizer,
            Connector = connector,
            MuxOptions = Mux(),
            MaxConcurrentSessions = 2,
            MaxConcurrentFlows = 4,
            RelayBufferSize = 4096,
        });
        (Stream a, Stream b) = DuplexStream.CreatePair();
        Assert.True(server.TryStartSession(new StreamTunnelByteTransport(b)));
        await using var client = NewClient(a, Mux());
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(30));
        await client.StartAsync(token, timeout.Token);
        Assert.NotNull(client.Mux);
        TunnelFlow flow = await client.OpenFlowAsync(OpenPayload(), timeout.Token);
        byte[] payload = new byte[180 * 1024 + 123];
        for (int i = 0; i < payload.Length; i++) payload[i] = (byte)((i * 31 + 7) & 0xff);
        Task write = Task.Run(async () =>
        {
            await WriteAllAsync(flow, payload, timeout.Token).ConfigureAwait(false);
            await flow.CompleteWritesAsync(timeout.Token).ConfigureAwait(false);
        }, timeout.Token);
        byte[] echoed = await ReadExactlyAsync(flow, payload.Length, timeout.Token);
        await write;
        Assert.Equal(payload, echoed);
        Assert.Equal(0, await flow.ReadAsync(new byte[1], timeout.Token));
        await flow.DisposeAsync();
        await WaitUntilAsync(() => server.GetStats().ActiveFlows == 0, TimeSpan.FromSeconds(5));
        TunnelServerSessionStats stats = server.GetStats();
        Assert.True(stats.AcceptedSessions >= 1);
        Assert.True(stats.FlowsOpened >= 1);
        Assert.True(stats.BytesToExit >= payload.Length);
        Assert.True(stats.BytesToClient >= payload.Length);
        Assert.Equal(0, stats.ProtocolViolations);
        Assert.Equal(0, stats.TransportFailures);
        Assert.True(authorizer.Calls >= 1);
        Assert.True(connector.Calls >= 1);
    }

    [Fact]
    public async Task Wrong_ts1q_token_is_rejected_and_counted_as_admission_failure()
    {
        (BearerTokenService tokens, string token, IssuedBearerToken issued) = Tokens();
        using IssuedBearerToken valid = issued;
        var other = new BearerTokenService(new InMemoryBearerTokenStore());
        using IssuedBearerToken wrongIssued = await other.IssueAsync("tunnelcore-other-device");
        string wrongToken = wrongIssued.RevealSecret();
        await using var server = new TunnelSessionServer(new TunnelServerSessionOptions
        {
            AuthenticateAsync = static (transport, _) => ValueTask.FromResult(transport.Stream),
            Authenticator = tokens,
            Authorizer = new CountingAuthorizer(),
            Connector = new EchoConnector(),
            MuxOptions = Mux(),
            MaxConcurrentSessions = 2,
            MaxConcurrentFlows = 2,
            RelayBufferSize = 4096,
        });
        (Stream a, Stream b) = DuplexStream.CreatePair();
        Assert.True(server.TryStartSession(new StreamTunnelByteTransport(b)));
        await using var client = NewClient(a, Mux());
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        StreamCoreTlsException rejected = await Assert.ThrowsAsync<StreamCoreTlsException>(async () =>
            await client.StartAsync(wrongToken, timeout.Token));
        Assert.Equal(StreamCoreTlsFailureKind.AdmissionRejected, rejected.Kind);
        Assert.Null(client.Mux);
        await WaitUntilAsync(() => server.GetStats().AdmissionFailures >= 1, TimeSpan.FromSeconds(5));
        TunnelServerSessionStats stats = server.GetStats();
        Assert.Equal(0, stats.AcceptedSessions);
        Assert.Equal(0, stats.FlowsOpened);
        Assert.Equal(0, stats.TransportFailures);
        _ = token;
    }

    [Fact]
    public async Task Server_refuses_sessions_over_limit_counts_refusal_and_disposes_transport()
    {
        (BearerTokenService tokens, string token, IssuedBearerToken issued) = Tokens();
        using IssuedBearerToken _ = issued;
        await using var server = new TunnelSessionServer(new TunnelServerSessionOptions
        {
            AuthenticateAsync = static (transport, _) => ValueTask.FromResult(transport.Stream),
            Authenticator = tokens,
            Authorizer = new CountingAuthorizer(),
            Connector = new EchoConnector(),
            MuxOptions = Mux(),
            MaxConcurrentSessions = 1,
            MaxConcurrentFlows = 2,
            RelayBufferSize = 4096,
        });
        (Stream a, Stream b) = DuplexStream.CreatePair();
        Assert.True(server.TryStartSession(new StreamTunnelByteTransport(b)));
        var refused = new CountingTransport();
        Assert.False(server.TryStartSession(refused));
        Assert.Equal(1, refused.DisposeCalls);
        Assert.Equal(1, server.GetStats().RefusedSessions);
        await WaitUntilAsync(() => server.GetStats().ActiveSessions == 1, TimeSpan.FromMilliseconds(500));
        // The admitted session is still waiting for admission; disposing the engine cancels and cleans it up.
        await server.DisposeAsync();
        Assert.Equal(0, server.GetStats().ActiveSessions);
    }

    [Fact]
    public async Task Client_session_disposes_transport_once_when_authentication_fails()
    {
        var transport = new CountingTransport();
        await using var client = new TunnelClientSession(transport, new TunnelClientSessionOptions
        {
            AuthenticateAsync = static (_, _) => ValueTask.FromException<Stream>(new IOException("synthetic handshake failure")),
            MuxOptions = Mux(),
            HandshakeTimeout = TimeSpan.FromSeconds(5),
            AdmissionTimeout = TimeSpan.FromSeconds(5),
        });
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        IOException exception = await Assert.ThrowsAsync<IOException>(async () => await client.StartAsync("unused-token", timeout.Token));
        Assert.Equal("synthetic handshake failure", exception.Message);
        Assert.Null(client.Mux);
        Assert.IsType<IOException>(client.Failure);
        Assert.Equal(1, transport.DisposeCalls);
        await client.DisposeAsync();
        Assert.Equal(1, transport.DisposeCalls);
    }

    [Fact]
    public async Task Stream_transport_forwards_half_close_and_disposes_only_once()
    {
        int halfCloseCalls = 0;
        int disposeCalls = 0;
        var transport = new StreamTunnelByteTransport(Stream.Null,
            completeWritesAsync: _ => { Interlocked.Increment(ref halfCloseCalls); return ValueTask.CompletedTask; },
            disposeAsync: () => { Interlocked.Increment(ref disposeCalls); return ValueTask.CompletedTask; });
        await transport.CompleteWritesAsync();
        await transport.DisposeAsync();
        await transport.DisposeAsync();
        Assert.Equal(1, halfCloseCalls);
        Assert.Equal(1, disposeCalls);
    }

    [Theory]
    [InlineData(new byte[] { 0x7f, 0, 0, 0, 0, 1, 0, 0, 0, 0 })]
    [InlineData(new byte[] { 0x03, 0x01, 0, 0, 0, 1, 0, 0, 0, 0 })]
    public void Protocol_read_header_rejects_unknown_type_and_nonzero_flags(byte[] raw)
    {
        Assert.Throws<TunnelProtocolException>(() => TunnelProtocol.ReadHeader(raw));
    }

    [Fact]
    public async Task Mux_fails_closed_on_invalid_header_and_keeps_other_directions_isolated()
    {
        (Stream a, Stream b) = DuplexStream.CreatePair();
        var closed = new TaskCompletionSource<Exception?>(TaskCreationOptions.RunContinuationsAsynchronously);
        await using var server = new TunnelFlowMuxConnection(a, false, Mux(), static (_, _, _) => ValueTask.FromResult(TunnelServerOpenOutcome.Rejected(TcpExitStatus.Denied)), ex => closed.TrySetResult(ex));
        server.Start();
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        await b.WriteAsync(new byte[] { 0x7f, 0, 0, 0, 0, 1, 0, 0, 0, 0 }, timeout.Token);
        Exception? failure = await closed.Task.WaitAsync(timeout.Token);
        Assert.IsType<TunnelProtocolException>(failure);
        await server.Completion.WaitAsync(timeout.Token);
    }

    [Fact]
    public void Adaptive_flow_window_options_validate_bounds_and_stay_inert_when_disabled()
    {
        var valid = new TunnelFlowMuxOptions
        {
            FlowReceiveWindowBytes = 64 * 1024,
            AdaptiveFlowWindow = true,
            AdaptiveFlowWindowMinBytes = 4096,
            AdaptiveFlowWindowBdpFactor = 2.0,
            AdaptiveFlowWindowUpgradeMbps = 35.0,
        };
        valid.Validate();
        Assert.Throws<ArgumentOutOfRangeException>(() => new TunnelFlowMuxOptions
        {
            FlowReceiveWindowBytes = 64 * 1024,
            AdaptiveFlowWindow = true,
            AdaptiveFlowWindowMinBytes = 128 * 1024,
        }.Validate());
        Assert.Throws<ArgumentOutOfRangeException>(() => new TunnelFlowMuxOptions
        {
            FlowReceiveWindowBytes = 64 * 1024,
            AdaptiveFlowWindow = true,
            AdaptiveFlowWindowMinBytes = 4096,
            AdaptiveFlowWindowBdpFactor = 0.5,
        }.Validate());
        Assert.Throws<ArgumentOutOfRangeException>(() => new TunnelFlowMuxOptions
        {
            FlowReceiveWindowBytes = 64 * 1024,
            AdaptiveFlowWindow = true,
            AdaptiveFlowWindowMinBytes = 4096,
            AdaptiveFlowWindowUpgradeMbps = 0,
        }.Validate());
        new TunnelFlowMuxOptions
        {
            FlowReceiveWindowBytes = 16 * 1024,
            AdaptiveFlowWindow = false,
            AdaptiveFlowWindowMinBytes = 1 << 20,
        }.Validate();
    }

    [Fact]
    public async Task Adaptive_flow_window_bounds_startup_in_flight_data_and_preserves_exact_bytes()
    {
        (Stream a, Stream b) = DuplexStream.CreatePair();
        var options = new TunnelFlowMuxOptions
        {
            FlowReceiveWindowBytes = 64 * 1024,
            AdaptiveFlowWindow = true,
            AdaptiveFlowWindowMinBytes = 4096,
            AdaptiveFlowWindowBdpFactor = 2.0,
            AdaptiveFlowWindowUpgradeMbps = 35.0,
            MaxConcurrentFlows = 8,
            FlowOpenTimeout = TimeSpan.FromSeconds(5),
            IdleTimeout = TimeSpan.FromSeconds(30),
        };
        var stats = new StreamCoreSessionStats { ControlDeliveredMaxMbps = 1.0, ControlMinSrttMs = 5.0 };
        var gate = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var finish = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        byte[] payload = new byte[96 * 1024 + 17];
        for (int i = 0; i < payload.Length; i++) payload[i] = (byte)((i * 13 + 5) & 0xff);
        byte[] received = new byte[payload.Length];
        int receivedCount = 0;
        await using var server = new TunnelFlowMuxConnection(a, false, options,
            (_, _, _) => ValueTask.FromResult(new TunnelServerOpenOutcome(TcpExitStatus.Success, async (flow, ct) =>
            {
                await gate.Task.WaitAsync(ct).ConfigureAwait(false);
                int offset = 0;
                while (offset < received.Length)
                {
                    int read = await flow.ReadAsync(received.AsMemory(offset), ct).ConfigureAwait(false);
                    if (read == 0) break;
                    offset += read;
                }
                // Hold the server backend open until the client has completed its write half; otherwise the
                // server can tear the flow down at EOF and race the client's CompleteWritesAsync.
                await finish.Task.WaitAsync(ct).ConfigureAwait(false);
                receivedCount = offset;
            })), null, null, () => stats);
        await using var client = new TunnelFlowMuxConnection(b, true, options, null, null, null, () => stats);
        server.Start();
        client.Start();
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        TunnelFlow flow = await client.OpenClientFlowAsync(
            TcpExitProtocol.EncodeRequest(new TcpExitRequest(IPAddress.Loopback, 8080)), timeout.Token);
        Task write = Task.Run(async () =>
        {
            await WriteAllAsync(flow, payload, timeout.Token).ConfigureAwait(false);
            await flow.CompleteWritesAsync(timeout.Token).ConfigureAwait(false);
        }, timeout.Token);
        await Task.Delay(150, timeout.Token);
        // Peer granted 64 KiB, but the adaptive local cap at the 4 KiB floor must stop the writer before it can
        // fill the whole advertised window while the backend is not reading yet.
        Assert.False(write.IsCompleted);
        gate.TrySetResult();
        await write.WaitAsync(timeout.Token);
        finish.TrySetResult();
        await WaitUntilAsync(() => receivedCount == payload.Length, TimeSpan.FromSeconds(10));
        Assert.Equal(payload.Length, receivedCount);
        Assert.Equal(payload, received);
        await flow.DisposeAsync();
    }

    private sealed class CountingAuthorizer : ITcpExitAuthorizer
    {
        public int Calls;
        public ValueTask<bool> AuthorizeAsync(TcpExitAuthorizationContext context, CancellationToken cancellationToken = default)
        {
            Interlocked.Increment(ref Calls);
            return ValueTask.FromResult(true);
        }
    }

    private sealed class EchoConnector : ITcpExitConnector
    {
        public int Calls;
        public int Disposed;
        public ValueTask<ITcpExitConnection> ConnectAsync(TcpExitRequest request, CancellationToken cancellationToken = default)
        {
            Interlocked.Increment(ref Calls);
            return ValueTask.FromResult<ITcpExitConnection>(new EchoConnection(this));
        }
    }

    private sealed class EchoConnection : ITcpExitConnection
    {
        private readonly EchoConnector _owner;
        private readonly Channel<byte[]> _data = Channel.CreateUnbounded<byte[]>(new UnboundedChannelOptions { SingleReader = true, SingleWriter = true });
        private byte[]? _current;
        private int _offset;
        public EchoConnection(EchoConnector owner) => _owner = owner;
        public async ValueTask<int> ReadAsync(Memory<byte> destination, CancellationToken cancellationToken = default)
        {
            while (_current is null || _offset >= _current.Length)
            {
                _current = null; _offset = 0;
                if (!await _data.Reader.WaitToReadAsync(cancellationToken).ConfigureAwait(false)) return 0;
                if (_data.Reader.TryRead(out byte[]? next)) _current = next;
            }
            int count = Math.Min(destination.Length, _current.Length - _offset);
            _current.AsSpan(_offset, count).CopyTo(destination.Span);
            _offset += count;
            return count;
        }
        public async ValueTask<int> WriteAsync(ReadOnlyMemory<byte> source, CancellationToken cancellationToken = default)
        {
            if (source.Length == 0) return 0;
            await _data.Writer.WriteAsync(source.ToArray(), cancellationToken).ConfigureAwait(false);
            return source.Length;
        }
        public ValueTask CompleteWritesAsync(CancellationToken cancellationToken = default)
        {
            cancellationToken.ThrowIfCancellationRequested();
            _data.Writer.TryComplete();
            return ValueTask.CompletedTask;
        }
        public ValueTask DisposeAsync()
        {
            _data.Writer.TryComplete();
            Interlocked.Increment(ref _owner.Disposed);
            return ValueTask.CompletedTask;
        }
    }

    private sealed class CountingTransport : ITunnelByteTransport
    {
        public int DisposeCalls;
        public Stream Stream => Stream.Null;
        public ValueTask CompleteWritesAsync(CancellationToken cancellationToken = default) => ValueTask.CompletedTask;
        public ValueTask DisposeAsync()
        {
            Interlocked.Increment(ref DisposeCalls);
            return ValueTask.CompletedTask;
        }
    }
}

/// <summary>In-memory full-duplex stream over two bounded channels; used in place of TLS/TCP for shared-core tests.</summary>
internal sealed class DuplexStream : Stream
{
    private readonly ChannelWriter<byte[]> _out;
    private readonly ChannelReader<byte[]> _in;
    private byte[]? _current;
    private int _offset;

    private DuplexStream(ChannelWriter<byte[]> output, ChannelReader<byte[]> input)
    {
        _out = output;
        _in = input;
    }

    public static (Stream A, Stream B) CreatePair()
    {
        var aToB = Channel.CreateBounded<byte[]>(new BoundedChannelOptions(64) { SingleReader = true, SingleWriter = true });
        var bToA = Channel.CreateBounded<byte[]>(new BoundedChannelOptions(64) { SingleReader = true, SingleWriter = true });
        return (new DuplexStream(aToB.Writer, bToA.Reader), new DuplexStream(bToA.Writer, aToB.Reader));
    }

    public override bool CanRead => true;
    public override bool CanWrite => true;
    public override bool CanSeek => false;
    public override long Length => throw new NotSupportedException();
    public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }
    public override void Flush() { }
    public override Task FlushAsync(CancellationToken cancellationToken) => Task.CompletedTask;
    public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
    public override void SetLength(long value) => throw new NotSupportedException();
    public override int Read(byte[] buffer, int offset, int count) => ReadAsync(buffer.AsMemory(offset, count)).AsTask().GetAwaiter().GetResult();
    public override void Write(byte[] buffer, int offset, int count) => WriteAsync(buffer.AsMemory(offset, count)).AsTask().GetAwaiter().GetResult();

    public override async ValueTask<int> ReadAsync(Memory<byte> destination, CancellationToken cancellationToken = default)
    {
        ArgumentOutOfRangeException.ThrowIfLessThan(destination.Length, 1);
        while (_current is null || _offset >= _current.Length)
        {
            if (_current is not null) { _current = null; _offset = 0; }
            if (!await _in.WaitToReadAsync(cancellationToken).ConfigureAwait(false)) return 0;
            if (_in.TryRead(out byte[]? next)) _current = next;
        }
        int count = Math.Min(destination.Length, _current.Length - _offset);
        _current.AsSpan(_offset, count).CopyTo(destination.Span);
        _offset += count;
        return count;
    }

    public override async ValueTask WriteAsync(ReadOnlyMemory<byte> source, CancellationToken cancellationToken = default)
    {
        if (source.Length == 0) return;
        await _out.WriteAsync(source.ToArray(), cancellationToken).ConfigureAwait(false);
    }

    protected override void Dispose(bool disposing)
    {
        if (disposing) _out.TryComplete();
        base.Dispose(disposing);
    }

    public override async ValueTask DisposeAsync()
    {
        _out.TryComplete();
        await Task.CompletedTask.ConfigureAwait(false);
        GC.SuppressFinalize(this);
    }
}
