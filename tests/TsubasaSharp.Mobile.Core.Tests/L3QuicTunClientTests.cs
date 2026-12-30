using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using TsubasaSharp.L3;
using TsubasaSharp.L3.Quic;
using TsubasaSharp.Mobile.Core.L3;
using TsubasaSharp.Mobile.Core.Tun;
using Xunit;

namespace TsubasaSharp.Mobile.Core.Tests;

internal sealed class FakeTunDevice : IL3TunDevice
{
    private int _disposeCount;

    public string Name { get; set; } = "fake-tun";
    public int Mtu { get; set; } = 1400;
    public int DisposeCount => Volatile.Read(ref _disposeCount);
    public Queue<byte[]> Inbound { get; } = new();
    public List<byte[]> Written { get; } = [];

    public ValueTask<int> ReadPacketAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        if (DisposeCount > 0) throw new ObjectDisposedException(nameof(FakeTunDevice));
        if (Inbound.Count == 0) return ValueTask.FromResult(0);
        byte[] packet = Inbound.Dequeue();
        packet.CopyTo(buffer);
        return ValueTask.FromResult(packet.Length);
    }

    public ValueTask WritePacketAsync(ReadOnlyMemory<byte> packet, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        if (DisposeCount > 0) throw new ObjectDisposedException(nameof(FakeTunDevice));
        Written.Add(packet.ToArray());
        return ValueTask.CompletedTask;
    }

    public ValueTask DisposeAsync()
    {
        Interlocked.Increment(ref _disposeCount);
        return ValueTask.CompletedTask;
    }
}

internal sealed class FakeSession : IL3TunSession
{
    private readonly Func<L3LeaseSnapshot, CancellationToken, ValueTask>? _beforeConfirm;
    private readonly TaskCompletionSource<L3QuicTermination> _closed = new(TaskCreationOptions.RunContinuationsAsynchronously);
    private int _startCalls;
    private int _closeCalls;
    private int _disposeCalls;

    public FakeSession(
        L3QuicClientOptions options,
        IL3TunDevice tun,
        Func<L3LeaseSnapshot, CancellationToken, ValueTask>? beforeConfirm)
    {
        Options = options;
        Tun = tun;
        _beforeConfirm = beforeConfirm;
        Lease = MobileTestData.Lease();
    }

    public L3QuicClientOptions Options { get; }
    public IL3TunDevice Tun { get; }
    public L3LeaseSnapshot Lease { get; set; }
    public bool InvokeBeforeConfirm { get; set; } = true;
    public bool BlockStart { get; set; }
    public Exception? StartFailureAfterHook { get; set; }
    public int StartCalls => Volatile.Read(ref _startCalls);
    public int CloseCalls => Volatile.Read(ref _closeCalls);
    public int DisposeCalls => Volatile.Read(ref _disposeCalls);
    public Task<L3QuicTermination> Closed => _closed.Task;

    public async Task<L3LeaseSnapshot> StartAsync(CancellationToken cancellationToken = default)
    {
        Interlocked.Increment(ref _startCalls);
        cancellationToken.ThrowIfCancellationRequested();
        if (BlockStart) await Task.Delay(Timeout.InfiniteTimeSpan, cancellationToken).ConfigureAwait(false);
        if (InvokeBeforeConfirm && _beforeConfirm is not null) await _beforeConfirm(Lease, cancellationToken).ConfigureAwait(false);
        if (StartFailureAfterHook is not null) throw StartFailureAfterHook;
        return Lease;
    }

    public ValueTask CloseAsync(CancellationToken cancellationToken = default)
    {
        Interlocked.Increment(ref _closeCalls);
        cancellationToken.ThrowIfCancellationRequested();
        _closed.TrySetResult(new L3QuicTermination(L3CloseCodes.ClientShutdown, L3QuicFailureKind.ConnectionClosed, null, "closed"));
        return ValueTask.CompletedTask;
    }

    public ValueTask DisposeAsync()
    {
        Interlocked.Increment(ref _disposeCalls);
        _closed.TrySetResult(new L3QuicTermination(L3CloseCodes.ClientShutdown, L3QuicFailureKind.ConnectionClosed, null, "disposed"));
        return ValueTask.CompletedTask;
    }

    public void Terminate(L3QuicTermination termination) => _closed.TrySetResult(termination);
}

public sealed class L3QuicTunClientTests
{
    private sealed class Harness
    {
        private readonly TaskCompletionSource<FakeSession> _sessionCreated = new(TaskCreationOptions.RunContinuationsAsynchronously);

        public Harness(Action<FakeSession>? configure = null, Func<L3QuicClientOptions>? optionsFactory = null)
        {
            L3QuicClientOptions options = CreateOptions();
            Client = new L3QuicTunClient(
                optionsFactory ?? (() => options),
                (resolved, tun, beforeConfirm) =>
                {
                    var session = new FakeSession(resolved, tun, beforeConfirm);
                    configure?.Invoke(session);
                    Sessions.Add(session);
                    LastOptions = resolved;
                    _sessionCreated.TrySetResult(session);
                    return session;
                });
        }

        public L3QuicTunClient Client { get; }
        public List<FakeSession> Sessions { get; } = [];
        public L3QuicClientOptions? LastOptions { get; private set; }
        public FakeTunDevice? Established { get; private set; }
        public int EstablishCalls { get; private set; }
        public L3LeaseSnapshot? LastLease { get; private set; }
        public Task<FakeSession> SessionCreated => _sessionCreated.Task;

        public ValueTask<IL3TunDevice> Establish(L3LeaseSnapshot lease, CancellationToken cancellationToken)
        {
            cancellationToken.ThrowIfCancellationRequested();
            EstablishCalls++;
            LastLease = lease;
            Established = new FakeTunDevice { Name = "tun-test", Mtu = lease.Mtu };
            return ValueTask.FromResult<IL3TunDevice>(Established);
        }
    }

    private static L3QuicClientOptions CreateOptions()
    {
        using ECDsa key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var request = new CertificateRequest("CN=l3-test-root", key, HashAlgorithmName.SHA256);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, true, 0, true));
        using X509Certificate2 self = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(1));
        X509Certificate2 root = X509CertificateLoader.LoadCertificate(self.Export(X509ContentType.Cert));
        return new L3QuicClientOptions
        {
            RemoteEndPoint = new IPEndPoint(IPAddress.Parse("192.0.2.1"), 4433),
            ServerName = "l3.test",
            TrustRoots = [root],
            BearerToken = new string('A', 43),
            OfferedFamilies = L3AddressFamilies.IPv4,
        };
    }

    [Fact]
    public async Task Start_wraps_real_session_contract_and_binds_tun_from_before_confirm()
    {
        var harness = new Harness();
        var statuses = new List<L3TunClientStatus>();
        harness.Client.StatusChanged += statuses.Add;
        Assert.Equal(L3TunClientState.Ready, harness.Client.Status.State);

        await harness.Client.StartAsync(harness.Establish);

        FakeSession session = Assert.Single(harness.Sessions);
        Assert.Same(harness.LastOptions, session.Options);
        Assert.Equal(1, harness.EstablishCalls);
        Assert.Equal(session.Lease, harness.LastLease);
        var deferred = Assert.IsType<DeferredTunDevice>(session.Tun);
        Assert.True(deferred.IsBound);
        Assert.Equal("tun-test", deferred.Name);
        Assert.Equal(session.Lease.Mtu, deferred.Mtu);
        Assert.Equal(L3TunClientState.Running, harness.Client.Status.State);
        Assert.Equal([L3TunClientState.Connecting, L3TunClientState.Running], statuses.Select(s => s.State));

        harness.Established!.Inbound.Enqueue(new byte[] { 0x45, 2, 3 });
        byte[] buffer = new byte[16];
        int read = await deferred.ReadPacketAsync(buffer);
        Assert.Equal(3, read);
        Assert.Equal(new byte[] { 0x45, 2, 3 }, buffer[..read]);
        await deferred.WritePacketAsync(new byte[] { 9, 8 });
        Assert.Equal(new byte[] { 9, 8 }, Assert.Single(harness.Established.Written));

        await harness.Client.StopAsync();

        Assert.Equal(L3TunClientState.Stopped, harness.Client.Status.State);
        Assert.Equal(1, session.CloseCalls);
        Assert.Equal(1, session.DisposeCalls);
        Assert.Equal(1, harness.Established.DisposeCount);
        await harness.Client.StopAsync();
        Assert.Equal(1, session.CloseCalls);
        Assert.Equal(1, session.DisposeCalls);
        Assert.Equal(1, harness.Established.DisposeCount);
    }

    [Fact]
    public async Task Start_failure_after_tun_bind_disposes_session_and_bound_device()
    {
        var harness = new Harness(configure: session =>
            session.StartFailureAfterHook = new L3QuicException(L3QuicFailureKind.TunnelUnavailable, "Host TUN configuration failed before CONFIRM."));

        L3QuicException error = await Assert.ThrowsAsync<L3QuicException>(async () => await harness.Client.StartAsync(harness.Establish));

        Assert.Contains("before CONFIRM", error.Message, StringComparison.Ordinal);
        FakeSession session = Assert.Single(harness.Sessions);
        Assert.Equal(1, harness.EstablishCalls);
        Assert.Equal(1, session.DisposeCalls);
        Assert.Equal(0, session.CloseCalls);
        Assert.Equal(1, harness.Established!.DisposeCount);
        var deferred = Assert.IsType<DeferredTunDevice>(session.Tun);
        Assert.True(deferred.IsDisposed);
        Assert.Equal(L3TunClientState.Faulted, harness.Client.Status.State);
        Assert.Contains("Host TUN configuration failed", harness.Client.Status.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Callback_failure_is_fail_closed_and_disposes_the_session()
    {
        var harness = new Harness();

        InvalidOperationException error = await Assert.ThrowsAsync<InvalidOperationException>(async () =>
            await harness.Client.StartAsync((_, _) => throw new InvalidOperationException("VPN consent missing.")));

        Assert.Contains("consent missing", error.Message, StringComparison.Ordinal);
        Assert.Equal(0, harness.EstablishCalls);
        FakeSession session = Assert.Single(harness.Sessions);
        Assert.Equal(1, session.DisposeCalls);
        Assert.Equal(0, session.CloseCalls);
        var deferred = Assert.IsType<DeferredTunDevice>(session.Tun);
        Assert.False(deferred.IsBound);
        Assert.True(deferred.IsDisposed);
        Assert.Equal(L3TunClientState.Faulted, harness.Client.Status.State);
        Assert.Contains("consent missing", harness.Client.Status.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Callback_returning_null_fails_closed()
    {
        var harness = new Harness();

        await Assert.ThrowsAsync<InvalidOperationException>(async () =>
            await harness.Client.StartAsync((_, _) => ValueTask.FromResult<IL3TunDevice>(null!)));

        FakeSession session = Assert.Single(harness.Sessions);
        Assert.Equal(1, session.DisposeCalls);
        Assert.Equal(0, session.CloseCalls);
        var deferred = Assert.IsType<DeferredTunDevice>(session.Tun);
        Assert.False(deferred.IsBound);
        Assert.True(deferred.IsDisposed);
        Assert.Equal(L3TunClientState.Faulted, harness.Client.Status.State);
        Assert.Contains("returned no device", harness.Client.Status.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Session_that_skips_before_confirm_is_rejected_without_running()
    {
        var harness = new Harness(configure: session => session.InvokeBeforeConfirm = false);

        await Assert.ThrowsAsync<InvalidOperationException>(async () => await harness.Client.StartAsync(harness.Establish));

        FakeSession session = Assert.Single(harness.Sessions);
        Assert.Equal(1, session.DisposeCalls);
        Assert.Equal(0, harness.EstablishCalls);
        var deferred = Assert.IsType<DeferredTunDevice>(session.Tun);
        Assert.False(deferred.IsBound);
        Assert.True(deferred.IsDisposed);
        Assert.Equal(L3TunClientState.Faulted, harness.Client.Status.State);
        Assert.Contains("without binding a TUN device", harness.Client.Status.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Null_callback_is_rejected_before_options_are_resolved()
    {
        int calls = 0;
        var harness = new Harness(optionsFactory: () =>
        {
            calls++;
            return CreateOptions();
        });

        await Assert.ThrowsAsync<ArgumentNullException>(async () => await harness.Client.StartAsync(null!));
        await Assert.ThrowsAnyAsync<OperationCanceledException>(async () =>
            await harness.Client.StartAsync(harness.Establish, new CancellationToken(canceled: true)));

        Assert.Equal(0, calls);
        Assert.Equal(0, harness.EstablishCalls);
        Assert.Empty(harness.Sessions);
        Assert.Equal(L3TunClientState.Ready, harness.Client.Status.State);
    }

    [Fact]
    public async Task Options_factory_failure_and_null_options_are_reported_without_establishing_tun()
    {
        var throwing = new Harness(optionsFactory: () => throw new InvalidOperationException("shared settings unavailable"));
        await Assert.ThrowsAsync<InvalidOperationException>(async () => await throwing.Client.StartAsync(throwing.Establish));
        Assert.Equal(0, throwing.EstablishCalls);
        Assert.Empty(throwing.Sessions);
        Assert.Equal(L3TunClientState.Faulted, throwing.Client.Status.State);
        Assert.Contains("shared settings unavailable", throwing.Client.Status.Message, StringComparison.Ordinal);

        var missing = new Harness(optionsFactory: () => null!);
        await Assert.ThrowsAsync<InvalidOperationException>(async () => await missing.Client.StartAsync(missing.Establish));
        Assert.Equal(0, missing.EstablishCalls);
        Assert.Empty(missing.Sessions);
        Assert.Equal(L3TunClientState.Faulted, missing.Client.Status.State);
        Assert.Contains("No L3 server connection settings", missing.Client.Status.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void Constructors_reject_null_options_and_factories()
    {
        Assert.Throws<ArgumentNullException>(() => new L3QuicTunClient((L3QuicClientOptions)null!));
        Assert.Throws<ArgumentNullException>(() => new L3QuicTunClient((Func<L3QuicClientOptions>)null!));
    }

    [Fact]
    public async Task Unexpected_session_termination_cleans_up_and_faults()
    {
        var harness = new Harness();
        var faulted = new TaskCompletionSource<L3TunClientStatus>(TaskCreationOptions.RunContinuationsAsynchronously);
        harness.Client.StatusChanged += status =>
        {
            if (status.State == L3TunClientState.Faulted) faulted.TrySetResult(status);
        };
        await harness.Client.StartAsync(harness.Establish);
        FakeSession session = Assert.Single(harness.Sessions);

        session.Terminate(new L3QuicTermination(L3CloseCodes.ServerShutdown, L3QuicFailureKind.ServerShutdown, null, "The server is shutting down."));
        L3TunClientStatus status = await faulted.Task.WaitAsync(TimeSpan.FromSeconds(5));

        Assert.Equal(L3TunClientState.Faulted, status.State);
        Assert.Contains("shutting down", status.Message, StringComparison.Ordinal);
        Assert.Equal(L3TunClientState.Faulted, harness.Client.Status.State);
        Assert.Equal(1, session.DisposeCalls);
        Assert.Equal(0, session.CloseCalls);
        Assert.Equal(1, harness.Established!.DisposeCount);
        await harness.Client.StopAsync();
        Assert.Equal(L3TunClientState.Faulted, harness.Client.Status.State);
    }

    [Fact]
    public async Task Second_start_is_rejected_until_stopped_and_restart_creates_a_fresh_session()
    {
        var harness = new Harness();
        await harness.Client.StartAsync(harness.Establish);

        await Assert.ThrowsAsync<InvalidOperationException>(async () => await harness.Client.StartAsync(harness.Establish));
        Assert.Single(harness.Sessions);

        await harness.Client.StopAsync();
        await harness.Client.StartAsync(harness.Establish);

        Assert.Equal(2, harness.Sessions.Count);
        Assert.Equal(2, harness.EstablishCalls);
        Assert.Equal(L3TunClientState.Running, harness.Client.Status.State);
        Assert.NotSame(harness.Sessions[0].Tun, harness.Sessions[1].Tun);
        Assert.False(((DeferredTunDevice)harness.Sessions[0].Tun).IsBound);
        Assert.True(((DeferredTunDevice)harness.Sessions[1].Tun).IsBound);
    }

    [Fact]
    public async Task Dispose_stops_and_disposes_running_resources_once()
    {
        var harness = new Harness();
        await harness.Client.StartAsync(harness.Establish);

        await harness.Client.DisposeAsync();
        await harness.Client.DisposeAsync();

        FakeSession session = Assert.Single(harness.Sessions);
        Assert.Equal(1, session.CloseCalls);
        Assert.Equal(1, session.DisposeCalls);
        Assert.Equal(1, harness.Established!.DisposeCount);
        Assert.Equal(L3TunClientState.Stopped, harness.Client.Status.State);
        await Assert.ThrowsAsync<ObjectDisposedException>(async () => await harness.Client.StartAsync(harness.Establish));
        await harness.Client.StopAsync();
        Assert.Equal(1, session.CloseCalls);
    }

    [Fact]
    public async Task Canceled_start_stops_without_running_or_leaking_resources()
    {
        var harness = new Harness(configure: session => session.BlockStart = true);
        using var cts = new CancellationTokenSource();

        ValueTask start = harness.Client.StartAsync(harness.Establish, cts.Token);
        FakeSession session = await harness.SessionCreated.WaitAsync(TimeSpan.FromSeconds(5));
        cts.Cancel();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(async () => await start);
        Assert.Equal(L3TunClientState.Stopped, harness.Client.Status.State);
        Assert.Contains("cancelled", harness.Client.Status.Message, StringComparison.Ordinal);
        Assert.Equal(0, harness.EstablishCalls);
        Assert.Equal(1, session.DisposeCalls);
        Assert.Equal(0, session.CloseCalls);
        var deferred = Assert.IsType<DeferredTunDevice>(session.Tun);
        Assert.True(deferred.IsDisposed);
    }
}
