using System.Net;
using TsubasaSharp.L3;
using TsubasaSharp.L3.Quic;
using TsubasaSharp.Mobile.Core.L3;
using Xunit;

namespace TsubasaSharp.Mobile.Core.Tests;

public sealed class L3QuicTunClientCancellationTests
{
    private static readonly TimeSpan Timeout = TimeSpan.FromSeconds(5);

    private static L3QuicClientOptions Options() => new()
    {
        RemoteEndPoint = new IPEndPoint(IPAddress.Parse("192.0.2.1"), 4433),
        ServerName = "l3.test",
        BearerToken = new string('A', 43),
        OfferedFamilies = L3AddressFamilies.IPv4,
        TrustRoots = [],
    };

    private sealed class PendingSession : IL3TunSession
    {
        private readonly TaskCompletionSource<L3LeaseSnapshot> _startEntered = new(TaskCreationOptions.RunContinuationsAsynchronously);
        private readonly TaskCompletionSource<L3QuicTermination> _closed = new(TaskCreationOptions.RunContinuationsAsynchronously);
        private int _disposeCalls;

        public Task StartEntered => _startEntered.Task;
        public int DisposeCalls => Volatile.Read(ref _disposeCalls);
        public Task<L3QuicTermination> Closed => _closed.Task;

        public async Task<L3LeaseSnapshot> StartAsync(CancellationToken cancellationToken = default)
        {
            _startEntered.TrySetResult(MobileTestData.Lease());
            await Task.Delay(System.Threading.Timeout.InfiniteTimeSpan, cancellationToken).ConfigureAwait(false);
            return MobileTestData.Lease();
        }

        public ValueTask CloseAsync(CancellationToken cancellationToken = default) => ValueTask.CompletedTask;

        public ValueTask DisposeAsync()
        {
            Interlocked.Increment(ref _disposeCalls);
            _closed.TrySetResult(new L3QuicTermination(L3CloseCodes.ClientShutdown, L3QuicFailureKind.ConnectionClosed, null, "disposed"));
            return ValueTask.CompletedTask;
        }
    }

    private sealed class LateBindingSession : IL3TunSession
    {
        private readonly Func<L3LeaseSnapshot, CancellationToken, ValueTask> _beforeConfirm;
        private readonly TaskCompletionSource _startEntered = new(TaskCreationOptions.RunContinuationsAsynchronously);
        private readonly TaskCompletionSource _release = new(TaskCreationOptions.RunContinuationsAsynchronously);
        private readonly TaskCompletionSource<L3QuicTermination> _closed = new(TaskCreationOptions.RunContinuationsAsynchronously);
        private int _disposeCalls;

        public LateBindingSession(Func<L3LeaseSnapshot, CancellationToken, ValueTask> beforeConfirm) => _beforeConfirm = beforeConfirm;

        public Task StartEntered => _startEntered.Task;
        public int DisposeCalls => Volatile.Read(ref _disposeCalls);
        public Task<L3QuicTermination> Closed => _closed.Task;

        public void Release() => _release.TrySetResult();

        public async Task<L3LeaseSnapshot> StartAsync(CancellationToken cancellationToken = default)
        {
            _startEntered.TrySetResult();
            await _release.Task.ConfigureAwait(false);
            L3LeaseSnapshot lease = MobileTestData.Lease();
            await _beforeConfirm(lease, CancellationToken.None).ConfigureAwait(false);
            return lease;
        }

        public ValueTask CloseAsync(CancellationToken cancellationToken = default) => ValueTask.CompletedTask;

        public ValueTask DisposeAsync()
        {
            Interlocked.Increment(ref _disposeCalls);
            _closed.TrySetResult(new L3QuicTermination(L3CloseCodes.ClientShutdown, L3QuicFailureKind.ConnectionClosed, null, "disposed"));
            return ValueTask.CompletedTask;
        }
    }

    [Fact]
    public async Task StopAsync_cancels_in_flight_start_without_caller_cancellation()
    {
        var session = new PendingSession();
        var client = new L3QuicTunClient(Options, (_, _, _) => session);
        int establishCalls = 0;
        Task start = client.StartAsync((lease, cancellationToken) =>
        {
            establishCalls++;
            return ValueTask.FromResult<IL3TunDevice>(new FakeTunDevice());
        }).AsTask();
        await session.StartEntered.WaitAsync(Timeout);

        Task stop = client.StopAsync().AsTask();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(async () => await start.WaitAsync(Timeout));
        await stop.WaitAsync(Timeout);

        Assert.Equal(0, establishCalls);
        Assert.Equal(1, session.DisposeCalls);
        Assert.Equal(L3TunClientState.Stopped, client.Status.State);
        Assert.Equal("Tunnel start was cancelled.", client.Status.Message);
    }

    [Fact]
    public async Task StopAsync_during_late_start_success_cleans_up_session_and_device_and_reports_stopped()
    {
        LateBindingSession? session = null;
        var client = new L3QuicTunClient(Options, (_, _, beforeConfirm) => session = new LateBindingSession(beforeConfirm!));
        int establishCalls = 0;
        FakeTunDevice? device = null;
        Task start = client.StartAsync((lease, cancellationToken) =>
        {
            establishCalls++;
            device = new FakeTunDevice { Name = "tun0", Mtu = lease.Mtu };
            return ValueTask.FromResult<IL3TunDevice>(device);
        }).AsTask();
        await session!.StartEntered.WaitAsync(Timeout);

        Task stop = client.StopAsync().AsTask();
        session.Release();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(async () => await start.WaitAsync(Timeout));
        await stop.WaitAsync(Timeout);

        Assert.Equal(1, establishCalls);
        Assert.NotNull(device);
        Assert.Equal(1, device!.DisposeCount);
        Assert.Equal(1, session.DisposeCalls);
        Assert.Equal(L3TunClientState.Stopped, client.Status.State);
        Assert.Equal("Tunnel start was cancelled.", client.Status.Message);
    }

    [Fact]
    public async Task DisposeAsync_cancels_in_flight_start_before_waiting_for_gate()
    {
        var session = new PendingSession();
        var client = new L3QuicTunClient(Options, (_, _, _) => session);
        Task start = client.StartAsync((lease, cancellationToken) =>
            ValueTask.FromException<IL3TunDevice>(new InvalidOperationException("not reached"))).AsTask();
        await session.StartEntered.WaitAsync(Timeout);

        Task dispose = client.DisposeAsync().AsTask();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(async () => await start.WaitAsync(Timeout));
        await dispose.WaitAsync(Timeout);

        Assert.Equal(1, session.DisposeCalls);
        Assert.Equal(L3TunClientState.Stopped, client.Status.State);
        Assert.Equal("Tunnel client disposed.", client.Status.Message);
    }
}