using System.Net;
using Lingran.Entry;
using Lingran.Exit;

namespace Lingran.ClientHost.Tests;

public sealed class ClientHostCompositeUdpTests
{
    private static ClientHostCompositeExitOptions FastOptions() => new()
    {
        MaintenanceInterval = TimeSpan.FromMilliseconds(10),
        InitialProbeDelay = TimeSpan.FromMilliseconds(300),
        ProbeBackoffMultiplier = 1.0,
        MaxProbeDelay = TimeSpan.FromMilliseconds(600),
        AttemptTimeout = TimeSpan.FromSeconds(2),
        InitialCarrierKindHint = ClientCarrierKind.StreamCore,
    };

    private static async Task WaitUntilAsync(Func<bool> condition)
    {
        DateTime deadline = DateTime.UtcNow.AddSeconds(6);
        while (!condition())
        {
            if (DateTime.UtcNow >= deadline) Assert.Fail("Timed out waiting for composite carrier switch.");
            await Task.Delay(10);
        }
    }

    [Fact]
    public async Task Switching_to_a_carrier_without_native_udp_closes_open_associations_and_fails_closed()
    {
        var primary = new FakeUdpExit("edge-a", ClientCarrierKind.StreamCore, udpEnabled: true);
        var fallback = new FakeUdpExit("edge-a", ClientCarrierKind.TlsTcp, udpEnabled: false);
        await using var composite = ClientHostCompositeExit.FromInstances(primary, fallback, FastOptions());
        await composite.StartAsync();
        Assert.Equal(ClientRuntimeState.Connected, composite.State);
        Assert.True(composite.IsUdpEnabled);

        var request = new UdpExitRequest(IPAddress.Parse("192.0.2.10"), 5353);
        IEntryUdpFlow flow = await composite.OpenUdpExitAsync(request);
        Assert.NotNull(flow);
        FakeUdpFlow opened = Assert.IsType<FakeUdpFlow>(primary.LastFlow);
        Assert.False(opened.IsDisposed);

        primary.State = ClientRuntimeState.Unavailable;
        await WaitUntilAsync(() => composite.CarrierKind == ClientCarrierKind.TlsTcp
            && composite.State == ClientRuntimeState.Connected);
        Assert.True(opened.IsDisposed);
        Assert.False(composite.IsUdpEnabled);
        Assert.Equal(0, fallback.UdpOpenCalls);
        Assert.Equal(1, fallback.StartCalls);

        EntryFlowDispatchException rejected = await Assert.ThrowsAsync<EntryFlowDispatchException>(
            async () => await composite.OpenUdpExitAsync(request));
        Assert.Equal(EntryFlowFailure.Unavailable, rejected.Failure);
        Assert.Equal(0, fallback.UdpOpenCalls);
    }

    private sealed class FakeUdpExit : IClientHostDirectTcpExit, IClientHostDirectUdpExit
    {
        private int _state = (int)ClientRuntimeState.Idle;
        private int _udpOpenCalls;
        private int _startCalls;

        public FakeUdpExit(string nodeId, ClientCarrierKind carrierKind, bool udpEnabled)
        {
            NodeId = nodeId;
            CarrierKind = carrierKind;
            UdpEnabled = udpEnabled;
        }

        public string NodeId { get; }
        public ClientCarrierKind CarrierKind { get; }
        public bool UdpEnabled { get; }
        public bool IsUdpEnabled => UdpEnabled && State == ClientRuntimeState.Connected;
        public IPEndPoint? ConnectedRemoteEndPoint => new(IPAddress.Parse("198.51.100.10"), 4433);
        public int StartCalls => Volatile.Read(ref _startCalls);
        public int UdpOpenCalls => Volatile.Read(ref _udpOpenCalls);
        public FakeUdpFlow? LastFlow { get; private set; }

        public ClientRuntimeState State
        {
            get => (ClientRuntimeState)Volatile.Read(ref _state);
            set => Volatile.Write(ref _state, (int)value);
        }

        public ValueTask StartAsync(CancellationToken cancellationToken = default)
        {
            cancellationToken.ThrowIfCancellationRequested();
            Interlocked.Increment(ref _startCalls);
            if (State == ClientRuntimeState.Idle)
                State = ClientRuntimeState.Connected;
            return ValueTask.CompletedTask;
        }

        public ValueTask<IEntryTcpFlow> OpenTcpExitAsync(TcpExitRequest request, CancellationToken cancellationToken = default) =>
            throw new EntryFlowDispatchException(EntryFlowFailure.Unavailable, "This fake carrier carries no TCP flows.");

        public ValueTask<IEntryUdpFlow> OpenUdpExitAsync(UdpExitRequest request, CancellationToken cancellationToken = default)
        {
            cancellationToken.ThrowIfCancellationRequested();
            Interlocked.Increment(ref _udpOpenCalls);
            if (!UdpEnabled || State != ClientRuntimeState.Connected)
                throw new EntryFlowDispatchException(EntryFlowFailure.Unavailable, "Native UDP is not available on this fake carrier.");
            var flow = new FakeUdpFlow();
            LastFlow = flow;
            return ValueTask.FromResult<IEntryUdpFlow>(flow);
        }

        public ValueTask CloseAsync()
        {
            State = ClientRuntimeState.Closed;
            return ValueTask.CompletedTask;
        }

        public ValueTask DisposeAsync() => ValueTask.CompletedTask;
    }

    private sealed class FakeUdpFlow : IEntryUdpFlow
    {
        private readonly TaskCompletionSource _closed = new(TaskCreationOptions.RunContinuationsAsynchronously);
        private int _disposed;

        public bool IsDisposed => Volatile.Read(ref _disposed) != 0;

        public ValueTask SendAsync(ReadOnlyMemory<byte> payload, CancellationToken cancellationToken = default)
        {
            ObjectDisposedException.ThrowIf(IsDisposed, this);
            return ValueTask.CompletedTask;
        }

        public async ValueTask<EntryDatagram?> ReceiveAsync(CancellationToken cancellationToken = default)
        {
            await _closed.Task.WaitAsync(cancellationToken).ConfigureAwait(false);
            return null;
        }

        public ValueTask DisposeAsync()
        {
            if (Interlocked.Exchange(ref _disposed, 1) == 0)
                _closed.TrySetResult();
            return ValueTask.CompletedTask;
        }
    }
}
