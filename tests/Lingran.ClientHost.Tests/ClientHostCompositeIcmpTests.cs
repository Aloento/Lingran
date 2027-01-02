using System.Net;
using Lingran.Entry;
using Lingran.Exit;

namespace Lingran.ClientHost.Tests;

public sealed class ClientHostCompositeIcmpTests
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
    public async Task Switching_to_a_carrier_without_icmp_closes_open_flows_and_refuses_new_ones()
    {
        var primary = new FakeIcmpExit("edge-a", ClientCarrierKind.StreamCore, icmpEnabled: true);
        var fallback = new FakeIcmpExit("edge-a", ClientCarrierKind.TlsTcp, icmpEnabled: false);
        await using var composite = ClientHostCompositeExit.FromInstances(primary, fallback, FastOptions());
        await composite.StartAsync();
        Assert.True(composite.IsIcmpEnabled);

        var request = new IcmpExitRequest(IPAddress.Parse("192.0.2.10"));
        IEntryIcmpFlow flow = await composite.OpenIcmpExitAsync(request);
        FakeIcmpFlow opened = Assert.IsType<FakeIcmpFlow>(primary.LastFlow);
        Assert.Equal("icmp-echo"u8.ToArray(), (await opened.EchoAsync("icmp-echo"u8.ToArray()))!.Value.ToArray());
        Assert.False(opened.IsDisposed);

        primary.State = ClientRuntimeState.Unavailable;
        await WaitUntilAsync(() => composite.CarrierKind == ClientCarrierKind.TlsTcp
            && composite.State == ClientRuntimeState.Connected && opened.IsDisposed);
        Assert.True(opened.IsDisposed);
        Assert.False(composite.IsIcmpEnabled);
        Assert.Equal(0, fallback.IcmpOpenCalls);

        EntryFlowDispatchException rejected = await Assert.ThrowsAsync<EntryFlowDispatchException>(
            async () => await composite.OpenIcmpExitAsync(request));
        Assert.Equal(EntryFlowFailure.Unavailable, rejected.Failure);
        Assert.Equal(0, fallback.IcmpOpenCalls);
    }

    private sealed class FakeIcmpExit : IClientHostDirectTcpExit, IClientHostDirectIcmpExit
    {
        private int _state = (int)ClientRuntimeState.Idle;
        private int _icmpOpenCalls;

        public FakeIcmpExit(string nodeId, ClientCarrierKind carrierKind, bool icmpEnabled)
        {
            NodeId = nodeId;
            CarrierKind = carrierKind;
            IcmpEnabled = icmpEnabled;
        }

        public string NodeId { get; }
        public ClientCarrierKind CarrierKind { get; }
        public bool IcmpEnabled { get; }
        public bool IsIcmpEnabled => IcmpEnabled && State == ClientRuntimeState.Connected;
        public IPEndPoint? ConnectedRemoteEndPoint => new(IPAddress.Parse("198.51.100.10"), 4433);
        public int IcmpOpenCalls => Volatile.Read(ref _icmpOpenCalls);
        public FakeIcmpFlow? LastFlow { get; private set; }

        public ClientRuntimeState State
        {
            get => (ClientRuntimeState)Volatile.Read(ref _state);
            set => Volatile.Write(ref _state, (int)value);
        }

        public ValueTask StartAsync(CancellationToken cancellationToken = default)
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (State == ClientRuntimeState.Idle) State = ClientRuntimeState.Connected;
            return ValueTask.CompletedTask;
        }

        public ValueTask<IEntryTcpFlow> OpenTcpExitAsync(TcpExitRequest request, CancellationToken cancellationToken = default) =>
            throw new EntryFlowDispatchException(EntryFlowFailure.Unavailable, "This fake carrier carries no TCP flows.");

        public ValueTask<IEntryIcmpFlow> OpenIcmpExitAsync(IcmpExitRequest request, CancellationToken cancellationToken = default)
        {
            cancellationToken.ThrowIfCancellationRequested();
            Interlocked.Increment(ref _icmpOpenCalls);
            if (!IcmpEnabled || State != ClientRuntimeState.Connected)
                throw new EntryFlowDispatchException(EntryFlowFailure.Unavailable, "ICMP is not available on this fake carrier.");
            var flow = new FakeIcmpFlow();
            LastFlow = flow;
            return ValueTask.FromResult<IEntryIcmpFlow>(flow);
        }

        public ValueTask CloseAsync() { State = ClientRuntimeState.Closed; return ValueTask.CompletedTask; }
        public ValueTask DisposeAsync() => ValueTask.CompletedTask;
    }

    private sealed class FakeIcmpFlow : IEntryIcmpFlow
    {
        private int _disposed;
        public bool IsDisposed => Volatile.Read(ref _disposed) != 0;

        public ValueTask<ReadOnlyMemory<byte>?> EchoAsync(ReadOnlyMemory<byte> payload, CancellationToken cancellationToken = default)
        {
            ObjectDisposedException.ThrowIf(IsDisposed, this);
            cancellationToken.ThrowIfCancellationRequested();
            return ValueTask.FromResult<ReadOnlyMemory<byte>?>(payload.ToArray());
        }

        public ValueTask DisposeAsync()
        {
            Interlocked.Exchange(ref _disposed, 1);
            return ValueTask.CompletedTask;
        }
    }
}
