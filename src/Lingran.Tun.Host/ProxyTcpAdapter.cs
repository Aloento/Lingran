using System.Net;
using System.Net.Sockets;
using Lingran.Entry;
using Lingran.TcpStack;

namespace Lingran.Tun.Host;

/// <summary>Counters for the TCP proxy adapter. Every value is cumulative since construction.</summary>
public sealed record ProxyTcpAdapterSnapshot
{
    public long FlowsOpened { get; init; }
    public long FlowOpenFailures { get; init; }
    public long BlockedDestinations { get; init; }
    public long FlowsDisposed { get; init; }
    public long DisposeFailures { get; init; }
}

/// <summary>
/// TCP connection handler for VpnHoodTcpTerminator. Every accepted flow is checked against the capture gate
/// and handed to the injected opener; the returned IEntryTcpFlow is exposed as a duplex Stream. Policy,
/// routing and direct fallback remain the opener's responsibility.
/// </summary>
internal sealed class ProxyTcpConnectionHandler : ITcpConnectionHandler
{
    private readonly Func<IPEndPoint, IPEndPoint, CancellationToken, ValueTask<IEntryTcpFlow>> _opener;
    private readonly TunDestinationGate _gate;
    private readonly TimeSpan _openTimeout;
    private long _flowsOpened;
    private long _flowOpenFailures;
    private long _blockedDestinations;
    private long _flowsDisposed;
    private long _disposeFailures;

    public ProxyTcpConnectionHandler(
        Func<IPEndPoint, IPEndPoint, CancellationToken, ValueTask<IEntryTcpFlow>> opener,
        TunDestinationGate gate,
        TimeSpan openTimeout)
    {
        ArgumentNullException.ThrowIfNull(opener);
        ArgumentNullException.ThrowIfNull(gate);
        if (openTimeout <= TimeSpan.Zero) throw new ArgumentOutOfRangeException(nameof(openTimeout));
        _opener = opener;
        _gate = gate;
        _openTimeout = openTimeout;
    }

    public async ValueTask<Stream> HandleAsync(TcpFlowContext context, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(context);
        IPEndPoint source = context.Source;
        IPEndPoint destination = context.Destination;
        if (source.AddressFamily != destination.AddressFamily
            || source.AddressFamily is not (AddressFamily.InterNetwork or AddressFamily.InterNetworkV6))
        {
            Interlocked.Increment(ref _flowOpenFailures);
            throw new EntryFlowDispatchException(EntryFlowFailure.InvalidTarget, "The TUN TCP endpoints must use the same IPv4 or IPv6 family.");
        }
        if (!_gate.Allows(destination.Address))
        {
            Interlocked.Increment(ref _blockedDestinations);
            throw new EntryFlowDispatchException(EntryFlowFailure.Denied, "The TCP destination is outside the TUN capture scope.");
        }
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeout.CancelAfter(_openTimeout);
        IEntryTcpFlow? flow = null;
        try
        {
            flow = await _opener(source, destination, timeout.Token).ConfigureAwait(false)
                ?? throw new InvalidOperationException("The TCP flow opener returned null.");
            Interlocked.Increment(ref _flowsOpened);
            IEntryTcpFlow acquired = flow;
            flow = null;
            return new EntryTcpFlowStream(acquired, OnFlowDisposed);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception)
        {
            Interlocked.Increment(ref _flowOpenFailures);
            throw;
        }
        finally
        {
            if (flow is not null)
            {
                try { await flow.DisposeAsync().ConfigureAwait(false); } catch (Exception) { Interlocked.Increment(ref _disposeFailures); }
            }
        }
    }

    public ProxyTcpAdapterSnapshot GetSnapshot() => new()
    {
        FlowsOpened = Interlocked.Read(ref _flowsOpened),
        FlowOpenFailures = Interlocked.Read(ref _flowOpenFailures),
        BlockedDestinations = Interlocked.Read(ref _blockedDestinations),
        FlowsDisposed = Interlocked.Read(ref _flowsDisposed),
        DisposeFailures = Interlocked.Read(ref _disposeFailures),
    };

    private void OnFlowDisposed(bool succeeded)
    {
        if (succeeded) Interlocked.Increment(ref _flowsDisposed);
        else Interlocked.Increment(ref _disposeFailures);
    }

    private sealed class EntryTcpFlowStream : Stream, IHalfCloseableStream
    {
        private readonly IEntryTcpFlow _flow;
        private readonly Action<bool> _onDisposed;
        private int _disposed;

        public EntryTcpFlowStream(IEntryTcpFlow flow, Action<bool> onDisposed)
        {
            _flow = flow;
            _onDisposed = onDisposed;
        }

        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => true;
        public override long Length => throw new NotSupportedException();
        public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }

        public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Flush() { }
        public override Task FlushAsync(CancellationToken cancellationToken) => Task.CompletedTask;

        public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default) =>
            _flow.ReadAsync(buffer, cancellationToken);

        public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default) =>
            _flow.WriteAsync(buffer, cancellationToken);

        public ValueTask CompleteWritingAsync(CancellationToken cancellationToken = default) =>
            _flow.CompleteWritesAsync(cancellationToken);

        public override async ValueTask DisposeAsync()
        {
            if (Interlocked.Exchange(ref _disposed, 1) != 0)
                return;
            GC.SuppressFinalize(this);
            bool succeeded = true;
            try
            {
                await _flow.DisposeAsync().ConfigureAwait(false);
            }
            catch (Exception)
            {
                succeeded = false;
                throw;
            }
            finally
            {
                _onDisposed(succeeded);
            }
        }

        protected override void Dispose(bool disposing)
        {
            if (disposing && Interlocked.Exchange(ref _disposed, 1) == 0)
            {
                bool succeeded = true;
                try { _flow.DisposeAsync().AsTask().GetAwaiter().GetResult(); }
                catch (Exception) { succeeded = false; }
                finally { _onDisposed(succeeded); }
            }
            base.Dispose(disposing);
        }
    }
}
