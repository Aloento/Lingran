using Lingran.Entry;

namespace Lingran.ClientHost;

/// <summary>Point-in-time, process-lifetime traffic counters for one configured node.</summary>
public sealed record ClientHostNodeTraffic(
    string NodeId,
    long UploadedBytes,
    long DownloadedBytes,
    int ActiveFlows,
    long TotalConnections);

/// <summary>
/// Point-in-time traffic counters for the local client host. UploadedBytes counts TCP payload bytes
/// written to exits (client to exit); DownloadedBytes counts TCP payload bytes read from exits
/// (exit to client). ActiveFlows counts flows returned by the host that have not been disposed;
/// TotalConnections counts flows opened since the host was created.
/// </summary>
public sealed record ClientHostTrafficSnapshot(
    long UploadedBytes,
    long DownloadedBytes,
    int ActiveFlows,
    long TotalConnections,
    IReadOnlyList<ClientHostNodeTraffic> Nodes);

/// <summary>Read-only access to live traffic counters, implemented by <see cref="ClientHost"/>.</summary>
public interface IClientHostTrafficSource
{
    /// <summary>Captures a consistent snapshot of the current traffic counters.</summary>
    ClientHostTrafficSnapshot CaptureTraffic();
}

/// <summary>
/// Thread-safe traffic accounting shared by the local host's TCP flow wrappers. UDP and future
/// forwarding paths can attribute their own flows and bytes through the same collector.
/// </summary>
internal sealed class ClientHostTrafficCounter
{
    private sealed class NodeCounters
    {
        public long UploadedBytes;
        public long DownloadedBytes;
        public long TotalConnections;
    }

    private readonly string[] _nodeIds;
    private readonly Dictionary<string, int> _nodeIndexById;
    private readonly NodeCounters[] _nodes;
    private readonly object _lifecycle = new();
    private readonly Dictionary<long, int> _activeFlows = new();
    private long _nextFlowId;

    public ClientHostTrafficCounter(IReadOnlyList<string> nodeIds)
    {
        _nodeIds = nodeIds.ToArray();
        _nodeIndexById = new Dictionary<string, int>(_nodeIds.Length, StringComparer.Ordinal);
        _nodes = new NodeCounters[_nodeIds.Length];
        for (int index = 0; index < _nodeIds.Length; index++)
        {
            _nodeIndexById.Add(_nodeIds[index], index);
            _nodes[index] = new NodeCounters();
        }
    }

    public IEntryTcpFlow WrapFlow(IEntryTcpFlow flow, string nodeId)
    {
        if (!_nodeIndexById.TryGetValue(nodeId, out int nodeIndex))
            return flow;
        return new ClientHostTrafficCountingFlow(flow, this, nodeIndex);
    }

    private long FlowStarted(int nodeIndex)
    {
        lock (_lifecycle)
        {
            long flowId = ++_nextFlowId;
            _activeFlows.Add(flowId, nodeIndex);
            _nodes[nodeIndex].TotalConnections++;
            return flowId;
        }
    }

    public void FlowDisposed(long flowId)
    {
        lock (_lifecycle)
            _activeFlows.Remove(flowId);
    }

    public void AddUploadedBytes(int nodeIndex, int byteCount)
    {
        if (byteCount > 0)
            Interlocked.Add(ref _nodes[nodeIndex].UploadedBytes, byteCount);
    }

    public void AddDownloadedBytes(int nodeIndex, int byteCount)
    {
        if (byteCount > 0)
            Interlocked.Add(ref _nodes[nodeIndex].DownloadedBytes, byteCount);
    }

    public ClientHostTrafficSnapshot Capture()
    {
        lock (_lifecycle)
        {
            var activeByNode = new int[_nodes.Length];
            foreach (int nodeIndex in _activeFlows.Values)
                activeByNode[nodeIndex]++;

            var nodes = new ClientHostNodeTraffic[_nodes.Length];
            long uploadedBytes = 0;
            long downloadedBytes = 0;
            long totalConnections = 0;
            int activeFlows = 0;
            for (int index = 0; index < _nodes.Length; index++)
            {
                long uploaded = Interlocked.Read(ref _nodes[index].UploadedBytes);
                long downloaded = Interlocked.Read(ref _nodes[index].DownloadedBytes);
                long total = _nodes[index].TotalConnections;
                int active = activeByNode[index];
                nodes[index] = new ClientHostNodeTraffic(_nodeIds[index], uploaded, downloaded, active, total);
                uploadedBytes += uploaded;
                downloadedBytes += downloaded;
                totalConnections += total;
                activeFlows += active;
            }
            return new ClientHostTrafficSnapshot(uploadedBytes, downloadedBytes, activeFlows, totalConnections, nodes);
        }
    }

    private sealed class ClientHostTrafficCountingFlow : IEntryTcpFlow
    {
        private readonly IEntryTcpFlow _inner;
        private readonly ClientHostTrafficCounter _counter;
        private readonly int _nodeIndex;
        private readonly long _flowId;
        private int _disposed;

        public ClientHostTrafficCountingFlow(IEntryTcpFlow inner, ClientHostTrafficCounter counter, int nodeIndex)
        {
            _inner = inner;
            _counter = counter;
            _nodeIndex = nodeIndex;
            _flowId = counter.FlowStarted(nodeIndex);
        }

        public async ValueTask<int> ReadAsync(Memory<byte> destination, CancellationToken cancellationToken = default)
        {
            int read = await _inner.ReadAsync(destination, cancellationToken).ConfigureAwait(false);
            if (read > 0)
                _counter.AddDownloadedBytes(_nodeIndex, read);
            return read;
        }

        public async ValueTask WriteAsync(ReadOnlyMemory<byte> source, CancellationToken cancellationToken = default)
        {
            await _inner.WriteAsync(source, cancellationToken).ConfigureAwait(false);
            if (source.Length > 0)
                _counter.AddUploadedBytes(_nodeIndex, source.Length);
        }

        public ValueTask CompleteWritesAsync(CancellationToken cancellationToken = default) =>
            _inner.CompleteWritesAsync(cancellationToken);

        public async ValueTask DisposeAsync()
        {
            if (Interlocked.Exchange(ref _disposed, 1) != 0)
                return;
            try
            {
                await _inner.DisposeAsync().ConfigureAwait(false);
            }
            finally
            {
                _counter.FlowDisposed(_flowId);
            }
        }
    }
}
