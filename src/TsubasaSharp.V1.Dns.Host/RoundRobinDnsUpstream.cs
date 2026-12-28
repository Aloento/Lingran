namespace TsubasaSharp.V1.Dns.Host;

/// <summary>Chooses exactly one upstream per query. The choice rotates; failures are never retried on a sibling.</summary>
internal sealed class RoundRobinDnsUpstream : IDnsUpstream
{
    private readonly IDnsUpstream[] _upstreams;
    private int _nextSlot = -1;

    public RoundRobinDnsUpstream(IReadOnlyList<IDnsUpstream> upstreams)
    {
        ArgumentNullException.ThrowIfNull(upstreams);
        if (upstreams.Count == 0)
        {
            throw new ArgumentException("At least one upstream is required.", nameof(upstreams));
        }

        _upstreams = upstreams.ToArray();
        if (_upstreams.Any(static upstream => upstream is null))
        {
            throw new ArgumentException("Upstreams cannot contain null entries.", nameof(upstreams));
        }
    }

    public ValueTask<DnsMessage> QueryAsync(DnsMessage query, CancellationToken cancellationToken = default)
    {
        // The first query goes to slot 0. Interlocked increment before modulo gives each caller one slot.
        uint slot = unchecked((uint)Interlocked.Increment(ref _nextSlot));
        int index = (int)(slot % (uint)_upstreams.Length);
        return _upstreams[index].QueryAsync(query, cancellationToken);
    }
}
