namespace TsubasaSharp.V1.Policy.Entry;

/// <summary>
/// Fixed-size snapshot of the gate counters. Storage is constant; increments saturate at <see cref="long.MaxValue"/>
/// instead of overflowing and no per-domain or per-rule state grows.
/// </summary>
public readonly record struct EntryPolicyCounterSnapshot(
    long Evaluations,
    long Route,
    long Block,
    long Reject,
    long DirectUnsupported,
    long DnsUnsupported,
    long FailClosed,
    long InvalidTarget,
    long DownstreamDispatches);

internal sealed class EntryPolicyCounterStore
{
    private long _evaluations;
    private long _route;
    private long _block;
    private long _reject;
    private long _directUnsupported;
    private long _dnsUnsupported;
    private long _failClosed;
    private long _invalidTarget;
    private long _downstreamDispatches;

    public EntryPolicyCounterSnapshot Snapshot() => new(
        Volatile.Read(ref _evaluations),
        Volatile.Read(ref _route),
        Volatile.Read(ref _block),
        Volatile.Read(ref _reject),
        Volatile.Read(ref _directUnsupported),
        Volatile.Read(ref _dnsUnsupported),
        Volatile.Read(ref _failClosed),
        Volatile.Read(ref _invalidTarget),
        Volatile.Read(ref _downstreamDispatches));

    public void RecordEvaluation(EntryPolicyDisposition disposition)
    {
        Increment(ref _evaluations);
        switch (disposition)
        {
            case EntryPolicyDisposition.Route:
                Increment(ref _route);
                break;
            case EntryPolicyDisposition.Block:
                Increment(ref _block);
                break;
            case EntryPolicyDisposition.Reject:
                Increment(ref _reject);
                break;
            case EntryPolicyDisposition.DirectUnsupported:
                Increment(ref _directUnsupported);
                break;
            case EntryPolicyDisposition.DnsUnsupported:
                Increment(ref _dnsUnsupported);
                break;
            case EntryPolicyDisposition.FailClosed:
                Increment(ref _failClosed);
                break;
            case EntryPolicyDisposition.InvalidTarget:
                Increment(ref _invalidTarget);
                break;
            default:
                Increment(ref _failClosed);
                break;
        }
    }

    public void RecordDownstreamDispatch() => Increment(ref _downstreamDispatches);

    private static void Increment(ref long location)
    {
        long current = Volatile.Read(ref location);
        while (current != long.MaxValue)
        {
            long observed = Interlocked.CompareExchange(ref location, current + 1, current);
            if (observed == current)
            {
                return;
            }

            current = observed;
        }
    }
}