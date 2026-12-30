namespace TsubasaSharp.L3;

/// <summary>
/// Optional platform hook invoked after a session's packet pumps and TUN writes stopped and before its lease
/// address may be released. Returning false (or throwing/timing out) keeps the lease QUARANTINED.
/// </summary>
public interface IL3LeaseCleaner
{
    ValueTask<bool> ClearLeaseAsync(L3LeaseSnapshot lease, CancellationToken cancellationToken = default);
}
