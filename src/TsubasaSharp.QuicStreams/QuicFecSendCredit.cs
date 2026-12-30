namespace TsubasaSharp.QuicStreams;

/// <summary>
/// Per-connection application send budget shared by all QUIC-FEC/1 flows on one connection.
/// Flow kernels enforce the per-flow window; this ledger enforces the smaller aggregate
/// connection window. Bytes are acquired before being handed to a flow sender and released
/// when a peer REPORT acknowledges in-order delivery, or when the flow fails or completes.
/// </summary>
internal sealed class QuicFecSendCredit
{
    private readonly long _limitBytes;
    private long _usedBytes;

    internal QuicFecSendCredit(long limitBytes)
    {
        if (limitBytes <= 0) throw new ArgumentOutOfRangeException(nameof(limitBytes));
        _limitBytes = limitBytes;
    }

    internal long LimitBytes => _limitBytes;

    internal long UsedBytes => Volatile.Read(ref _usedBytes);

    /// <summary>Atomically reserves up to <paramref name="requested"/> bytes; returns 0 when exhausted.</summary>
    internal int TryAcquire(int requested)
    {
        if (requested <= 0) return 0;
        while (true)
        {
            long used = Volatile.Read(ref _usedBytes);
            long available = _limitBytes - used;
            if (available <= 0) return 0;
            int granted = (int)Math.Min(requested, available);
            if (Interlocked.CompareExchange(ref _usedBytes, used + granted, used) == used) return granted;
        }
    }

    internal void Release(int bytes)
    {
        if (bytes < 0) throw new ArgumentOutOfRangeException(nameof(bytes));
        if (bytes == 0) return;
        long remaining = Interlocked.Add(ref _usedBytes, -bytes);
        if (remaining < 0) throw new InvalidOperationException("QUIC-FEC connection send credit was released more than it was acquired.");
    }
}