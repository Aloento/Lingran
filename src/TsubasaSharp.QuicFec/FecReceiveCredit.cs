namespace TsubasaSharp.QuicFec;

/// <summary>
/// Per-connection receive-memory ledger shared by all block-FEC receivers (QUIC-FEC/1 and QUIC-UDP-FEC/1) on one connection.
/// Every block allocation (DATA, length, parity, tombstone and metadata buffers) must reserve bytes
/// here before it is allocated and releases them when the block is removed or the receiver is
/// disposed, so the sum of retained block memory across flows cannot exceed the connection window.
/// </summary>
public sealed class FecReceiveCredit
{
    private readonly long _limitBytes;
    private long _usedBytes;

    /// <summary>Creates a ledger with a hard byte limit suitable for one FEC connection.</summary>
    public FecReceiveCredit(long limitBytes)
    {
        if (limitBytes <= 0 || limitBytes > int.MaxValue) throw new ArgumentOutOfRangeException(nameof(limitBytes), "Receive credit limit must be between 1 and Int32.MaxValue bytes.");
        _limitBytes = limitBytes;
    }

    /// <summary>Hard total byte limit for this connection.</summary>
    public long LimitBytes => _limitBytes;

    /// <summary>Bytes currently reserved across all receivers sharing this ledger.</summary>
    public long UsedBytes => Volatile.Read(ref _usedBytes);

    /// <summary>Atomically reserves up to <paramref name="requested"/> bytes; returns 0 when exhausted.</summary>
    public int TryAcquire(int requested)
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

    /// <summary>Releases bytes previously reserved by <see cref="TryAcquire"/>.</summary>
    public void Release(int bytes)
    {
        if (bytes < 0) throw new ArgumentOutOfRangeException(nameof(bytes));
        if (bytes == 0) return;
        long remaining = Interlocked.Add(ref _usedBytes, -bytes);
        if (remaining < 0) throw new InvalidOperationException("QUIC-FEC receive credit was released more than it was reserved.");
    }
}
