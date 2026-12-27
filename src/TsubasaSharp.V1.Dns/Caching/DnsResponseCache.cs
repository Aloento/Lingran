namespace TsubasaSharp.V1.Dns;

/// <summary>Limits for one pool-local positive/negative response cache.</summary>
public sealed class DnsResponseCacheOptions
{
    /// <summary>Maximum number of cached responses (default 1024).</summary>
    public int MaxEntries { get; init; } = 1024;

    /// <summary>Approximate maximum memory budget in bytes (default 4 MiB).</summary>
    public long MaxBytes { get; init; } = 4 * 1024 * 1024;

    /// <summary>Upper bound applied to positive TTLs (default 1 day).</summary>
    public uint MaxTtlSeconds { get; init; } = 86_400;

    /// <summary>Upper bound applied to negative TTLs derived from SOA (default 15 minutes).</summary>
    public uint MaxNegativeTtlSeconds { get; init; } = 900;

    internal void Validate()
    {
        if (MaxEntries < 1) throw new ArgumentOutOfRangeException(nameof(MaxEntries), "MaxEntries must be positive.");
        if (MaxBytes < 1) throw new ArgumentOutOfRangeException(nameof(MaxBytes), "MaxBytes must be positive.");
        if (MaxTtlSeconds == 0) throw new ArgumentOutOfRangeException(nameof(MaxTtlSeconds), "MaxTtlSeconds must be positive.");
    }
}

/// <summary>
/// A thread-safe, TTL-aware DNS response cache. Entries are scoped to this object; pools never
/// share a cache. Transaction IDs are never stored: replies are rebuilt with the caller's ID.
/// </summary>
public sealed class DnsResponseCache
{
    // A pool owns its cache, so pool/policy identity is implicit. DO, EDNS presence, payload size
    // and EDNS flags are part of the key because they can change the view returned by an upstream.
    private readonly record struct CacheKey(string Name, ushort Type, ushort Class, bool HasEdns, ushort UdpPayloadSize, bool DnssecOk, ushort EdnsFlags, bool CheckingDisabled);

    private sealed class CacheNode
    {
        public required CacheKey Key { get; init; }
        public required DnsMessage Response { get; init; }
        public required DateTimeOffset StoredAt { get; init; }
        public required double LifetimeSeconds { get; init; }
        public required long ApproximateBytes { get; init; }
    }

    private readonly DnsResponseCacheOptions _options;
    private readonly TimeProvider _timeProvider;
    private readonly object _gate = new();
    private readonly Dictionary<CacheKey, LinkedListNode<CacheNode>> _map = [];
    private readonly LinkedList<CacheNode> _lru = [];
    private long _approximateBytes;
    private long _hits;
    private long _misses;
    private long _stores;
    private long _evictions;
    private long _expirations;

    public DnsResponseCache(DnsResponseCacheOptions? options = null, TimeProvider? timeProvider = null)
    {
        DnsResponseCacheOptions resolved = options ?? new DnsResponseCacheOptions();
        resolved.Validate();
        _options = resolved;
        _timeProvider = timeProvider ?? TimeProvider.System;
    }

    public DnsResponseCacheOptions Options => _options;

    public int Count
    {
        get { lock (_gate) return _map.Count; }
    }

    public long ApproximateBytes
    {
        get { lock (_gate) return _approximateBytes; }
    }

    public long Hits => Interlocked.Read(ref _hits);
    public long Misses => Interlocked.Read(ref _misses);
    public long Stores => Interlocked.Read(ref _stores);
    public long Evictions => Interlocked.Read(ref _evictions);
    public long Expirations => Interlocked.Read(ref _expirations);

    public bool TryGet(DnsMessage query, out DnsMessage? response)
    {
        response = null;
        if (!TryCreateKey(query, out CacheKey key))
        {
            Interlocked.Increment(ref _misses);
            return false;
        }

        DateTimeOffset now = _timeProvider.GetUtcNow();
        lock (_gate)
        {
            if (!_map.TryGetValue(key, out LinkedListNode<CacheNode>? node))
            {
                Interlocked.Increment(ref _misses);
                return false;
            }

            CacheNode entry = node.Value;
            double elapsed = (now - entry.StoredAt).TotalSeconds;
            if (elapsed < 0 || elapsed >= entry.LifetimeSeconds)
            {
                RemoveNode(node);
                Interlocked.Increment(ref _expirations);
                Interlocked.Increment(ref _misses);
                return false;
            }

            DnsMessage copy = entry.Response.Clone();
            copy.Id = query.Id;
            copy.Questions[0] = query.Questions[0];
            copy.RecursionDesired = query.RecursionDesired;
            copy.CheckingDisabled = query.CheckingDisabled;
            AgeRecords(copy.Answers, elapsed);
            AgeRecords(copy.Authority, elapsed);
            AgeRecords(copy.Additional, elapsed);
            _lru.Remove(node);
            _lru.AddFirst(node);
            Interlocked.Increment(ref _hits);
            response = copy;
            return true;
        }
    }

    public void Store(DnsMessage query, DnsMessage response)
    {
        ArgumentNullException.ThrowIfNull(query);
        ArgumentNullException.ThrowIfNull(response);
        if (!TryCreateKey(query, out CacheKey key) || !response.IsResponse || response.Truncated)
        {
            return;
        }

        if (response.Questions.Count != 1 || !response.Questions[0].Matches(query.Questions[0]) || response.Opcode != query.Opcode)
        {
            return;
        }

        DnsMessage filtered = DnsResponseFilter.Filter(query, response);
        filtered.Id = 0;
        double? lifetime = ComputeLifetime(filtered);
        if (lifetime is null || lifetime.Value <= 0)
        {
            return;
        }

        long approximateBytes = EstimateBytes(key, filtered);
        if (approximateBytes > _options.MaxBytes)
        {
            return;
        }

        DateTimeOffset now = _timeProvider.GetUtcNow();
        var entry = new CacheNode
        {
            Key = key,
            Response = filtered,
            StoredAt = now,
            LifetimeSeconds = lifetime.Value,
            ApproximateBytes = approximateBytes,
        };

        lock (_gate)
        {
            if (_map.TryGetValue(key, out LinkedListNode<CacheNode>? existing))
            {
                RemoveNode(existing);
            }

            while (_map.Count > 0 && (_map.Count >= _options.MaxEntries || _approximateBytes + approximateBytes > _options.MaxBytes))
            {
                LinkedListNode<CacheNode>? oldest = _lru.Last;
                if (oldest is null)
                {
                    break;
                }

                RemoveNode(oldest);
                Interlocked.Increment(ref _evictions);
            }

            _map[key] = _lru.AddFirst(entry);
            _approximateBytes += approximateBytes;
            Interlocked.Increment(ref _stores);
        }
    }

    public void Clear()
    {
        lock (_gate)
        {
            _map.Clear();
            _lru.Clear();
            _approximateBytes = 0;
        }
    }

    private void RemoveNode(LinkedListNode<CacheNode> node)
    {
        _lru.Remove(node);
        _map.Remove(node.Value.Key);
        _approximateBytes -= node.Value.ApproximateBytes;
    }

    private static void AgeRecords(List<DnsRecord> records, double elapsedSeconds)
    {
        for (int i = 0; i < records.Count; i++)
        {
            double remaining = records[i].Ttl - elapsedSeconds;
            uint ttl = remaining <= 0 ? 0 : checked((uint)Math.Ceiling(remaining));
            if (ttl != records[i].Ttl)
            {
                records[i] = records[i].WithTtl(ttl);
            }
        }
    }

    private double? ComputeLifetime(DnsMessage response)
    {
        bool negative = response.Rcode == DnsRcode.NameError
            || (response.Rcode == DnsRcode.NoError && response.Answers.Count == 0);
        if (negative)
        {
            if (_options.MaxNegativeTtlSeconds == 0)
            {
                return null;
            }

            DnsRecord? soaRecord = null;
            foreach (DnsRecord record in response.Authority)
            {
                if (record.Type == DnsRecordType.SOA && record.TryGetSoa(out _))
                {
                    soaRecord = record;
                    break;
                }
            }

            if (soaRecord is null || !soaRecord.TryGetSoa(out DnsSoaData soa))
            {
                return null;
            }

            ulong ttl = Math.Min(Math.Min((ulong)soaRecord.Ttl, (ulong)soa.Minimum), _options.MaxNegativeTtlSeconds);
            return (double)ttl;
        }

        if (response.Rcode != DnsRcode.NoError || response.Answers.Count == 0)
        {
            return null;
        }

        uint minimum = uint.MaxValue;
        foreach (DnsRecord record in response.Answers)
        {
            minimum = Math.Min(minimum, record.Ttl);
        }

        minimum = Math.Min(minimum, _options.MaxTtlSeconds);
        return minimum == 0 ? null : minimum;
    }

    private static long EstimateBytes(CacheKey key, DnsMessage response)
    {
        long bytes = 64 + (key.Name.Length * 2);
        foreach (DnsRecord record in response.Answers) bytes += 32 + (record.Name.ToString().Length * 2) + record.RData.Length;
        foreach (DnsRecord record in response.Authority) bytes += 32 + (record.Name.ToString().Length * 2) + record.RData.Length;
        foreach (DnsRecord record in response.Additional) bytes += 32 + (record.Name.ToString().Length * 2) + record.RData.Length;
        return bytes;
    }

    private static bool TryCreateKey(DnsMessage query, out CacheKey key)
    {
        key = default;
        if (!query.IsQuery || query.Opcode != 0 || !query.RecursionDesired || query.Questions.Count != 1)
        {
            return false;
        }

        if (query.Edns is { Version: > 0 })
        {
            return false;
        }

        DnsQuestion question = query.Questions[0];
        string name = question.Name.ToCanonicalString().ToLowerInvariant();
        // EDNS options (for example client subnet or cookies) can make answers client-specific;
        // such queries bypass the shared cache instead of mixing views.
        if (query.Edns is { Options.Count: > 0 })
        {
            return false;
        }

        DnsEdns? edns = query.Edns;
        key = new CacheKey(
            name,
            (ushort)question.Type,
            (ushort)question.Class,
            edns is not null,
            edns?.UdpPayloadSize ?? 0,
            edns?.DnssecOk == true,
            edns?.Flags ?? 0,
            query.CheckingDisabled);
        return true;
    }
}
