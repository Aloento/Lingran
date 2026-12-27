namespace TsubasaSharp.V1.Policy;

/// <summary>
/// Bounded, thread-safe LRU affinity side-table for load-balanced exits. It is deliberately outside the immutable
/// policy snapshot so affinity can survive a reload and mutable hot-path state is never shared inside a snapshot.
/// </summary>
public sealed class ExitStickyState
{
    private readonly object _gate = new();
    private readonly int _capacity;
    private readonly Dictionary<string, LinkedListNode<Entry>> _index = new(StringComparer.Ordinal);
    private readonly LinkedList<Entry> _lru = new();

    public ExitStickyState(int capacity = 4096)
    {
        if (capacity < 1)
        {
            throw new ArgumentOutOfRangeException(nameof(capacity), "Capacity must be at least 1.");
        }

        _capacity = capacity;
    }

    public int Capacity => _capacity;

    public int Count
    {
        get
        {
            lock (_gate)
            {
                return _index.Count;
            }
        }
    }

    public bool TryGet(string key, out string exitNodeId)
    {
        ArgumentNullException.ThrowIfNull(key);
        lock (_gate)
        {
            if (_index.TryGetValue(key, out LinkedListNode<Entry>? node))
            {
                _lru.Remove(node);
                _lru.AddFirst(node);
                exitNodeId = node.Value.ExitNodeId;
                return true;
            }
        }

        exitNodeId = string.Empty;
        return false;
    }

    public void Set(string key, string exitNodeId)
    {
        ArgumentNullException.ThrowIfNull(key);
        ArgumentException.ThrowIfNullOrWhiteSpace(exitNodeId);
        lock (_gate)
        {
            if (_index.TryGetValue(key, out LinkedListNode<Entry>? existing))
            {
                existing.Value = new Entry(key, exitNodeId);
                _lru.Remove(existing);
                _lru.AddFirst(existing);
                return;
            }

            if (_index.Count >= _capacity)
            {
                LinkedListNode<Entry>? oldest = _lru.Last;
                if (oldest is not null)
                {
                    _index.Remove(oldest.Value.Key);
                    _lru.RemoveLast();
                }
            }

            LinkedListNode<Entry> node = new(new Entry(key, exitNodeId));
            _lru.AddFirst(node);
            _index.Add(key, node);
        }
    }

    public bool Remove(string key)
    {
        ArgumentNullException.ThrowIfNull(key);
        lock (_gate)
        {
            if (!_index.Remove(key, out LinkedListNode<Entry>? node))
            {
                return false;
            }

            _lru.Remove(node);
            return true;
        }
    }

    public void Clear()
    {
        lock (_gate)
        {
            _index.Clear();
            _lru.Clear();
        }
    }

    private sealed record Entry(string Key, string ExitNodeId);
}
