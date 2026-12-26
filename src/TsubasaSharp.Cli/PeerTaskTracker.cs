namespace TsubasaSharp.Cli;

/// <summary>
/// Tracks running peer tasks without retaining every completed peer for the lifetime of the server.
/// Completed entries are pruned whenever a new peer is added and on shutdown snapshots.
/// </summary>
internal sealed class PeerTaskTracker
{
    private readonly List<Task> _tasks = new();

    public int Count
    {
        get { lock (_tasks) return _tasks.Count; }
    }

    public void Add(Task task)
    {
        ArgumentNullException.ThrowIfNull(task);
        lock (_tasks)
        {
            _tasks.RemoveAll(static t => t.IsCompleted);
            _tasks.Add(task);
        }
    }

    public Task[] Snapshot()
    {
        lock (_tasks) return _tasks.ToArray();
    }
}
