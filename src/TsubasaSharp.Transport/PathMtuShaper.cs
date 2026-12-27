namespace TsubasaSharp.Transport;

/// <summary>
/// Holds the effective sending shape for one path: the configured ceiling and headers,
/// updated only by shapes that pass <see cref="PathMtuSizingParams.Validate"/>. A
/// rejected peer declaration leaves the previously accepted shape in place, so a bad
/// window or too-large maximum can never strand the session without a legal datagram
/// size. Safe to call from the receive and send sides concurrently.
/// </summary>
internal sealed class PathMtuShaper
{
    private readonly object _gate = new();
    private PathMtuSizingParams _current;

    /// <summary>Stores a validated configured shape. Throws when the shape has no legal datagram size.</summary>
    public PathMtuShaper(PathMtuSizingParams configured)
    {
        configured.Validate();
        Configured = configured;
        _current = configured;
    }

    /// <summary>The shape the path was created with; Reset returns to it.</summary>
    public PathMtuSizingParams Configured { get; }

    /// <summary>The currently accepted shape.</summary>
    public PathMtuSizingParams Current { get { lock (_gate) return _current; } }

    /// <summary>The window currently avoided when sending.</summary>
    public PathMtuWindow Window => Current.Window;

    /// <summary>The largest wire payload currently allowed when sending.</summary>
    public int MaxWire => Current.MaxWire;

    /// <summary>
    /// Applies a peer SIZES declaration. A positive <paramref name="maxWire"/> replaces
    /// the current maximum; zero keeps it. The window is always replaced. Returns false
    /// and leaves the previous shape untouched when the result would be invalid.
    /// </summary>
    public bool TryApply(PathMtuWindow window, int maxWire)
    {
        lock (_gate)
        {
            var candidate = _current with { Window = window, MaxWire = maxWire > 0 ? maxWire : _current.MaxWire };
            try { candidate.Validate(); }
            catch (ArgumentException) { return false; }
            _current = candidate;
            return true;
        }
    }

    /// <summary>Applies a complete shape, after validation; false leaves the previous shape untouched.</summary>
    public bool TryApply(PathMtuSizingParams candidate)
    {
        lock (_gate)
        {
            try { candidate.Validate(); }
            catch (ArgumentException) { return false; }
            _current = candidate;
            return true;
        }
    }

    /// <summary>Restores the configured shape.</summary>
    public void Reset()
    {
        lock (_gate) _current = Configured;
    }

    /// <summary>Plans the chunks for <paramref name="appBytes"/> with the current shape.</summary>
    public IReadOnlyList<PathMtuChunk> Plan(int appBytes) => Current.Plan(appBytes);
}
