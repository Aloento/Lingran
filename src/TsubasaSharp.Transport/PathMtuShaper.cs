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
    private readonly int _fecReserve;
    private PathMtuSizingParams _current;

    /// <summary>
    /// Stores a validated configured shape. Throws when the shape has no legal datagram size.
    /// <paramref name="fecReserve"/> is the extra wire room reserved for a repair frame whose
    /// coded payload is two bytes longer than its longest source symbol plus the header difference;
    /// the advertised maximum stays the raw path ceiling, while the source planner sees the net one.
    /// </summary>
    public PathMtuShaper(PathMtuSizingParams configured, int fecReserve = 0)
    {
        if (fecReserve < 0 || fecReserve >= PathMtuWire.MaxUdpPayload) throw new ArgumentOutOfRangeException(nameof(fecReserve));
        configured.Validate();
        _fecReserve = fecReserve;
        ValidateEffective(configured);
        Configured = configured;
        _current = configured;
    }

    /// <summary>The shape the path was created with; Reset returns to it.</summary>
    public PathMtuSizingParams Configured { get; }

    /// <summary>The currently accepted shape.</summary>
    public PathMtuSizingParams Current { get { lock (_gate) return _current; } }

    /// <summary>Extra wire bytes held back for repair symbols.</summary>
    public int FecReserve => _fecReserve;

    /// <summary>Largest DATA/FRAG wire payload left after the repair reserve.</summary>
    public int EffectiveMaxWire => MaxWire - _fecReserve;

    /// <summary>The window currently avoided when sending.</summary>
    public PathMtuWindow Window => Current.Window;

    /// <summary>The largest wire payload currently allowed as the advertised path ceiling.</summary>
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
            if (!ValidateEffective(candidate)) return false;
            _current = candidate;
            return true;
        }
    }

    /// <summary>Applies a complete shape, after validation; false leaves the previous shape untouched.</summary>
    public bool TryApply(PathMtuSizingParams candidate)
    {
        lock (_gate)
        {
            if (!ValidateEffective(candidate)) return false;
            _current = candidate;
            return true;
        }
    }

    private bool ValidateEffective(PathMtuSizingParams candidate)
    {
        try { (candidate with { MaxWire = candidate.MaxWire - _fecReserve }).Validate(); return true; }
        catch (ArgumentException) { return false; }
    }

    /// <summary>Restores the configured shape.</summary>
    public void Reset()
    {
        lock (_gate) _current = Configured;
    }

    /// <summary>Plans the chunks for <paramref name="appBytes"/> with the current shape.</summary>
    public IReadOnlyList<PathMtuChunk> Plan(int appBytes) => Current.Plan(appBytes);
}
