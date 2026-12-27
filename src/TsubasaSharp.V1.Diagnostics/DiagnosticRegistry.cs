namespace TsubasaSharp.V1.Diagnostics;

/// <summary>Definitions may be registered first, then paired with injected probes.</summary>
public sealed class DiagnosticRegistry
{
    private readonly object _gate = new();
    private readonly Dictionary<string, Registration> _entries = new(StringComparer.Ordinal);
    private readonly record struct Registration(DiagnosticCheckDefinition Definition, IDiagnosticProbe? Probe);

    private DiagnosticRegistry()
    {
    }

    /// <summary>Creates the catalog registry with no probes; running it touches neither the network nor the system.</summary>
    public static DiagnosticRegistry CreateDefault()
    {
        var registry = new DiagnosticRegistry();
        foreach (var definition in DiagnosticCatalog.All)
        {
            registry.Register(definition);
        }

        return registry;
    }

    public IReadOnlyList<DiagnosticCheckDefinition> Definitions
    {
        get
        {
            lock (_gate)
            {
                return _entries.Values.Select(static entry => entry.Definition).ToArray();
            }
        }
    }

    public DiagnosticRegistry Register(DiagnosticCheckDefinition definition, IDiagnosticProbe? probe = null)
    {
        ArgumentNullException.ThrowIfNull(definition);
        ArgumentException.ThrowIfNullOrWhiteSpace(definition.Id);
        lock (_gate)
        {
            if (!_entries.TryAdd(definition.Id, new Registration(definition, probe)))
            {
                throw new ArgumentException($"A check with id '{definition.Id}' is already registered.", nameof(definition));
            }
        }

        return this;
    }

    public DiagnosticRegistry RegisterProbe(string checkId, IDiagnosticProbe probe)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(checkId);
        ArgumentNullException.ThrowIfNull(probe);
        lock (_gate)
        {
            if (!_entries.TryGetValue(checkId, out var existing))
            {
                throw new ArgumentException($"No check with id '{checkId}' is registered.", nameof(checkId));
            }

            _entries[checkId] = existing with { Probe = probe };
        }

        return this;
    }

    public DiagnosticCheckDefinition? GetDefinition(string id)
    {
        lock (_gate)
        {
            return _entries.TryGetValue(id, out var entry) ? entry.Definition : null;
        }
    }

    public IDiagnosticProbe? GetProbe(string id)
    {
        lock (_gate)
        {
            return _entries.TryGetValue(id, out var entry) ? entry.Probe : null;
        }
    }

    internal bool TryGetRegistration(string id, out DiagnosticCheckDefinition? definition, out IDiagnosticProbe? probe)
    {
        lock (_gate)
        {
            if (_entries.TryGetValue(id, out var entry))
            {
                definition = entry.Definition;
                probe = entry.Probe;
                return true;
            }
        }

        definition = null;
        probe = null;
        return false;
    }
}
