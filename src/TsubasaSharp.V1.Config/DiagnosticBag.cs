namespace TsubasaSharp.V1.Config;

internal sealed class DiagnosticBag
{
    private readonly List<ConfigDiagnostic> _items = [];

    public int Count => _items.Count;

    public void Add(string code, string path) => _items.Add(new ConfigDiagnostic(code, path, ConfigMessages.Get(code)));

    public IReadOnlyList<ConfigDiagnostic> ToArray() => _items.Distinct().ToArray();
}
