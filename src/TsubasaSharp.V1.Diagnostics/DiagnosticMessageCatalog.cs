using System.Globalization;

namespace TsubasaSharp.V1.Diagnostics;

/// <summary>Bilingual user-facing text, keyed without depending on a locale folder.</summary>
public sealed class DiagnosticMessageCatalog
{
    private readonly Dictionary<string, Entry> _messages = new(StringComparer.Ordinal);

    private readonly record struct Entry(string English, string Chinese);

    public static DiagnosticMessageCatalog CreateDefault()
    {
        var catalog = new DiagnosticMessageCatalog();
        BuiltinDiagnosticMessages.AddTo(catalog);
        return catalog;
    }

    public IReadOnlyCollection<string> Keys => _messages.Keys;

    public bool Contains(string key) => _messages.ContainsKey(key);

    public void Add(string key, string english, string chinese)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(key);
        ArgumentException.ThrowIfNullOrWhiteSpace(english);
        ArgumentException.ThrowIfNullOrWhiteSpace(chinese);
        if (!_messages.TryAdd(key, new Entry(english, chinese)))
        {
            throw new ArgumentException($"A message with key '{key}' already exists.", nameof(key));
        }
    }

    public static string NormalizeLocale(string? locale)
    {
        return locale is not null && locale.StartsWith("zh", StringComparison.OrdinalIgnoreCase)
            ? "zh-CN"
            : "en";
    }

    /// <summary>Returns the localized template, or the key itself when no translation exists.</summary>
    public string Get(string? locale, string key, params object?[] args)
    {
        if (!_messages.TryGetValue(key, out var entry))
        {
            return key;
        }

        var template = NormalizeLocale(locale) == "zh-CN" ? entry.Chinese : entry.English;
        return args.Length == 0 ? template : string.Format(CultureInfo.InvariantCulture, template, args);
    }
}
