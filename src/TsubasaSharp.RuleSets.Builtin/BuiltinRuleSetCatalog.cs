using System.Collections.ObjectModel;
using System.Diagnostics.CodeAnalysis;

namespace TsubasaSharp.RuleSets.Builtin;

/// <summary>
/// Immutable, all-or-nothing catalog of the 16 compiled sets in the embedded v20261227 release.
/// Only the default catalog is exposed; there is no runtime feed, picker or fallback to another
/// format. Instances are safe to share across threads.
/// </summary>
public sealed class BuiltinRuleSetCatalog
{
    /// <summary>The fixed release represented by every catalog instance.</summary>
    public const string DefaultReleaseId = BuiltinRuleSets.ReleaseId;

    private static readonly Lazy<BuiltinRuleSetCatalog> Default = new(
        static () => BuiltinRuleSetLoader.LoadDefault(),
        LazyThreadSafetyMode.ExecutionAndPublication);

    private readonly ReadOnlyDictionary<string, CompiledRuleSet> _compiled;
    private readonly ReadOnlyDictionary<string, BuiltinRuleSetInfo> _info;
    private readonly ReadOnlyDictionary<string, byte[]> _encodings;

    internal BuiltinRuleSetCatalog(
        BuiltinRuleSetInfo[] sets,
        Dictionary<string, CompiledRuleSet> compiled,
        byte[][] encodings)
    {
        ArgumentNullException.ThrowIfNull(sets);
        ArgumentNullException.ThrowIfNull(compiled);
        ArgumentNullException.ThrowIfNull(encodings);
        if (encodings.Length != sets.Length)
            throw new ArgumentException("Every embedded info entry must retain its verified encoding.", nameof(encodings));
        Sets = Array.AsReadOnly(sets);
        _compiled = new ReadOnlyDictionary<string, CompiledRuleSet>(compiled);
        _info = new ReadOnlyDictionary<string, BuiltinRuleSetInfo>(
            sets.ToDictionary(static set => set.Id, StringComparer.Ordinal));
        var copies = new Dictionary<string, byte[]>(sets.Length, StringComparer.Ordinal);
        for (int i = 0; i < sets.Length; i++)
        {
            byte[] bytes = encodings[i];
            if (bytes is null || bytes.Length != sets[i].ByteCount)
                throw new ArgumentException("The retained encoding does not match its verified info entry.", nameof(encodings));
            copies.Add(sets[i].Id, (byte[])bytes.Clone());
        }
        _encodings = new ReadOnlyDictionary<string, byte[]>(copies);
    }

    /// <summary>Release id; always <c>v20261227</c>.</summary>
    public string ReleaseId => DefaultReleaseId;

    /// <summary>Number of fully compiled sets; always 16.</summary>
    public int Count => Sets.Count;

    /// <summary>The 16 manifest facts, in canonical manifest order, as a read-only view.</summary>
    public IReadOnlyList<BuiltinRuleSetInfo> Sets { get; }

    /// <summary>Returns the lazily initialized default-release catalog (same instance per process).</summary>
    /// <exception cref="BuiltinRuleSetLoadException">Any part of the release failed validation.</exception>
    public static BuiltinRuleSetCatalog OpenDefault() => Default.Value;

    /// <summary>Returns the immutable compiled set for an exact, case-sensitive id.</summary>
    /// <exception cref="ArgumentNullException"><paramref name="id"/> is null.</exception>
    /// <exception cref="KeyNotFoundException">The id is not one of the 16 release ids.</exception>
    public CompiledRuleSet Get(string id)
    {
        ArgumentNullException.ThrowIfNull(id);
        return _compiled.TryGetValue(id, out CompiledRuleSet? set)
            ? set
            : throw UnknownId(id);
    }

    /// <summary>Non-throwing exact-id lookup of the immutable compiled set.</summary>
    public bool TryGet(string id, [NotNullWhen(true)] out CompiledRuleSet? ruleSet)
    {
        ArgumentNullException.ThrowIfNull(id);
        return _compiled.TryGetValue(id, out ruleSet);
    }

    /// <summary>
    /// Returns a defensive copy of the exact canonical v5 bytes validated during this catalog's
    /// single embedded load. Internal to the product bootstrap path; never exposes a mutable
    /// source or lets callers install arbitrary bytes via the CLI.
    /// </summary>
    internal byte[] CopyVerifiedEncoding(string id)
    {
        ArgumentNullException.ThrowIfNull(id);
        return _encodings.TryGetValue(id, out byte[]? bytes)
            ? (byte[])bytes.Clone()
            : throw UnknownId(id);
    }

    /// <summary>Returns embedded manifest facts for an exact, case-sensitive id.</summary>
    /// <exception cref="ArgumentNullException"><paramref name="id"/> is null.</exception>
    /// <exception cref="KeyNotFoundException">The id is not one of the 16 release ids.</exception>
    public BuiltinRuleSetInfo GetInfo(string id)
    {
        ArgumentNullException.ThrowIfNull(id);
        return _info.TryGetValue(id, out BuiltinRuleSetInfo? info)
            ? info
            : throw UnknownId(id);
    }

    private static KeyNotFoundException UnknownId(string id)
        => new("Unknown built-in rule set id '" + id + "' for release " + DefaultReleaseId + ".");
}
