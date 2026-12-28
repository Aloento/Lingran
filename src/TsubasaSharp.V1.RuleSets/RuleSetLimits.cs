namespace TsubasaSharp.V1.RuleSets;

/// <summary>
/// Hard, caller-configurable resource ceilings. Values above the fixed hard caps are rejected,
/// never clamped silently. The defaults are deliberately conservative for interactive clients.
/// </summary>
public sealed record RuleSetLimits
{
    public const int HardMaxCompressedBytes = 256 * 1024 * 1024;
    public const int HardMaxDecompressedBytes = 512 * 1024 * 1024;
    public const int HardMaxRules = 4_000_000;
    public const int HardMaxLogicalDepth = 100;
    public const int HardMaxStringLength = 1024 * 1024;
    public const int HardMaxStrings = 16_000_000;
    public const int HardMaxSetEntries = 16_000_000;
    public const int HardMaxMatcherKeys = 4_000_000;
    public const int HardMaxMatcherNodes = 16_000_000;
    public const int HardMaxRegexes = 500_000;
    public const int HardMaxRegexLength = 64 * 1024;
    public const int HardMaxDecompressionRatio = 10_000;
    public const int HardMaxAccountedMemoryBytes = 1024 * 1024 * 1024;
    public static readonly TimeSpan HardMaxRegexMatchTimeout = TimeSpan.FromSeconds(30);
    public const int HardMaxAdGuardWildcardPatterns = 65_536;
    public const int HardMaxAdGuardWildcardCharacters = 1_000_000;
    public static readonly TimeSpan HardMaxElapsed = TimeSpan.FromSeconds(120);

    public static RuleSetLimits Default { get; } = new();

    public int MaxCompressedBytes { get; init; } = 32 * 1024 * 1024;
    public int MaxDecompressedBytes { get; init; } = 64 * 1024 * 1024;
    public int MaxRules { get; init; } = 1_000_000;
    public int MaxLogicalDepth { get; init; } = 100;
    public int MaxStringLength { get; init; } = 64 * 1024;
    public int MaxStrings { get; init; } = 4_000_000;
    public int MaxSetEntries { get; init; } = 4_000_000;
    public int MaxMatcherKeys { get; init; } = 1_500_000;
    public int MaxMatcherNodes { get; init; } = 4_000_000;
    public int MaxRegexes { get; init; } = 100_000;
    public int MaxRegexLength { get; init; } = 16 * 1024;
    /// <summary>Maximum decompressed / compressed byte ratio, checked once output exceeds 64 KiB.</summary>
    public int MaxDecompressionRatio { get; init; } = 256;
    /// <summary>
    /// Ceiling for the decoder's deterministic accounted-memory counter. It covers the retained
    /// decompressed buffer, rule/array/string/matcher objects and a conservative regex estimate.
    /// It is not a CLR GC heap limit: runtime object headers, JIT/stack and regex-engine internals
    /// are implementation-dependent. Decoding stops before adding more charged allocations.
    /// </summary>
    public int MaxAccountedMemoryBytes { get; init; } = 128 * 1024 * 1024;
    /// <summary>
    /// Per-regex evaluation timeout. A timed-out predicate is reported as Skipped (unknown),
    /// never as a silent false match. NonBacktracking already gives linear-time evaluation;
    /// this is a hard wall-clock guard for very large caller-supplied strings.
    /// </summary>
    public TimeSpan RegexMatchTimeout { get; init; } = TimeSpan.FromSeconds(2);
    /// <summary>Maximum wildcard-bearing AdGuard keys; wildcard matching is linear per key per domain.</summary>
    public int MaxAdGuardWildcardPatterns { get; init; } = 1_024;
    /// <summary>Maximum total UTF-16 code units in wildcard-bearing AdGuard keys (repeated stars count once).</summary>
    public int MaxAdGuardWildcardCharacters { get; init; } = 64 * 1024;
    /// <summary>
    /// Tag 16 (AdGuard domain matcher) has no publicly verified v5 semantics. The default is
    /// false and decoding such a rule fails with UnsupportedFeature. Setting this to true enables
    /// only this library's bounded, PROVISIONAL interpretation for experiments; it is not a claim
    /// of format compatibility or correct AdGuard/upstream behavior.
    /// </summary>
    public bool AllowProvisionalAdGuard { get; init; }
    public TimeSpan MaxElapsed { get; init; } = TimeSpan.FromSeconds(10);

    internal void Validate()
    {
        Check(MaxCompressedBytes, nameof(MaxCompressedBytes), HardMaxCompressedBytes);
        Check(MaxDecompressedBytes, nameof(MaxDecompressedBytes), HardMaxDecompressedBytes);
        Check(MaxRules, nameof(MaxRules), HardMaxRules);
        Check(MaxLogicalDepth, nameof(MaxLogicalDepth), HardMaxLogicalDepth);
        Check(MaxStringLength, nameof(MaxStringLength), HardMaxStringLength);
        Check(MaxStrings, nameof(MaxStrings), HardMaxStrings);
        Check(MaxSetEntries, nameof(MaxSetEntries), HardMaxSetEntries);
        Check(MaxMatcherKeys, nameof(MaxMatcherKeys), HardMaxMatcherKeys);
        Check(MaxMatcherNodes, nameof(MaxMatcherNodes), HardMaxMatcherNodes);
        Check(MaxRegexes, nameof(MaxRegexes), HardMaxRegexes);
        Check(MaxRegexLength, nameof(MaxRegexLength), HardMaxRegexLength);
        Check(MaxDecompressionRatio, nameof(MaxDecompressionRatio), HardMaxDecompressionRatio);
        Check(MaxAccountedMemoryBytes, nameof(MaxAccountedMemoryBytes), HardMaxAccountedMemoryBytes);
        Check(MaxAdGuardWildcardPatterns, nameof(MaxAdGuardWildcardPatterns), HardMaxAdGuardWildcardPatterns);
        Check(MaxAdGuardWildcardCharacters, nameof(MaxAdGuardWildcardCharacters), HardMaxAdGuardWildcardCharacters);
        if (RegexMatchTimeout <= TimeSpan.Zero || RegexMatchTimeout > HardMaxRegexMatchTimeout)
        {
            throw new ArgumentOutOfRangeException(nameof(RegexMatchTimeout), "Must be positive and within the hard cap.");
        }
        if (MaxElapsed <= TimeSpan.Zero || MaxElapsed > HardMaxElapsed)
        {
            throw new ArgumentOutOfRangeException(nameof(MaxElapsed), "Must be positive and within the hard cap.");
        }
    }

    private static void Check(int value, string name, int hardMax)
    {
        if (value <= 0 || value > hardMax)
        {
            throw new ArgumentOutOfRangeException(name, value, "Must be positive and must not exceed the hard cap " + hardMax + ".");
        }
    }
}
