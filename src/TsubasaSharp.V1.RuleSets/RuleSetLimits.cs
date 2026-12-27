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
