using System.Net;

namespace TsubasaSharp.V1.RuleSets;

public enum NetworkType : byte
{
    Wifi = 0,
    Cellular = 1,
    Ethernet = 2,
    Other = 3,
}

public enum MatchOutcome : byte
{
    NotMatched = 0,
    Matched = 1,
    Skipped = 2,
}

/// <summary>
/// Facts supplied by the caller. Every property is optional: null means unknown and produces a
/// skipped evaluation where that fact is required. No property triggers network or DNS access.
/// </summary>
public sealed class MatchFacts
{
    public string? Domain { get; init; }
    public IPAddress? SourceAddress { get; init; }
    public IPAddress? DestinationAddress { get; init; }
    public int? SourcePort { get; init; }
    public int? DestinationPort { get; init; }
    public ushort? QueryType { get; init; }
    public string? Network { get; init; }
    public string? ProcessName { get; init; }
    public string? ProcessPath { get; init; }
    public string? PackageName { get; init; }
    public string? WifiSsid { get; init; }
    public string? WifiBssid { get; init; }
    public NetworkType? NetworkType { get; init; }
    public bool? NetworkIsExpensive { get; init; }
    public bool? NetworkIsConstrained { get; init; }
    public IReadOnlyDictionary<NetworkType, IReadOnlyList<IPAddress>>? InterfaceAddresses { get; init; }
    public IReadOnlyList<IPAddress>? DefaultInterfaceAddresses { get; init; }
}

/// <summary>Result of the sequential first-match evaluation of a compiled rule set.</summary>
public readonly record struct RuleSetMatchResult(MatchOutcome Outcome, int? RuleIndex, int SkippedRules)
{
    public bool IsMatched => Outcome == MatchOutcome.Matched;
    public bool IsSkipped => Outcome == MatchOutcome.Skipped;
}

public enum RuleKind : byte
{
    Default = 0,
    LogicalAnd = 1,
    LogicalOr = 2,
}

public sealed record RuleSetStatistics(
    int RuleCount,
    int DefaultRuleCount,
    int LogicalRuleCount,
    int MaxObservedDepth,
    int MatcherKeys,
    int SetEntries,
    int Strings,
    int Regexes);
