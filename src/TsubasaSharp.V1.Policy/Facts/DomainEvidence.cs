using System.Collections.Immutable;

namespace TsubasaSharp.V1.Policy;

/// <summary>Domain evidence sources. Numeric enum values are not precedence; use <see cref="DomainEvidence.PriorityFor"/>.</summary>
public enum DomainSource
{
    None = 0,
    HistoryHint = 1,
    ResolvedL3 = 2,
    QuicInitialSni = 3,
    HttpHost = 4,
    TlsSni = 5,
    FakeIpAllocation = 6,
    ExplicitRequest = 7,
}

/// <summary>
/// One normalized domain observation. Priorities are fixed: explicit request &gt; this-flow Fake-IP allocation &gt;
/// TLS SNI &gt; HTTP Host &gt; configured QUIC Initial SNI &gt; generic resolved-L3 clue &gt; historical hint.
/// </summary>
public sealed record DomainEvidence
{
    private DomainEvidence(DomainSource source, string value, string? detail)
    {
        Source = source;
        Value = value;
        Detail = detail;
    }

    public string Value { get; }
    public DomainSource Source { get; }
    public int Priority => PriorityFor(Source);
    public string? Detail { get; }

    public static int PriorityFor(DomainSource source) => source switch
    {
        DomainSource.ExplicitRequest => PolicyFactPriorities.ExplicitRequest,
        DomainSource.FakeIpAllocation => 260,
        DomainSource.TlsSni => 240,
        DomainSource.HttpHost => 230,
        DomainSource.QuicInitialSni => 220,
        DomainSource.ResolvedL3 => PolicyFactPriorities.ResolvedL3,
        DomainSource.HistoryHint => PolicyFactPriorities.DnsHistory,
        _ => 0,
    };

    public static DomainEvidence ExplicitRequest(string domain, string? detail = null) =>
        Create(DomainSource.ExplicitRequest, domain, detail);

    public static DomainEvidence ResolvedL3(string domain, string? detail = null) =>
        Create(DomainSource.ResolvedL3, domain, detail);

    public static DomainEvidence TlsSni(string domain, string? detail = null) =>
        Create(DomainSource.TlsSni, domain, detail);

    public static DomainEvidence HttpHost(string domain, string? detail = null) =>
        Create(DomainSource.HttpHost, domain, detail);

    public static DomainEvidence QuicInitialSni(string domain, string? detail = null) =>
        Create(DomainSource.QuicInitialSni, domain, detail);

    public static DomainEvidence FakeIpAllocation(string domain, string? detail = null) =>
        Create(DomainSource.FakeIpAllocation, domain, detail);

    public static DomainEvidence HistoryHint(string domain, string? detail = null) =>
        Create(DomainSource.HistoryHint, domain, detail);

    private static DomainEvidence Create(DomainSource source, string domain, string? detail)
    {
        if (!DomainName.TryNormalize(domain, out string normalized))
        {
            throw new ArgumentException($"Invalid domain name: '{domain}'.", nameof(domain));
        }

        return new DomainEvidence(source, normalized, detail);
    }

    public override string ToString() =>
        Detail is null ? $"{Value} ({Source})" : $"{Value} ({Source}: {Detail})";
}

/// <summary>Effective domain after applying fixed evidence precedence, plus the evidence that produced it.</summary>
public sealed class DomainFact
{
    public static DomainFact Empty { get; } =
        new(null, DomainSource.None, false, ImmutableArray<DomainEvidence>.Empty);

    internal DomainFact(string? value, DomainSource source, bool isAmbiguous, ImmutableArray<DomainEvidence> candidates)
    {
        Value = value;
        Source = source;
        IsAmbiguous = isAmbiguous;
        Candidates = candidates;
    }

    /// <summary>The selected normalized domain, or null when no usable evidence exists.</summary>
    public string? Value { get; }
    public DomainSource Source { get; }
    public int Priority => DomainEvidence.PriorityFor(Source);
    public bool IsKnown => Value is not null;
    public bool IsAmbiguous { get; }
    public ImmutableArray<DomainEvidence> Candidates { get; }

    public static DomainFact Create(IEnumerable<DomainEvidence> evidence)
    {
        DomainEvidence[] ordered = evidence
            .OrderByDescending(e => e.Priority)
            .ThenBy(e => e.Value, StringComparer.Ordinal)
            .ThenBy(e => e.Detail ?? string.Empty, StringComparer.Ordinal)
            .ToArray();
        if (ordered.Length == 0)
        {
            return Empty;
        }

        int topPriority = ordered[0].Priority;
        DomainEvidence[] top = ordered.Where(e => e.Priority == topPriority).ToArray();
        string[] distinct = top.Select(e => e.Value).Distinct(StringComparer.Ordinal).ToArray();
        if (distinct.Length != 1)
        {
            return new DomainFact(null, top[0].Source, true, [.. ordered]);
        }

        return new DomainFact(distinct[0], top[0].Source, false, [.. ordered]);
    }
}
