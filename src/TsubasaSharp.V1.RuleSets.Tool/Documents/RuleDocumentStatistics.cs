using System.Collections.ObjectModel;
using TsubasaSharp.V1.RuleSets.Tool;

namespace TsubasaSharp.V1.RuleSets.Documents;

internal sealed class RuleDocumentStatistics
{
    private RuleDocumentStatistics(
        int rules,
        int conditions,
        long entries,
        IReadOnlyDictionary<RuleConditionKind, long> entriesByKind,
        int singleValueFieldsNormalized,
        long distinctEntries)
    {
        Rules = rules;
        Conditions = conditions;
        Entries = entries;
        EntriesByKind = entriesByKind;
        SingleValueFieldsNormalized = singleValueFieldsNormalized;
        DistinctEntries = distinctEntries;
    }

    public int Rules { get; }

    public int Conditions { get; }

    public long Entries { get; }

    public IReadOnlyDictionary<RuleConditionKind, long> EntriesByKind { get; }

    public int SingleValueFieldsNormalized { get; }

    public long DistinctEntries { get; }

    public static RuleDocumentStatistics Compute(RuleDocument document, int singleValueFieldsNormalized = 0)
    {
        ArgumentNullException.ThrowIfNull(document);
        if (singleValueFieldsNormalized < 0)
        {
            throw new ArgumentOutOfRangeException(nameof(singleValueFieldsNormalized));
        }

        var counts = RuleConditionKindNames.All.ToDictionary(kind => kind, _ => 0L);
        var distinct = new HashSet<(RuleConditionKind Kind, string Value)>();
        var conditions = 0;
        long entries = 0;
        foreach (var rule in document.Rules)
        {
            conditions += rule.AnyOf.Count;
            foreach (var condition in rule.AnyOf)
            {
                if (!counts.ContainsKey(condition.Kind))
                {
                    throw new ArgumentException("Unknown condition kind in document.", nameof(document));
                }

                foreach (var value in condition.Values)
                {
                    entries++;
                    counts[condition.Kind]++;
                    distinct.Add((condition.Kind, value));
                }
            }
        }

        return new RuleDocumentStatistics(
            document.Rules.Count,
            conditions,
            entries,
            new ReadOnlyDictionary<RuleConditionKind, long>(counts),
            singleValueFieldsNormalized,
            distinct.Count);
    }
}
