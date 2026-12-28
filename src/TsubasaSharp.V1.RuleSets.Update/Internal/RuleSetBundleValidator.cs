using System.Security.Cryptography;
using TsubasaSharp.V1.RuleSets;

namespace TsubasaSharp.V1.RuleSets.Update;

internal static class RuleSetBundleValidator
{
    public static string HashHex(ReadOnlySpan<byte> data) => Convert.ToHexStringLower(SHA256.HashData(data));

    public static CompiledRuleSet[] Validate(RuleSetUpdateManifest manifest, IReadOnlyDictionary<string, byte[]> sets, RuleSetLimits limits)
    {
        ArgumentNullException.ThrowIfNull(manifest);
        ArgumentNullException.ThrowIfNull(sets);
        ArgumentNullException.ThrowIfNull(limits);
        if (manifest.Sets.Count != RuleSetCatalog.ExpectedSetCount)
            throw new RuleSetUpdateFormatException(RuleSetUpdateReason.SetCatalogMismatch, "Manifest does not contain the fixed 16 rule sets.");
        if (sets.Count != manifest.Sets.Count)
            throw new RuleSetUpdateFormatException(RuleSetUpdateReason.SetCatalogMismatch, "Downloaded rule set collection is not the fixed 16 sets.");

        var compiled = new CompiledRuleSet[manifest.Sets.Count];
        var seen = new HashSet<string>(StringComparer.Ordinal);
        for (int index = 0; index < manifest.Sets.Count; index++)
        {
            RuleSetUpdateSet set = manifest.Sets[index];
            if (!RuleSetCatalog.IsExpected(set.Id) || !seen.Add(set.Id) || !sets.TryGetValue(set.Id, out byte[]? data) || data is null)
                throw new RuleSetUpdateFormatException(RuleSetUpdateReason.SetCatalogMismatch, "Downloaded rule set collection does not match the manifest catalog.");
            if (data.LongLength != set.Bytes)
                throw new RuleSetUpdateFormatException(RuleSetUpdateReason.SizeMismatch, "Set '" + set.Id + "' byte length does not match the manifest.");
            string actualSha = HashHex(data);
            if (!string.Equals(actualSha, set.Sha256, StringComparison.Ordinal))
                throw new RuleSetUpdateFormatException(RuleSetUpdateReason.HashMismatch, "Set '" + set.Id + "' SHA-256 does not match the manifest.");
            CompiledRuleSet compiledSet;
            try { compiledSet = SrsV5.Load(data, limits); }
            catch (RuleSetFormatException ex)
            {
                throw new RuleSetUpdateFormatException(RuleSetUpdateReason.InvalidRuleSet, "Set '" + set.Id + "' is not a valid canonical v5 SRS file (" + ex.Code + ").", ex);
            }
            if (compiledSet.Rules.Count == 0)
                throw new RuleSetUpdateFormatException(RuleSetUpdateReason.EmptySet, "Set '" + set.Id + "' compiled to no rules.");
            if (compiledSet.Rules.Count != set.Rules || compiledSet.Statistics.RuleCount != set.Rules)
                throw new RuleSetUpdateFormatException(RuleSetUpdateReason.RuleCountMismatch, "Set '" + set.Id + "' compiled rule count does not match the manifest.");
            compiled[index] = compiledSet;
        }
        if (seen.Count != sets.Count)
            throw new RuleSetUpdateFormatException(RuleSetUpdateReason.SetCatalogMismatch, "Downloaded rule set collection contains extra sets.");
        return compiled;
    }
}
