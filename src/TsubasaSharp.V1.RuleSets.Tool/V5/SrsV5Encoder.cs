using System.Globalization;
using System.IO.Compression;
using TsubasaSharp.V1.RuleSets.Documents;

namespace TsubasaSharp.V1.RuleSets.Tool.V5;

/// <summary>
/// Independent canonical encoder for the pinned source profile only. Its output is an
/// SRS v5 default-rule stream containing at most items 2, 3, 4, and 6 on each rule.
/// The tool is a controlled producer; it is not part of any client binary.
/// </summary>
internal static class SrsV5Encoder
{
    public const byte WireVersion = 5;
    public const string EncodingProfile = "tsubasa.rules-v5-canonical/1";

    public static byte[] Encode(RuleDocument document)
    {
        Validate(document);
        var payload = new SrsByteWriter();
        payload.WriteVarUInt((ulong)document.Rules.Count);
        foreach (var rule in document.Rules)
        {
            WriteRule(payload, rule);
        }

        using var result = new MemoryStream();
        result.WriteByte((byte)'S');
        result.WriteByte((byte)'R');
        result.WriteByte((byte)'S');
        result.WriteByte(WireVersion);
        using (var zlib = new ZLibStream(result, CompressionLevel.SmallestSize, leaveOpen: true))
        {
            zlib.Write(payload.ToArray());
        }

        return result.ToArray();
    }

    private static void WriteRule(SrsByteWriter writer, RuleDocumentRule rule)
    {
        writer.WriteByte(0); // default (unordered) rule discriminator
        var domainConditions = rule.AnyOf.Where(static condition =>
            condition.Kind is RuleConditionKind.Domain or RuleConditionKind.DomainSuffix).ToArray();
        if (domainConditions.Length != 0)
        {
            writer.WriteByte(2);
            writer.WriteBytes(DomainMatcherEncoder.Encode(domainConditions));
        }

        foreach (var condition in rule.AnyOf)
        {
            switch (condition.Kind)
            {
                case RuleConditionKind.DomainKeyword:
                    ValidateKeyword(condition.Values);
                    DomainMatcherEncoder.WriteStringList(writer, 3, condition.Values);
                    break;
                case RuleConditionKind.DomainRegex:
                    DomainMatcherEncoder.WriteStringList(writer, 4, condition.Values);
                    break;
                case RuleConditionKind.IpCidr:
                    writer.WriteByte(6);
                    writer.WriteBytes(IpCidrSetEncoder.Encode(condition.Values));
                    break;
                case RuleConditionKind.Domain:
                case RuleConditionKind.DomainSuffix:
                    break;
                default:
                    throw new RuleFormatException("unsupported condition kind " + condition.Kind.ToString());
            }
        }

        writer.WriteByte(0xff);
        writer.WriteByte(0); // invert = false
    }

    private static void Validate(RuleDocument document)
    {
        ArgumentNullException.ThrowIfNull(document);
        if (document.FormatVersion != RuleDocument.CurrentFormatVersion)
        {
            throw new RuleFormatException("unsupported RuleDocument format version " + document.FormatVersion.ToString(CultureInfo.InvariantCulture));
        }

        if (!SetIdSyntax.IsValid(document.SetId))
        {
            throw new RuleFormatException("invalid set id '" + (document.SetId ?? "<null>") + "'");
        }

        if (document.Rules is null || document.Rules.Count == 0)
        {
            throw new RuleFormatException("RuleDocument must contain at least one rule");
        }

        foreach (var rule in document.Rules)
        {
            if (rule is null || rule.AnyOf is null || rule.AnyOf.Count == 0)
            {
                throw new RuleFormatException("RuleDocument contains an empty rule");
            }

            var kinds = new HashSet<RuleConditionKind>();
            var previousKind = -1;
            foreach (var condition in rule.AnyOf)
            {
                if (condition is null || condition.Values is null || condition.Values.Count == 0)
                {
                    throw new RuleFormatException("RuleDocument contains an empty condition group");
                }

                if (!Enum.IsDefined(condition.Kind))
                {
                    throw new RuleFormatException("RuleDocument contains an unknown condition kind");
                }

                if (!kinds.Add(condition.Kind))
                {
                    throw new RuleFormatException("a rule contains duplicate condition groups of kind " + condition.Kind);
                }

                if ((int)condition.Kind < previousKind)
                {
                    throw new RuleFormatException("condition groups must be in canonical kind order");
                }

                previousKind = (int)condition.Kind;
                foreach (var value in condition.Values)
                {
                    if (value is null)
                    {
                        throw new RuleFormatException("condition value must not be null");
                    }

                    RuleValueValidation.Validate(condition.Kind, value, "$.rules[].anyOf[].values", "v5-encode");
                }
            }
        }
    }

    private static void ValidateKeyword(IReadOnlyList<string> values)
    {
        foreach (var value in values)
        {
            foreach (var character in value)
            {
                if (character > 0x7f || (character >= 'A' && character <= 'Z'))
                {
                    throw new RuleFormatException("domain_keyword must already be lowercase ASCII; refusing an implicit rewrite");
                }
            }
        }
    }
}
