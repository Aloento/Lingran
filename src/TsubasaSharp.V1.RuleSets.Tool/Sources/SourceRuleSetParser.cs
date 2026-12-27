using System.Globalization;
using System.Text.Json;
using TsubasaSharp.V1.RuleSets.Documents;

namespace TsubasaSharp.V1.RuleSets.Tool.Sources;

internal sealed record SourceRuleSetParseResult(RuleDocument Document, int SingleValueFieldsNormalized);

/// <summary>
/// Converts a pinned source rule set JSON document into the self-owned RuleDocument profile.
/// Only the five admitted single-condition keys are understood. Rules and values keep source order,
/// spelling, whitespace, and duplicates; conditions within a rule are emitted in canonical kind order.
/// </summary>
internal static class SourceRuleSetParser
{
    public static SourceRuleSetParseResult Parse(ReadOnlyMemory<byte> utf8, string setId, string context)
    {
        if (!SetIdSyntax.IsValid(setId))
        {
            throw new ArgumentException("Invalid set identifier.", nameof(setId));
        }

        using var json = JsonSupport.ParseStrict(utf8, context);
        var root = json.RootElement;
        JsonSupport.ExpectObject(root, "$", context);
        JsonSupport.ExpectUniqueNames(root, "$", context);
        foreach (var property in root.EnumerateObject())
        {
            if (property.Name is not ("version" or "rules"))
            {
                throw JsonSupport.Error(context, "$", "unknown property '" + property.Name + "'");
            }
        }

        var versionElement = JsonSupport.Require(root, "version", "$", context);
        var version = JsonSupport.RequireInt32(versionElement, "$.version", context);
        if (!RuleFormatProfile.IsSupportedSourceFormatVersion(version))
        {
            throw JsonSupport.Error(context, "$.version", "unsupported source format version " + version.ToString(CultureInfo.InvariantCulture));
        }

        var rulesElement = JsonSupport.Require(root, "rules", "$", context);
        if (rulesElement.ValueKind != JsonValueKind.Array)
        {
            throw JsonSupport.Error(context, "$.rules", "must be a JSON array");
        }

        if (rulesElement.GetArrayLength() == 0)
        {
            throw JsonSupport.Error(context, "$.rules", "must not be empty");
        }

        var rules = new List<RuleDocumentRule>(rulesElement.GetArrayLength());
        var singleValueFieldsNormalized = 0;
        var ruleIndex = 0;
        foreach (var ruleElement in rulesElement.EnumerateArray())
        {
            var rulePath = "$.rules[" + ruleIndex.ToString(CultureInfo.InvariantCulture) + "]";
            ruleIndex++;
            JsonSupport.ExpectObject(ruleElement, rulePath, context);
            JsonSupport.ExpectUniqueNames(ruleElement, rulePath, context);

            var parsed = new Dictionary<RuleConditionKind, string[]>();
            foreach (var conditionProperty in ruleElement.EnumerateObject())
            {
                if (!RuleConditionKindNames.TryParseSourceName(conditionProperty.Name, out var kind))
                {
                    throw JsonSupport.Error(context, rulePath, "unknown rule condition '" + conditionProperty.Name + "'");
                }

                var valuePath = rulePath + "." + conditionProperty.Name;
                string[] values;
                if (conditionProperty.Value.ValueKind == JsonValueKind.String)
                {
                    singleValueFieldsNormalized++;
                    var value = conditionProperty.Value.GetString()!;
                    RuleValueValidation.Validate(kind, value, valuePath, context);
                    values = [value];
                }
                else if (conditionProperty.Value.ValueKind == JsonValueKind.Array)
                {
                    var valueArray = conditionProperty.Value;
                    if (valueArray.GetArrayLength() == 0)
                    {
                        throw JsonSupport.Error(context, valuePath, "condition array must not be empty");
                    }

                    values = new string[valueArray.GetArrayLength()];
                    var valueIndex = 0;
                    foreach (var valueElement in valueArray.EnumerateArray())
                    {
                        var elementPath = valuePath + "[" + valueIndex.ToString(CultureInfo.InvariantCulture) + "]";
                        if (valueElement.ValueKind != JsonValueKind.String)
                        {
                            throw JsonSupport.Error(context, elementPath, "condition array element must be a JSON string");
                        }

                        var value = valueElement.GetString()!;
                        RuleValueValidation.Validate(kind, value, elementPath, context);
                        values[valueIndex] = value;
                        valueIndex++;
                    }
                }
                else
                {
                    throw JsonSupport.Error(context, valuePath, "condition value must be a JSON string or an array of JSON strings");
                }

                parsed.Add(kind, values);
            }

            if (parsed.Count == 0)
            {
                throw JsonSupport.Error(context, rulePath, "rule must contain at least one supported condition");
            }

            var conditions = new List<RuleCondition>(parsed.Count);
            foreach (var kind in RuleConditionKindNames.All)
            {
                if (parsed.TryGetValue(kind, out var values))
                {
                    conditions.Add(new RuleCondition { Kind = kind, Values = values });
                }
            }

            rules.Add(new RuleDocumentRule { AnyOf = conditions.ToArray() });
        }

        var document = new RuleDocument
        {
            FormatVersion = RuleDocument.CurrentFormatVersion,
            SetId = setId,
            SourceFormatVersion = version,
            Rules = rules.ToArray(),
        };
        return new SourceRuleSetParseResult(document, singleValueFieldsNormalized);
    }
}
