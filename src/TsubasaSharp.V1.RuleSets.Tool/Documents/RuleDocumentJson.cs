using System.Buffers;
using System.Text.Json;
using TsubasaSharp.V1.RuleSets.Tool;

namespace TsubasaSharp.V1.RuleSets.Documents;

/// <summary>
/// Canonical JSON for the self-owned RuleDocument intermediate format.
/// The writer is deterministic; the reader accepts only that canonical shape.
/// </summary>
internal static class RuleDocumentJson
{
    private const string Context = "RuleDocument";

    public static byte[] Write(RuleDocument document)
    {
        ArgumentNullException.ThrowIfNull(document);
        var buffer = new ArrayBufferWriter<byte>();
        using (var writer = new Utf8JsonWriter(buffer, new JsonWriterOptions { Indented = false }))
        {
            writer.WriteStartObject();
            writer.WriteString("format", RuleDocument.FormatName);
            writer.WriteNumber("formatVersion", document.FormatVersion);
            writer.WriteString("setId", document.SetId);
            writer.WriteNumber("sourceFormatVersion", document.SourceFormatVersion);
            writer.WriteStartArray("rules");
            foreach (var rule in document.Rules)
            {
                writer.WriteStartObject();
                writer.WriteStartArray("anyOf");
                foreach (var condition in rule.AnyOf)
                {
                    writer.WriteStartObject();
                    writer.WriteString("kind", RuleConditionKindNames.ToJsonName(condition.Kind));
                    writer.WriteStartArray("values");
                    foreach (var value in condition.Values)
                    {
                        writer.WriteStringValue(value);
                    }

                    writer.WriteEndArray();
                    writer.WriteEndObject();
                }

                writer.WriteEndArray();
                writer.WriteEndObject();
            }

            writer.WriteEndArray();
            writer.WriteEndObject();
        }

        var payload = buffer.WrittenSpan;
        var result = new byte[payload.Length + 1];
        payload.CopyTo(result);
        result[^1] = (byte)'\n';
        return result;
    }

    public static RuleDocument Read(ReadOnlyMemory<byte> utf8)
    {
        using var json = JsonSupport.ParseStrict(utf8, Context);
        var root = json.RootElement;
        JsonSupport.ExpectObject(root, "$", Context);
        JsonSupport.ExpectUniqueNames(root, "$", Context);
        RejectUnknownProperties(root, "$", "format", "formatVersion", "setId", "sourceFormatVersion", "rules");

        var format = JsonSupport.RequireString(JsonSupport.Require(root, "format", "$", Context), "$.format", Context);
        if (!string.Equals(format, RuleDocument.FormatName, StringComparison.Ordinal))
        {
            throw JsonSupport.Error(Context, "$.format", "expected '" + RuleDocument.FormatName + "'");
        }

        var formatVersion = RequireInt32(root, "formatVersion", "$", Context);
        if (formatVersion != RuleDocument.CurrentFormatVersion)
        {
            throw JsonSupport.Error(Context, "$.formatVersion", "unsupported document format version " + formatVersion);
        }

        var setId = RequireString(root, "setId", "$", Context);
        if (!SetIdSyntax.IsValid(setId))
        {
            throw JsonSupport.Error(Context, "$.setId", "invalid set identifier");
        }

        var sourceFormatVersion = RequireInt32(root, "sourceFormatVersion", "$", Context);
        if (!RuleFormatProfile.IsSupportedSourceFormatVersion(sourceFormatVersion))
        {
            throw JsonSupport.Error(Context, "$.sourceFormatVersion", "unsupported source format version " + sourceFormatVersion);
        }

        var rulesElement = RequireProperty(root, "rules", "$", Context);
        if (rulesElement.ValueKind != JsonValueKind.Array)
        {
            throw JsonSupport.Error(Context, "$.rules", "must be a JSON array");
        }

        if (rulesElement.GetArrayLength() == 0)
        {
            throw JsonSupport.Error(Context, "$.rules", "must not be empty");
        }

        var rules = new List<RuleDocumentRule>(rulesElement.GetArrayLength());
        var ruleIndex = 0;
        foreach (var ruleElement in rulesElement.EnumerateArray())
        {
            var rulePath = "$.rules[" + ruleIndex.ToString(System.Globalization.CultureInfo.InvariantCulture) + "]";
            ruleIndex++;
            JsonSupport.ExpectObject(ruleElement, rulePath, Context);
            JsonSupport.ExpectUniqueNames(ruleElement, rulePath, Context);
            RejectUnknownProperties(ruleElement, rulePath, "anyOf");

            var anyOfElement = RequireProperty(ruleElement, "anyOf", rulePath, Context);
            if (anyOfElement.ValueKind != JsonValueKind.Array)
            {
                throw JsonSupport.Error(Context, rulePath + ".anyOf", "must be a JSON array");
            }

            if (anyOfElement.GetArrayLength() == 0)
            {
                throw JsonSupport.Error(Context, rulePath + ".anyOf", "must not be empty");
            }

            var conditions = new List<RuleCondition>(anyOfElement.GetArrayLength());
            RuleConditionKind? previousKind = null;
            var conditionIndex = 0;
            foreach (var conditionElement in anyOfElement.EnumerateArray())
            {
                var conditionPath = rulePath + ".anyOf[" + conditionIndex.ToString(System.Globalization.CultureInfo.InvariantCulture) + "]";
                conditionIndex++;
                JsonSupport.ExpectObject(conditionElement, conditionPath, Context);
                JsonSupport.ExpectUniqueNames(conditionElement, conditionPath, Context);
                RejectUnknownProperties(conditionElement, conditionPath, "kind", "values");

                var kindName = RequireString(conditionElement, "kind", conditionPath, Context);
                if (!RuleConditionKindNames.TryParseJsonName(kindName, out var kind))
                {
                    throw JsonSupport.Error(Context, conditionPath + ".kind", "unknown condition kind '" + kindName + "'");
                }

                if (previousKind is not null && (int)kind <= (int)previousKind.Value)
                {
                    throw JsonSupport.Error(Context, conditionPath, "condition kinds must be unique and in canonical order");
                }

                previousKind = kind;
                var valuesElement = RequireProperty(conditionElement, "values", conditionPath, Context);
                if (valuesElement.ValueKind != JsonValueKind.Array)
                {
                    throw JsonSupport.Error(Context, conditionPath + ".values", "must be a JSON array");
                }

                if (valuesElement.GetArrayLength() == 0)
                {
                    throw JsonSupport.Error(Context, conditionPath + ".values", "must not be empty");
                }

                var values = new List<string>(valuesElement.GetArrayLength());
                var valueIndex = 0;
                foreach (var valueElement in valuesElement.EnumerateArray())
                {
                    var valuePath = conditionPath + ".values[" + valueIndex.ToString(System.Globalization.CultureInfo.InvariantCulture) + "]";
                    valueIndex++;
                    if (valueElement.ValueKind != JsonValueKind.String)
                    {
                        throw JsonSupport.Error(Context, valuePath, "must be a JSON string");
                    }

                    var value = valueElement.GetString()!;
                    RuleValueValidation.Validate(kind, value, valuePath, Context);
                    values.Add(value);
                }

                conditions.Add(new RuleCondition { Kind = kind, Values = values });
            }

            rules.Add(new RuleDocumentRule { AnyOf = conditions });
        }

        return new RuleDocument
        {
            FormatVersion = formatVersion,
            SetId = setId,
            SourceFormatVersion = sourceFormatVersion,
            Rules = rules,
        };
    }

    private static void RejectUnknownProperties(JsonElement element, string path, params string[] allowed)
    {
        foreach (var property in element.EnumerateObject())
        {
            if (!allowed.Contains(property.Name, StringComparer.Ordinal))
            {
                throw JsonSupport.Error(Context, path, "unknown property '" + property.Name + "'");
            }
        }
    }

    private static JsonElement RequireProperty(JsonElement element, string name, string path, string context) =>
        JsonSupport.Require(element, name, path, context);

    private static int RequireInt32(JsonElement element, string name, string path, string context) =>
        JsonSupport.RequireInt32(JsonSupport.Require(element, name, path, context), path + "." + name, context);

    private static string RequireString(JsonElement element, string name, string path, string context)
    {
        var value = JsonSupport.Require(element, name, path, context);
        return JsonSupport.RequireString(value, path + "." + name, context);
    }
}
