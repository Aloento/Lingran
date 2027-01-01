using System.Globalization;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.RegularExpressions;

namespace Lingran.FairBench;

/// <summary>One watched log pattern and the occurrences found in a captured client or server log.</summary>
public sealed class ObservedLogMatch
{
    [JsonPropertyName("name")]
    public string Name { get; set; } = "";
    [JsonPropertyName("pattern")]
    public string Pattern { get; set; } = "";
    [JsonPropertyName("regex")]
    public bool Regex { get; set; }
    [JsonPropertyName("ignoreCase")]
    public bool IgnoreCase { get; set; }
    [JsonPropertyName("required")]
    public bool Required { get; set; }
    [JsonPropertyName("count")]
    public int Count { get; set; }
    [JsonPropertyName("firstElapsedMs")]
    public double? FirstElapsedMs { get; set; }
    [JsonPropertyName("lastElapsedMs")]
    public double? LastElapsedMs { get; set; }
    [JsonPropertyName("truncated")]
    public bool Truncated { get; set; }
    [JsonPropertyName("occurrences")]
    public List<ObservedLogOccurrence> Occurrences { get; set; } = new();
}

public sealed class ObservedLogOccurrence
{
    [JsonPropertyName("elapsedMs")]
    public double ElapsedMs { get; set; }
    [JsonPropertyName("line")]
    public string Line { get; set; } = "";
}

/// <summary>Evaluates runner-declared literal/regex watches against timestamped child log lines.</summary>
public static class RunnerObservationEvaluator
{
    public const int MaxOccurrencesPerPattern = 200;

    public static List<ObservedLogMatch> Evaluate(IReadOnlyList<LogEntry> entries, IReadOnlyList<RunnerLogPattern> patterns)
    {
        var matches = new List<ObservedLogMatch>();
        foreach (RunnerLogPattern pattern in patterns)
        {
            if (string.IsNullOrWhiteSpace(pattern.Pattern))
                throw new ArgumentException("observations pattern must not be empty");
            Regex? regex = pattern.Regex
                ? new Regex(pattern.Pattern, RegexOptions.CultureInvariant | (pattern.IgnoreCase ? RegexOptions.IgnoreCase : RegexOptions.None))
                : null;
            var match = new ObservedLogMatch
            {
                Name = string.IsNullOrWhiteSpace(pattern.Name) ? pattern.Pattern : pattern.Name,
                Pattern = pattern.Pattern,
                Regex = pattern.Regex,
                IgnoreCase = pattern.IgnoreCase,
                Required = pattern.Required,
            };
            foreach (LogEntry entry in entries)
            {
                bool hit = regex is not null
                    ? regex.IsMatch(entry.Line)
                    : entry.Line.Contains(pattern.Pattern, pattern.IgnoreCase ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal);
                if (!hit) continue;
                match.Count++;
                double elapsed = Math.Round(entry.ElapsedMs, 1);
                match.FirstElapsedMs ??= elapsed;
                match.LastElapsedMs = elapsed;
                if (match.Occurrences.Count < MaxOccurrencesPerPattern)
                    match.Occurrences.Add(new ObservedLogOccurrence { ElapsedMs = elapsed, Line = entry.Line });
                else
                    match.Truncated = true;
            }
            matches.Add(match);
        }
        return matches;
    }

    /// <summary>Returns required watches that had no matching line.</summary>
    public static List<string> MissingRequired(IReadOnlyList<ObservedLogMatch> matches, string side) =>
        matches.Where(match => match.Required && match.Count == 0).Select(match => side + ":" + match.Name).ToList();
}

/// <summary>Small dotted/bracket JSON path reader used by the runner stats field map.</summary>
public static class JsonFieldMap
{
    public static bool TrySelect(JsonElement root, string path, out JsonElement value)
    {
        value = default;
        if (string.IsNullOrWhiteSpace(path)) return false;
        string expression = path.Trim();
        if (expression.StartsWith('$')) expression = expression[1..];
        JsonElement current = root;
        int index = 0;
        while (index < expression.Length)
        {
            if (expression[index] == '.') { index++; continue; }
            if (expression[index] == '[')
            {
                int close = expression.IndexOf(']', index);
                if (close < 0 || !int.TryParse(expression[(index + 1)..close], NumberStyles.None, CultureInfo.InvariantCulture, out int arrayIndex)) return false;
                if (current.ValueKind != JsonValueKind.Array || arrayIndex >= current.GetArrayLength()) return false;
                current = current[arrayIndex];
                index = close + 1;
                continue;
            }
            int start = index;
            while (index < expression.Length && expression[index] != '.' && expression[index] != '[') index++;
            string name = expression[start..index];
            if (name.Length == 0 || current.ValueKind != JsonValueKind.Object) return false;
            if (current.TryGetProperty(name, out JsonElement exact))
            {
                current = exact;
                continue;
            }
            bool found = false;
            foreach (JsonProperty property in current.EnumerateObject())
            {
                if (!string.Equals(property.Name, name, StringComparison.OrdinalIgnoreCase)) continue;
                current = property.Value;
                found = true;
                break;
            }
            if (!found) return false;
        }
        value = current.Clone();
        return true;
    }

    public static Dictionary<string, object?> Map(JsonElement? root, IReadOnlyDictionary<string, string> fields)
    {
        var mapped = new Dictionary<string, object?>(StringComparer.Ordinal);
        foreach (KeyValuePair<string, string> field in fields)
        {
            if (root is { } document && TrySelect(document, field.Value, out JsonElement value)) mapped[field.Key] = value;
            else mapped[field.Key] = null;
        }
        return mapped;
    }
}
