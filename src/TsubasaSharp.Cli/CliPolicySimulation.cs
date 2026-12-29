using System.Globalization;
using System.Net;
using System.Text;
using System.Text.Json;
using TsubasaSharp.Policy;

namespace TsubasaSharp.Cli;

/// <summary>Validated synthetic flows for the offline policy simulator.</summary>
internal sealed record CliPolicyFactsLoadResult(IReadOnlyList<FlowFacts> Flows, IReadOnlyList<CliDiagnostic> Diagnostics)
{
    internal bool IsValid => Diagnostics.Count == 0;
}

/// <summary>
/// Strict parser for the documented synthetic flow-facts document. Only the six facts the real
/// ClientHost supplies to PolicyEvaluator are accepted; every omitted field stays unknown and is
/// never inferred. This parser performs no name resolution, rounding, correlation or guessing.
/// </summary>
internal static class CliPolicyFacts
{
    internal const int CurrentVersion = 1;
    internal const int MaxDocumentBytes = 262_144;
    internal const int MaxFlows = 256;
    internal const string DocumentTooLargeCode = "cli.policy_facts_too_large";
    internal const string DocumentUnreadableCode = "cli.policy_facts_unreadable";
    internal const string DocumentInvalidCode = "cli.policy_facts_invalid";

    internal static CliPolicyFactsLoadResult LoadFile(string path)
    {
        try
        {
            using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read,
                4096, FileOptions.SequentialScan);
            if (stream.Length > MaxDocumentBytes)
                return TooLarge();
            byte[] buffer = new byte[MaxDocumentBytes + 1];
            int total = 0;
            while (total < buffer.Length)
            {
                int read = stream.Read(buffer, total, buffer.Length - total);
                if (read == 0)
                    break;
                total += read;
            }
            if (total > MaxDocumentBytes)
                return TooLarge();
            return Parse(buffer.AsMemory(0, total));
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException
            or NotSupportedException or ArgumentException or System.Security.SecurityException)
        {
            return Failure(DocumentUnreadableCode, "$", "The flow-facts file could not be read.");
        }
    }

    internal static CliPolicyFactsLoadResult Parse(ReadOnlyMemory<byte> utf8)
    {
        if (utf8.Length > MaxDocumentBytes)
            return TooLarge();
        JsonDocument document;
        try
        {
            document = JsonDocument.Parse(utf8, new JsonDocumentOptions
            {
                AllowTrailingCommas = false,
                CommentHandling = JsonCommentHandling.Disallow,
                MaxDepth = 16,
            });
        }
        catch (JsonException)
        {
            return Failure(DocumentInvalidCode, "$", "The flow-facts document is not valid JSON.");
        }

        using (document)
        {
            try
            {
                return ParseDocument(document.RootElement);
            }
            catch (Exception exception) when (exception is InvalidOperationException or ArgumentException or FormatException)
            {
                return Failure(DocumentInvalidCode, "$", "The flow-facts document is invalid.");
            }
        }
    }

    private static CliPolicyFactsLoadResult ParseDocument(JsonElement root)
    {
        if (root.ValueKind != JsonValueKind.Object)
            return Invalid("$", "The flow-facts document must be a JSON object.");

        JsonElement? versionElement = null;
        JsonElement? flowsElement = null;
        foreach (JsonProperty field in root.EnumerateObject())
        {
            switch (field.Name)
            {
                case "version":
                    if (versionElement is not null)
                        return Invalid("$", "The flow-facts document contains a duplicate field.");
                    versionElement = field.Value;
                    break;
                case "flows":
                    if (flowsElement is not null)
                        return Invalid("$", "The flow-facts document contains a duplicate field.");
                    flowsElement = field.Value;
                    break;
                default:
                    return Invalid("$", "The flow-facts document contains an unknown field.");
            }
        }

        if (versionElement is not { } version)
            return Invalid("$.version", "The flow-facts version field is required.");
        if (version.ValueKind != JsonValueKind.Number || !version.TryGetInt32(out int parsedVersion) ||
            parsedVersion != CurrentVersion)
            return Invalid("$.version", "The flow-facts version must be the integer 1.");

        if (flowsElement is not { } flows)
            return Invalid("$.flows", "The flows field is required.");
        if (flows.ValueKind != JsonValueKind.Array)
            return Invalid("$.flows", "The flows field must be a JSON array.");
        int flowCount = flows.GetArrayLength();
        if (flowCount == 0)
            return Invalid("$.flows", "The flows field must contain at least one flow.");
        if (flowCount > MaxFlows)
        {
            return Invalid("$.flows",
                "The flows field exceeds the maximum of " + MaxFlows.ToString(CultureInfo.InvariantCulture) + " flows.");
        }

        var parsedFlows = new List<FlowFacts>(flowCount);
        int index = 0;
        foreach (JsonElement flow in flows.EnumerateArray())
        {
            CliPolicyFactsLoadResult? rejected = ParseFlow(flow, "$.flows[" + index.ToString(CultureInfo.InvariantCulture) + "]", parsedFlows);
            if (rejected is not null)
                return rejected;
            index++;
        }

        return new CliPolicyFactsLoadResult(parsedFlows, []);
    }

    private static CliPolicyFactsLoadResult? ParseFlow(JsonElement flow, string path, List<FlowFacts> parsedFlows)
    {
        if (flow.ValueKind != JsonValueKind.Object)
            return Invalid(path, "Each flow must be a JSON object.");

        string? domain = null;
        IPAddress? destinationAddress = null;
        IPAddress? sourceAddress = null;
        int? destinationPort = null;
        int? sourcePort = null;
        TransportProtocol? transport = null;
        bool seenDomain = false;
        bool seenDestinationAddress = false;
        bool seenSourceAddress = false;
        bool seenDestinationPort = false;
        bool seenSourcePort = false;
        bool seenTransport = false;

        foreach (JsonProperty field in flow.EnumerateObject())
        {
            switch (field.Name)
            {
                case "domain":
                    if (seenDomain)
                        return DuplicateField(path);
                    seenDomain = true;
                    if (field.Value.ValueKind != JsonValueKind.String)
                        return Invalid(path + ".domain", "The domain must be a JSON string.");
                    if (!DomainName.TryNormalize(field.Value.GetString(), out string normalizedDomain))
                    {
                        return Invalid(path + ".domain",
                            "The domain must be a valid domain name; wildcards and IP literals are not accepted.");
                    }
                    domain = normalizedDomain;
                    break;
                case "destinationAddress":
                    if (seenDestinationAddress)
                        return DuplicateField(path);
                    seenDestinationAddress = true;
                    if (field.Value.ValueKind != JsonValueKind.String)
                        return Invalid(path + ".destinationAddress", "The destinationAddress must be a JSON string.");
                    if (!IpAddressNormalizer.TryParse(field.Value.GetString(), out IPAddress parsedDestination))
                        return Invalid(path + ".destinationAddress", "The destinationAddress must be an IP address literal.");
                    destinationAddress = parsedDestination;
                    break;
                case "sourceAddress":
                    if (seenSourceAddress)
                        return DuplicateField(path);
                    seenSourceAddress = true;
                    if (field.Value.ValueKind != JsonValueKind.String)
                        return Invalid(path + ".sourceAddress", "The sourceAddress must be a JSON string.");
                    if (!IpAddressNormalizer.TryParse(field.Value.GetString(), out IPAddress parsedSource))
                        return Invalid(path + ".sourceAddress", "The sourceAddress must be an IP address literal.");
                    sourceAddress = parsedSource;
                    break;
                case "destinationPort":
                    if (seenDestinationPort)
                        return DuplicateField(path);
                    seenDestinationPort = true;
                    if (!TryParsePort(field.Value, out int parsedDestinationPort))
                    {
                        return Invalid(path + ".destinationPort",
                            "The destinationPort must be an integer between 1 and 65535.");
                    }
                    destinationPort = parsedDestinationPort;
                    break;
                case "sourcePort":
                    if (seenSourcePort)
                        return DuplicateField(path);
                    seenSourcePort = true;
                    if (!TryParsePort(field.Value, out int parsedSourcePort))
                        return Invalid(path + ".sourcePort", "The sourcePort must be an integer between 1 and 65535.");
                    sourcePort = parsedSourcePort;
                    break;
                case "transport":
                    if (seenTransport)
                        return DuplicateField(path);
                    seenTransport = true;
                    if (field.Value.ValueKind != JsonValueKind.String)
                        return Invalid(path + ".transport", "The transport must be tcp or udp.");
                    transport = field.Value.GetString() switch
                    {
                        "tcp" => TransportProtocol.Tcp,
                        "udp" => TransportProtocol.Udp,
                        _ => null,
                    };
                    if (transport is null)
                        return Invalid(path + ".transport", "The transport must be tcp or udp.");
                    break;
                default:
                    return Invalid(path, "The flow contains an unknown field.");
            }
        }

        FlowFactsBuilder builder = new();
        if (domain is not null)
            builder.SetExplicitRequestDomain(domain);
        if (destinationAddress is not null)
            builder.SetDestinationAddress(destinationAddress);
        if (sourceAddress is not null)
            builder.SetSourceAddress(sourceAddress);
        if (destinationPort is not null)
            builder.SetDestinationPort(destinationPort);
        if (sourcePort is not null)
            builder.SetSourcePort(sourcePort);
        if (transport is not null)
            builder.SetTransport(transport);
        parsedFlows.Add(builder.Build());
        return null;
    }

    private static bool TryParsePort(JsonElement value, out int port)
    {
        port = 0;
        if (value.ValueKind != JsonValueKind.Number || !value.TryGetInt32(out int parsed))
            return false;
        if (parsed is < 1 or > 65535)
            return false;
        port = parsed;
        return true;
    }

    private static CliPolicyFactsLoadResult TooLarge() =>
        Failure(DocumentTooLargeCode, "$", "The flow-facts document exceeds the maximum document size.");

    private static CliPolicyFactsLoadResult DuplicateField(string parentPath) =>
        Invalid(parentPath, "The flow contains a duplicate field.");

    private static CliPolicyFactsLoadResult Invalid(string path, string message) =>
        Failure(DocumentInvalidCode, path, message);

    private static CliPolicyFactsLoadResult Failure(string code, string path, string message) =>
        new([], [new CliDiagnostic(code, path, message)]);
}

/// <summary>Deterministic, value-free summary helpers for the offline simulation output.</summary>
internal static class CliPolicySimulation
{
    internal static string SummarizeDecision(PolicyDecision decision, bool cliHostPermits)
    {
        ArgumentNullException.ThrowIfNull(decision);
        var builder = new StringBuilder();
        builder.Append("decision=").Append(decision.Kind);
        builder.Append("; basis=").Append(decision.Basis);
        if (decision.Protection != PolicyProtectionKind.None)
            builder.Append("; protection=").Append(decision.Protection);
        if (decision.MatchedRuleId is { } ruleId)
        {
            builder.Append("; matched-rule=[")
                .Append(decision.MatchedRuleIndex?.ToString(CultureInfo.InvariantCulture) ?? "?")
                .Append("] ")
                .Append(CliOutput.SingleLine(ruleId));
            if (string.Equals(ruleId, CliPolicyBridge.DefaultRuleId, StringComparison.Ordinal))
                builder.Append(" (default)");
        }
        else
        {
            builder.Append("; matched-rule=none");
        }

        if (decision.Exit is { } exit)
        {
            builder.Append("; pool=").Append(CliOutput.SingleLine(exit.PoolId));
            builder.Append("; selector=").Append(exit.Selector);
            builder.Append("; exit-status=").Append(exit.Status);
            if (exit.SelectedNodeId is { } selected)
                builder.Append("; selected-exit=").Append(CliOutput.SingleLine(selected));
            string[] eligible = exit.Assessments
                .Where(static assessment => assessment.Eligible)
                .Select(static assessment => CliOutput.SingleLine(assessment.NodeId))
                .ToArray();
            builder.Append("; eligible-exits=").Append(eligible.Length == 0 ? "none" : string.Join(',', eligible));
        }

        int skippedUnknown = decision.Trace.Count(static trace => trace.Outcome == RuleTraceOutcome.SkippedUnknown);
        builder.Append("; skipped-unknown=").Append(skippedUnknown.ToString(CultureInfo.InvariantCulture));
        if (decision.Failure is { } failure)
            builder.Append("; failure=").Append(failure.Kind);
        builder.Append("; warnings=").Append(decision.Warnings.Length.ToString(CultureInfo.InvariantCulture));
        builder.Append("; host-gate=").Append(cliHostPermits ? "permit-route" : "deny");
        return builder.ToString();
    }
}
