using System.Collections.Immutable;
using System.Globalization;
using System.Text.RegularExpressions;

namespace TsubasaSharp.V1.Policy;

internal sealed class MatcherCompilationContext
{
    public MatcherCompilationContext(DiagnosticBag diagnostics, PolicyLimits limits, IRuleSetCatalog? ruleSets)
    {
        Diagnostics = diagnostics;
        Limits = limits;
        RuleSets = ruleSets;
    }

    public DiagnosticBag Diagnostics { get; }
    public PolicyLimits Limits { get; }
    public IRuleSetCatalog? RuleSets { get; }
    public int Nodes { get; set; }
    public bool NodeLimitReported { get; set; }
}

internal static class MatcherCompiler
{
    public static CompiledMatcher Compile(
        MatcherDefinition? definition,
        MatcherCompilationContext context,
        string? ruleId,
        string path,
        int depth = 1)
    {
        if (definition is null)
        {
            context.Diagnostics.Error(PolicyDiagnosticCode.NullMatcher, "Matcher is null.", ruleId: ruleId, matcherPath: path);
            return new InvalidMatcher("null matcher");
        }

        if (depth > context.Limits.MaxMatcherDepth)
        {
            context.Diagnostics.Error(
                PolicyDiagnosticCode.MatcherDepthExceeded,
                $"Matcher nesting depth {depth} exceeds the limit of {context.Limits.MaxMatcherDepth}.",
                ruleId: ruleId,
                matcherPath: path);
            return new InvalidMatcher("matcher depth exceeded");
        }

        context.Nodes++;
        if (context.Nodes > context.Limits.MaxMatcherNodes)
        {
            if (!context.NodeLimitReported)
            {
                context.NodeLimitReported = true;
                context.Diagnostics.Error(
                    PolicyDiagnosticCode.MatcherNodeLimitExceeded,
                    $"Matcher node count exceeds the limit of {context.Limits.MaxMatcherNodes}.",
                    ruleId: ruleId,
                    matcherPath: path);
            }

            return new InvalidMatcher("matcher node limit exceeded");
        }

        switch (definition)
        {
            case AllMatcherDefinition:
                return new AllMatcher();

            case AndMatcherDefinition and:
                return CompileComposite(and.Operands, isAnd: true, context, ruleId, path, depth);

            case OrMatcherDefinition or:
                return CompileComposite(or.Operands, isAnd: false, context, ruleId, path, depth);

            case NotMatcherDefinition not:
                return new NotMatcher(Compile(not.Operand, context, ruleId, path + ".not", depth + 1));

            case DomainMatcherDefinition domain:
                return CompileDomain(domain, context, ruleId, path);

            case IpCidrMatcherDefinition ip:
                return CompileIp(ip, context, ruleId, path);

            case PortRangeMatcherDefinition port:
                return CompilePort(port, context, ruleId, path);

            case TransportMatcherDefinition transport:
                return CompileDefinedEnum(transport.Protocol, context, ruleId, path, "Transport") is { }
                    ? new TransportMatcher(transport.Protocol)
                    : new InvalidMatcher("invalid transport enum");

            case ApplicationProtocolMatcherDefinition application:
                return CompileDefinedEnum(application.Protocol, context, ruleId, path, "ApplicationProtocol") is { }
                    ? new ApplicationProtocolMatcher(application.Protocol)
                    : new InvalidMatcher("invalid application protocol enum");

            case NetworkTypeMatcherDefinition network:
                return CompileDefinedEnum(network.NetworkType, context, ruleId, path, "NetworkType") is { }
                    ? new NetworkTypeMatcher(network.NetworkType)
                    : new InvalidMatcher("invalid network type enum");

            case ProcessNameMatcherDefinition process:
            {
                string name = ProcessNameMatcher.Normalize(process.Name);
                if (name.Length == 0)
                {
                    context.Diagnostics.Error(PolicyDiagnosticCode.InvalidPatternValue, "Process name must not be empty after normalization.", ruleId: ruleId, matcherPath: path);
                    return new InvalidMatcher("empty process name");
                }

                return new ProcessNameMatcher(name);
            }

            case PackageNameMatcherDefinition package:
            {
                string name = package.Name?.Trim() ?? string.Empty;
                if (name.Length == 0)
                {
                    context.Diagnostics.Error(PolicyDiagnosticCode.InvalidPatternValue, "Package name must not be empty.", ruleId: ruleId, matcherPath: path);
                    return new InvalidMatcher("empty package name");
                }

                return new PackageNameMatcher(name);
            }

            case WifiSsidMatcherDefinition wifi:
            {
                if (string.IsNullOrEmpty(wifi.Ssid))
                {
                    context.Diagnostics.Error(PolicyDiagnosticCode.InvalidPatternValue, "Wi-Fi SSID pattern must not be empty.", ruleId: ruleId, matcherPath: path);
                    return new InvalidMatcher("empty wifi ssid");
                }

                return new WifiSsidMatcher(wifi.Ssid);
            }

            case InterfaceNameMatcherDefinition interfaceName:
            {
                string name = interfaceName.Name?.Trim() ?? string.Empty;
                if (name.Length == 0)
                {
                    context.Diagnostics.Error(PolicyDiagnosticCode.InvalidPatternValue, "Interface name must not be empty.", ruleId: ruleId, matcherPath: path);
                    return new InvalidMatcher("empty interface name");
                }

                return new InterfaceNameMatcher(name);
            }

            case RuleSetMatcherDefinition ruleSet:
                return CompileRuleSet(ruleSet, context, ruleId, path);

            default:
                context.Diagnostics.Error(
                    PolicyDiagnosticCode.UnsupportedMatcher,
                    $"Unsupported matcher definition type '{definition.GetType().Name}'.",
                    ruleId: ruleId,
                    matcherPath: path);
                return new InvalidMatcher("unsupported matcher");
        }
    }

    private static CompiledMatcher CompileComposite(
        ImmutableArray<MatcherDefinition> operands,
        bool isAnd,
        MatcherCompilationContext context,
        string? ruleId,
        string path,
        int depth)
    {
        string name = isAnd ? "and" : "or";
        if (operands.IsDefaultOrEmpty)
        {
            context.Diagnostics.Error(
                PolicyDiagnosticCode.EmptyCompositeMatcher,
                $"Composite matcher '{name}' requires at least one operand.",
                ruleId: ruleId,
                matcherPath: path);
            return new InvalidMatcher($"empty {name}");
        }

        ImmutableArray<CompiledMatcher>.Builder children = ImmutableArray.CreateBuilder<CompiledMatcher>(operands.Length);
        for (int i = 0; i < operands.Length; i++)
        {
            string childPath = $"{path}.{name}[{i}]";
            MatcherDefinition? operand = operands[i];
            if (operand is null)
            {
                context.Diagnostics.Error(PolicyDiagnosticCode.NullMatcherOperand, $"Composite matcher '{name}' operand {i} is null.", ruleId: ruleId, matcherPath: childPath);
                children.Add(new InvalidMatcher("null operand"));
                continue;
            }

            children.Add(Compile(operand, context, ruleId, childPath, depth + 1));
        }

        return isAnd ? new AndMatcher(children.ToImmutable()) : new OrMatcher(children.ToImmutable());
    }

    private static CompiledMatcher CompileDomain(DomainMatcherDefinition domain, MatcherCompilationContext context, string? ruleId, string path)
    {
        if (!Enum.IsDefined(domain.Kind))
        {
            context.Diagnostics.Error(PolicyDiagnosticCode.InvalidEnumValue, $"Undefined domain match kind '{(int)domain.Kind}'.", ruleId: ruleId, matcherPath: path);
            return new InvalidMatcher("invalid domain match kind");
        }

        if (domain.Kind == DomainMatchKind.Regex)
        {
            string pattern = domain.Pattern ?? string.Empty;
            if (pattern.Length == 0)
            {
                context.Diagnostics.Error(PolicyDiagnosticCode.InvalidRegexPattern, "Regular expression pattern must not be empty.", ruleId: ruleId, matcherPath: path);
                return new InvalidMatcher("empty regex");
            }

            if (pattern.Length > context.Limits.MaxRegexLength)
            {
                context.Diagnostics.Error(
                    PolicyDiagnosticCode.RegexPatternTooLong,
                    $"Regular expression length {pattern.Length} exceeds the limit of {context.Limits.MaxRegexLength}.",
                    ruleId: ruleId,
                    matcherPath: path);
                return new InvalidMatcher("regex too long");
            }

            try
            {
                Regex compiled = new(
                    pattern,
                    RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.NonBacktracking);
                return new DomainMatcher(DomainMatchKind.Regex, pattern, compiled);
            }
            catch (Exception ex) when (ex is ArgumentException or NotSupportedException)
            {
                context.Diagnostics.Error(
                    PolicyDiagnosticCode.InvalidRegexPattern,
                    $"Invalid or non-linear regular expression: {ex.Message}",
                    ruleId: ruleId,
                    matcherPath: path);
                return new InvalidMatcher("invalid regex");
            }
        }

        if (domain.Kind == DomainMatchKind.Keyword)
        {
            string? keyword = NormalizeKeyword(domain.Pattern);
            if (keyword is null)
            {
                context.Diagnostics.Error(
                    PolicyDiagnosticCode.InvalidDomainKeyword,
                    "Domain keyword must be 1-253 ASCII domain characters (letters, digits, '-', '_', '.').",
                    ruleId: ruleId,
                    matcherPath: path);
                return new InvalidMatcher("invalid domain keyword");
            }

            return new DomainMatcher(DomainMatchKind.Keyword, keyword, null);
        }

        bool valid = domain.Kind == DomainMatchKind.Suffix
            ? DomainName.TryNormalizeSuffix(domain.Pattern, out string normalized)
            : DomainName.TryNormalize(domain.Pattern, out normalized);
        if (!valid)
        {
            context.Diagnostics.Error(
                PolicyDiagnosticCode.InvalidDomainPattern,
                $"Invalid domain pattern '{domain.Pattern}' for {domain.Kind}.",
                ruleId: ruleId,
                matcherPath: path);
            return new InvalidMatcher("invalid domain");
        }

        return new DomainMatcher(domain.Kind, normalized, null);
    }

    private static string? NormalizeKeyword(string? pattern)
    {
        if (string.IsNullOrWhiteSpace(pattern))
        {
            return null;
        }

        string keyword = pattern.Trim().ToLowerInvariant();
        if (keyword.Length is 0 or > 253)
        {
            return null;
        }

        foreach (char c in keyword)
        {
            bool allowed = (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c is '-' or '_' or '.';
            if (!allowed)
            {
                return null;
            }
        }

        return keyword;
    }

    private static CompiledMatcher CompileIp(IpCidrMatcherDefinition ip, MatcherCompilationContext context, string? ruleId, string path)
    {
        if (!Enum.IsDefined(ip.Subject))
        {
            context.Diagnostics.Error(PolicyDiagnosticCode.InvalidEnumValue, $"Undefined IP CIDR subject '{(int)ip.Subject}'.", ruleId: ruleId, matcherPath: path);
            return new InvalidMatcher("invalid IP subject");
        }

        if (!IpPrefix.TryParse(ip.Prefix, out IpPrefix? prefix))
        {
            context.Diagnostics.Error(
                PolicyDiagnosticCode.InvalidCidrPrefix,
                $"Invalid CIDR prefix '{ip.Prefix}'. Expected IPv4 or IPv6 address followed by /prefix length.",
                ruleId: ruleId,
                matcherPath: path);
            return new InvalidMatcher("invalid CIDR");
        }

        return new IpCidrMatcher(ip.Subject, prefix!);
    }

    private static CompiledMatcher CompilePort(PortRangeMatcherDefinition port, MatcherCompilationContext context, string? ruleId, string path)
    {
        if (!Enum.IsDefined(port.Subject))
        {
            context.Diagnostics.Error(PolicyDiagnosticCode.InvalidEnumValue, $"Undefined port subject '{(int)port.Subject}'.", ruleId: ruleId, matcherPath: path);
            return new InvalidMatcher("invalid port subject");
        }

        if (port.Start is < 0 or > 65535 || port.End is < 0 or > 65535 || port.Start > port.End)
        {
            context.Diagnostics.Error(
                PolicyDiagnosticCode.InvalidPortRange,
                $"Invalid port range {port.Start}-{port.End}; expected 0 <= start <= end <= 65535.",
                ruleId: ruleId,
                matcherPath: path);
            return new InvalidMatcher("invalid port range");
        }

        return new PortRangeMatcher(port.Subject, port.Start, port.End);
    }

    private static object? CompileDefinedEnum<T>(T value, MatcherCompilationContext context, string? ruleId, string path, string name)
        where T : struct, Enum
    {
        if (Enum.IsDefined(value))
        {
            return value;
        }

        context.Diagnostics.Error(
            PolicyDiagnosticCode.InvalidEnumValue,
            $"Undefined {name} value '{Convert.ToInt64(value, CultureInfo.InvariantCulture)}'.",
            ruleId: ruleId,
            matcherPath: path);
        return null;
    }

    private static CompiledMatcher CompileRuleSet(RuleSetMatcherDefinition reference, MatcherCompilationContext context, string? ruleId, string path)
    {
        string? id = reference.RuleSetId?.Trim();
        if (string.IsNullOrEmpty(id))
        {
            context.Diagnostics.Error(PolicyDiagnosticCode.RuleSetReferenceEmpty, "Rule-set reference requires a non-empty id.", ruleId: ruleId, ruleSetId: reference.RuleSetId, matcherPath: path);
            return new InvalidMatcher("empty ruleset reference");
        }

        if (id.Length > context.Limits.MaxIdentifierLength)
        {
            context.Diagnostics.Error(PolicyDiagnosticCode.InvalidIdentifier, $"Rule-set id exceeds the limit of {context.Limits.MaxIdentifierLength} characters.", ruleId: ruleId, ruleSetId: id, matcherPath: path);
            return new InvalidMatcher("ruleset id too long");
        }

        string? requiredVersion = string.IsNullOrWhiteSpace(reference.RequiredVersion) ? null : reference.RequiredVersion.Trim();
        if (context.RuleSets is null)
        {
            context.Diagnostics.Error(
                PolicyDiagnosticCode.RuleSetNotFound,
                $"Rule set '{id}' cannot be resolved because no rule-set catalog is configured.",
                ruleId: ruleId,
                ruleSetId: id,
                matcherPath: path);
            return new InvalidMatcher("ruleset catalog not configured");
        }

        RuleSetResolution? resolution;
        try
        {
            resolution = context.RuleSets.Resolve(id, requiredVersion);
        }
        catch (Exception ex)
        {
            context.Diagnostics.Error(
                PolicyDiagnosticCode.RuleSetCatalogError,
                $"Rule-set catalog failed for '{id}': {ex.GetType().Name}: {ex.Message}",
                ruleId: ruleId,
                ruleSetId: id,
                matcherPath: path);
            return new InvalidMatcher("ruleset catalog error");
        }

        if (resolution is null)
        {
            context.Diagnostics.Error(PolicyDiagnosticCode.RuleSetInvalidResolution, $"Rule-set catalog returned no resolution for '{id}'.", ruleId: ruleId, ruleSetId: id, matcherPath: path);
            return new InvalidMatcher("null ruleset resolution");
        }

        switch (resolution.Status)
        {
            case RuleSetResolutionStatus.Resolved:
                break;
            case RuleSetResolutionStatus.NotFound:
                context.Diagnostics.Error(PolicyDiagnosticCode.RuleSetNotFound, $"Rule set '{id}' was not found. {resolution.Message}".Trim(), ruleId: ruleId, ruleSetId: id, matcherPath: path);
                return new InvalidMatcher("ruleset not found");
            case RuleSetResolutionStatus.VersionMismatch:
                context.Diagnostics.Error(PolicyDiagnosticCode.RuleSetVersionMismatch, $"Rule set '{id}' version mismatch; required '{requiredVersion ?? "(any)"}', resolved '{resolution.ResolvedVersion ?? "unknown"}'. {resolution.Message}".Trim(), ruleId: ruleId, ruleSetId: id, matcherPath: path);
                return new InvalidMatcher("ruleset version mismatch");
            case RuleSetResolutionStatus.Unavailable:
                context.Diagnostics.Error(PolicyDiagnosticCode.RuleSetUnavailable, $"Rule set '{id}' is unavailable. {resolution.Message}".Trim(), ruleId: ruleId, ruleSetId: id, matcherPath: path);
                return new InvalidMatcher("ruleset unavailable");
            case RuleSetResolutionStatus.Unsupported:
                context.Diagnostics.Error(PolicyDiagnosticCode.RuleSetUnsupported, $"Rule set '{id}' is unsupported. {resolution.Message}".Trim(), ruleId: ruleId, ruleSetId: id, matcherPath: path);
                return new InvalidMatcher("ruleset unsupported");
            default:
                context.Diagnostics.Error(PolicyDiagnosticCode.RuleSetInvalidResolution, $"Rule-set catalog returned undefined status {(int)resolution.Status} for '{id}'.", ruleId: ruleId, ruleSetId: id, matcherPath: path);
                return new InvalidMatcher("invalid ruleset resolution status");
        }

        IRuleSetMatcher? matcher = resolution.Matcher;
        if (matcher is null)
        {
            context.Diagnostics.Error(PolicyDiagnosticCode.RuleSetInvalidResolution, $"Rule set '{id}' resolved without a matcher.", ruleId: ruleId, ruleSetId: id, matcherPath: path);
            return new InvalidMatcher("ruleset matcher missing");
        }

        string? resolvedVersion = string.IsNullOrWhiteSpace(resolution.ResolvedVersion) ? matcher.Version : resolution.ResolvedVersion;
        if (!string.Equals(matcher.Id, id, StringComparison.Ordinal) || string.IsNullOrWhiteSpace(resolvedVersion) || !string.Equals(matcher.Version, resolvedVersion, StringComparison.Ordinal))
        {
            context.Diagnostics.Error(
                PolicyDiagnosticCode.RuleSetInvalidResolution,
                $"Rule set '{id}' resolution is inconsistent (matcher id '{matcher.Id}', version '{matcher.Version}', resolved version '{resolvedVersion ?? "(null)"}').",
                ruleId: ruleId,
                ruleSetId: id,
                matcherPath: path);
            return new InvalidMatcher("inconsistent ruleset resolution");
        }

        if (requiredVersion is not null && !string.Equals(requiredVersion, resolvedVersion, StringComparison.Ordinal))
        {
            context.Diagnostics.Error(
                PolicyDiagnosticCode.RuleSetVersionMismatch,
                $"Rule set '{id}' requires version '{requiredVersion}' but resolved '{resolvedVersion}'.",
                ruleId: ruleId,
                ruleSetId: id,
                matcherPath: path);
            return new InvalidMatcher("ruleset version mismatch");
        }

        return new RuleSetMatcher(id, resolvedVersion, matcher);
    }
}
