using System.Collections.Immutable;
using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Text.RegularExpressions;
using TsubasaSharp.SplitTun.Addressing;
using TsubasaSharp.SplitTun.Platform;
using TsubasaSharp.Tun.Linux;

namespace TsubasaSharp.Tun.Platform;

/// <summary>
/// Linux iproute2 adapter for the platform-neutral SplitTun plan. It owns only a dedicated capture routing table,
/// its capture routes, bypass policy rules to the main table, and a final dispatch rule to the capture table.
/// Prepare performs read-only collision checks. Write applies or removes one journaled resource idempotently and
/// throws instead of overwriting foreign state. No main-table route is added or replaced. This adapter does not
/// create the TUN device, write DNS settings, or make the journal durable; callers supply a journal store and a
/// serialized writer. All commands use an absolute ip executable path and an argument vector without a shell.
/// </summary>
public sealed class LinuxTunPlatformBackend : ITunPlatformBackend
{
    private const string LinkMtuArea = "linux.link.mtu";
    private const string LinkStateArea = "linux.link.state";
    private const string AddressArea = "linux.address";
    private const string RouteArea = "linux.route";
    private const string RuleArea = "linux.rule";
    private const int MaximumRulePriority = 32765;
    private const string DefaultIpPath = "/usr/sbin/ip";

    private static readonly Regex LinkMtuPattern = new(@"\smtu\s+(?<mtu>\d+)(?:\s|$)", RegexOptions.CultureInvariant);
    private static readonly Regex LinkFlagsPattern = new(@"<(?<flags>[^>]*)>", RegexOptions.CultureInvariant);
    private static readonly Regex TunKindPattern = new(@"\btun\s+type\s+tun\b", RegexOptions.CultureInvariant);
    private static readonly Regex AddressPattern = new(@"(?<![A-Za-z0-9_])inet6?\s+(?<prefix>[0-9A-Fa-f:.]+/\d+)", RegexOptions.CultureInvariant);
    private static readonly Regex RuleLinePattern = new(@"^\s*(?<priority>\d+):\s*(?<body>.*?)\s*$", RegexOptions.CultureInvariant);
    private static readonly Regex WhitespacePattern = new(@"\s+", RegexOptions.CultureInvariant);

    private readonly ICommandRunner _runner;
    private readonly string _ipPath;
    private readonly LinuxPlatformOptions _options;

    public LinuxTunPlatformBackend(string ipExecutablePath = DefaultIpPath, LinuxPlatformOptions? options = null)
        : this(CreateSystemBackend(ipExecutablePath, options))
    {
    }

    private LinuxTunPlatformBackend((ICommandRunner Runner, string Path, LinuxPlatformOptions Options) setup)
        : this(setup.Runner, setup.Path, setup.Options)
    {
    }

    internal LinuxTunPlatformBackend(ICommandRunner runner, string ipExecutablePath = DefaultIpPath, LinuxPlatformOptions? options = null)
    {
        ArgumentNullException.ThrowIfNull(runner);
        if (string.IsNullOrEmpty(ipExecutablePath) || ipExecutablePath[0] != '/' || ipExecutablePath.Any(char.IsControl))
        {
            throw new ArgumentException("The ip executable path must be an absolute POSIX path.", nameof(ipExecutablePath));
        }
        LinuxPlatformOptions validated = options ?? new LinuxPlatformOptions();
        validated.Validate();
        _runner = runner;
        _ipPath = ipExecutablePath;
        _options = validated;
    }

    private static (ICommandRunner, string, LinuxPlatformOptions) CreateSystemBackend(string path, LinuxPlatformOptions? options)
    {
        if (!OperatingSystem.IsLinux())
        {
            throw new PlatformNotSupportedException("The Linux iproute2 TUN platform backend is implemented only for Linux; other operating systems are explicitly unsupported.");
        }
        LinuxPlatformOptions validated = options ?? new LinuxPlatformOptions();
        validated.Validate();
        return (new SystemCommandRunner(), path, validated);
    }

    internal static LinuxTunPlatformBackend CreateForTesting(ICommandRunner runner, string ipExecutablePath = DefaultIpPath, LinuxPlatformOptions? options = null)
        => new(runner, ipExecutablePath, options);

    public string PlatformId => "linux-tun";

    public async ValueTask<PlatformChangeSet> PrepareAsync(PlatformTunPlan plan, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(plan);
        cancellationToken.ThrowIfCancellationRequested();
        TunInterfaceRequest requestedInterface = plan.Interface;
        ValidateInterfaceRequest(requestedInterface);
        string interfaceName = requestedInterface.Name;
        ImmutableArray<PlatformResourceChange>.Builder changes = ImmutableArray.CreateBuilder<PlatformResourceChange>();

        LinkSnapshot? link = await ReadLinkAsync(interfaceName, cancellationToken).ConfigureAwait(false);
        if (link is null)
        {
            throw new LinuxPlatformBackendException("link.required", $"The requested TUN link '{interfaceName}' does not exist. Create and attach the Linux TUN device before preparing a transaction.");
        }
        if (!link.IsTun)
        {
            throw new LinuxPlatformBackendException("link.kind", $"The link '{interfaceName}' is not a Linux TUN link (expected 'tun type tun'). Refusing to configure a foreign link kind.");
        }
        changes.Add(Change(LinkMtuKey(interfaceName), requestedInterface.Mtu.ToString(CultureInfo.InvariantCulture)));
        changes.Add(Change(LinkStateKey(interfaceName), "up"));

        await AddAddressChangeAsync(changes, requestedInterface.IPv4Address, 4, interfaceName, cancellationToken).ConfigureAwait(false);
        await AddAddressChangeAsync(changes, requestedInterface.IPv6Address, 6, interfaceName, cancellationToken).ConfigureAwait(false);

        List<int> captureFamilies = new();
        foreach (int family in new[] { 4, 6 })
        {
            PlatformRouteRequirement[] capture = plan.CaptureRoutes.Where(route => FamilyCode(route.Prefix.Family) == family).ToArray();
            if (capture.Length == 0)
            {
                continue;
            }
            foreach (PlatformRouteRequirement route in capture)
            {
                if (route.Purpose != PlatformRoutePurpose.Capture)
                {
                    throw new ArgumentException("CaptureRoutes contains a requirement whose purpose is not Capture.", nameof(plan));
                }
                ValidatePrefixFamily(route.Prefix, family, nameof(plan));
            }
            if (capture.Select(route => route.Prefix).Distinct().Count() != capture.Length)
            {
                throw new ArgumentException("CaptureRoutes contains duplicate prefixes for one address family.", nameof(plan));
            }
            // A freshly created network namespace has no capture FIB table yet. Linux returns exit code 2
            // with the exact "FIB table does not exist" diagnostic for that read; treat only that exact
            // missing-table result as empty so a first apply can create the table. Every other ip failure
            // (permission, parse, netlink error) still fails closed.
            CommandResult existingTableResult = await RunIpRawAsync(family, new[] { "-o", "route", "show", "table", TableText }, cancellationToken).ConfigureAwait(false);
            string existingTable;
            if (existingTableResult.ExitCode != 0)
            {
                if (!IsMissingFibTableMessage(existingTableResult))
                    throw CommandFailure("route.inspect", existingTableResult);
                existingTable = string.Empty;
            }
            else
            {
                existingTable = existingTableResult.StandardOutput;
            }
            if (!string.IsNullOrWhiteSpace(existingTable))
            {
                throw new LinuxPlatformBackendException("route.collision", $"The dedicated capture table {TableText} is not empty. Refusing to reuse foreign or unrecovered routes.");
            }
            foreach (PlatformRouteRequirement route in capture)
            {
                PlatformResourceKey key = RouteKey(family, TableText, route.Prefix, interfaceName);
                changes.Add(Change(key, RouteValue(route.Prefix, interfaceName, TableText)));
            }
            captureFamilies.Add(family);
        }

        foreach (int family in captureFamilies)
        {
            IReadOnlyList<PolicyRule> existingRules = ParseRules(await RunIpCheckedAsync(family, new[] { "-o", "rule", "show" }, "rule.inspect", cancellationToken).ConfigureAwait(false));
            if (existingRules.Any(rule => RuleReferencesLookup(rule, TableText, interfaceName)))
            {
                throw new LinuxPlatformBackendException("rule.collision", $"An existing IPv{family} policy rule already references the dedicated capture routing table {TableText} or TUN link; refusing to share ownership.");
            }
            PlatformRouteRequirement[] bypass = plan.BypassRoutes.Where(route => FamilyCode(route.Prefix.Family) == family).ToArray();
            foreach (PlatformRouteRequirement route in bypass)
            {
                if (route.Purpose != PlatformRoutePurpose.Bypass)
                {
                    throw new ArgumentException("BypassRoutes contains a requirement whose purpose is not Bypass.", nameof(plan));
                }
                ValidatePrefixFamily(route.Prefix, family, nameof(plan));
            }
            if (bypass.Length > _options.DispatchRulePriority - _options.BypassRuleBasePriority)
            {
                throw new LinuxPlatformBackendException("options.priority", $"IPv{family} needs {bypass.Length} bypass rules; the configured priority gap before dispatch is too small.");
            }
            if (existingRules.Any(rule => rule.Priority == _options.DispatchRulePriority))
            {
                throw new LinuxPlatformBackendException("rule.collision", $"A foreign IPv{family} policy rule already occupies the dispatch priority {_options.DispatchRulePriority}.");
            }
            IReadOnlyList<IpPrefix> mainHijacks = await ReadMainRoutesUsingLinkAsync(family, interfaceName, cancellationToken).ConfigureAwait(false);
            foreach (PlatformRouteRequirement route in bypass)
            {
                if (IpPrefixMath.Intersect(mainHijacks, new[] { route.Prefix }).Length != 0)
                {
                    throw new LinuxPlatformBackendException("route.main-collision", $"The main table already routes part of bypass prefix {route.Prefix} through the target link '{interfaceName}'. Refusing to prepare an unsafe plan.");
                }
            }
            for (int index = 0; index < bypass.Length; index++)
            {
                int priority = checked(_options.BypassRuleBasePriority + index);
                if (existingRules.Any(rule => rule.Priority == priority))
                {
                    throw new LinuxPlatformBackendException("rule.collision", $"A foreign IPv{family} policy rule already occupies bypass priority {priority}.");
                }
                PlatformResourceKey key = RuleKey(family, priority, bypass[index].Prefix, "lookup", "main");
                changes.Add(Change(key, RuleValue(family, priority, bypass[index].Prefix, "lookup", "main")));
            }
            // The dispatch rule is deliberately last: capture must become active only after every bypass rule is installed.
            PlatformResourceKey dispatchKey = RuleKey(family, _options.DispatchRulePriority, null, "lookup", TableText);
            changes.Add(Change(dispatchKey, RuleValue(family, _options.DispatchRulePriority, null, "lookup", TableText)));
        }

        return new PlatformChangeSet
        {
            Description = $"Linux TUN plan for '{interfaceName}' using capture table {TableText} (IPv4 captures: {plan.CaptureRoutes.Count(route => route.Prefix.IsIPv4)}; IPv6 captures: {plan.CaptureRoutes.Count(route => route.Prefix.IsIPv6)}; bypass requirements: {plan.BypassRoutes.Length}).",
            Changes = changes.ToImmutable(),
        };
    }

    public async ValueTask<string?> ReadAsync(PlatformResourceKey key, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        if (key.Area == LinkMtuArea)
        {
            LinuxInterfaceName.Validate(key.Name, nameof(key));
            LinkSnapshot? link = await ReadLinkAsync(key.Name, cancellationToken).ConfigureAwait(false);
            return link?.Mtu.ToString(CultureInfo.InvariantCulture);
        }
        if (key.Area == LinkStateArea)
        {
            LinuxInterfaceName.Validate(key.Name, nameof(key));
            LinkSnapshot? link = await ReadLinkAsync(key.Name, cancellationToken).ConfigureAwait(false);
            return link?.State;
        }
        if (key.Area == AddressArea)
        {
            AddressResource resource = ParseAddressKey(key);
            return await ReadAddressValueAsync(resource.Family, resource.InterfaceName, cancellationToken).ConfigureAwait(false);
        }
        if (key.Area == RouteArea)
        {
            RouteResource resource = ParseRouteKey(key);
            return await ReadRouteValueAsync(resource, cancellationToken).ConfigureAwait(false);
        }
        if (key.Area == RuleArea)
        {
            RuleResource resource = ParseRuleKey(key);
            return await ReadRuleValueAsync(resource, cancellationToken).ConfigureAwait(false);
        }
        throw new ArgumentException($"Unknown Linux TUN platform resource key '{key}'.", nameof(key));
    }

    public async ValueTask WriteAsync(PlatformResourceKey key, string? value, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        if (key.Area == LinkMtuArea)
        {
            LinuxInterfaceName.Validate(key.Name, nameof(key));
            await WriteLinkMtuAsync(key.Name, value, cancellationToken).ConfigureAwait(false);
            return;
        }
        if (key.Area == LinkStateArea)
        {
            LinuxInterfaceName.Validate(key.Name, nameof(key));
            await WriteLinkStateAsync(key.Name, value, cancellationToken).ConfigureAwait(false);
            return;
        }
        if (key.Area == AddressArea)
        {
            await WriteAddressAsync(ParseAddressKey(key), value, cancellationToken).ConfigureAwait(false);
            return;
        }
        if (key.Area == RouteArea)
        {
            await WriteRouteAsync(ParseRouteKey(key), value, cancellationToken).ConfigureAwait(false);
            return;
        }
        if (key.Area == RuleArea)
        {
            await WriteRuleAsync(ParseRuleKey(key), value, cancellationToken).ConfigureAwait(false);
            return;
        }
        throw new ArgumentException($"Unknown Linux TUN platform resource key '{key}'.", nameof(key));
    }

    private async ValueTask WriteLinkMtuAsync(string interfaceName, string? value, CancellationToken cancellationToken)
    {
        if (!int.TryParse(value, NumberStyles.None, CultureInfo.InvariantCulture, out int mtu) || mtu is < 576 or > 65535)
        {
            throw new LinuxPlatformBackendException("write.mtu", $"Link MTU resource '{interfaceName}' requires a decimal MTU between 576 and 65535; observed value '{value ?? "<null>"}'.");
        }
        LinkSnapshot? current = await ReadLinkAsync(interfaceName, cancellationToken).ConfigureAwait(false);
        if (current is null)
        {
            throw new LinuxPlatformBackendException("write.mtu", $"Cannot set MTU: link '{interfaceName}' does not exist.");
        }
        if (current.Mtu == mtu)
        {
            return;
        }
        await RunIpCheckedAsync(null, new[] { "link", "set", "dev", interfaceName, "mtu", mtu.ToString(CultureInfo.InvariantCulture) }, "link.mtu", cancellationToken).ConfigureAwait(false);
    }

    private async ValueTask WriteLinkStateAsync(string interfaceName, string? value, CancellationToken cancellationToken)
    {
        if (value is not ("up" or "down"))
        {
            throw new LinuxPlatformBackendException("write.link-state", $"Link state resource '{interfaceName}' accepts only 'up' or 'down'; observed value '{value ?? "<null>"}'.");
        }
        LinkSnapshot? current = await ReadLinkAsync(interfaceName, cancellationToken).ConfigureAwait(false);
        if (current is null)
        {
            throw new LinuxPlatformBackendException("write.link-state", $"Cannot set link state: link '{interfaceName}' does not exist.");
        }
        if (current.State == value)
        {
            return;
        }
        await RunIpCheckedAsync(null, new[] { "link", "set", "dev", interfaceName, value }, "link.state", cancellationToken).ConfigureAwait(false);
    }

    private async ValueTask WriteAddressAsync(AddressResource resource, string? value, CancellationToken cancellationToken)
    {
        string expected = resource.Prefix.ToString();
        string? current = await ReadAddressValueAsync(resource.Family, resource.InterfaceName, cancellationToken).ConfigureAwait(false);
        if (value is null)
        {
            if (current is null)
            {
                return;
            }
            if (!string.Equals(current, expected, StringComparison.Ordinal))
            {
                throw new LinuxPlatformBackendException("write.address-collision", $"Cannot remove interface address for '{resource.InterfaceName}': actual IPv{resource.Family} address state '{current}' does not match the journaled resource '{expected}'.");
            }
            await RunIpCheckedAsync(resource.Family, new[] { "addr", "del", expected, "dev", resource.InterfaceName }, "address.delete", cancellationToken).ConfigureAwait(false);
            return;
        }
        if (!string.Equals(value, expected, StringComparison.Ordinal))
        {
            throw new LinuxPlatformBackendException("write.address", $"Address resource requires value '{expected}'; observed '{value}'.");
        }
        if (current is not null)
        {
            if (string.Equals(current, expected, StringComparison.Ordinal))
            {
                return;
            }
            throw new LinuxPlatformBackendException("write.address-collision", $"Cannot add {expected} to '{resource.InterfaceName}': existing IPv{resource.Family} address state '{current}' requires manual reconciliation.");
        }
        await RunIpCheckedAsync(resource.Family, new[] { "addr", "replace", expected, "dev", resource.InterfaceName }, "address.set", cancellationToken).ConfigureAwait(false);
    }

    private async ValueTask WriteRouteAsync(RouteResource resource, string? value, CancellationToken cancellationToken)
    {
        string expected = RouteValue(resource.Prefix, resource.InterfaceName, resource.Table.ToString(CultureInfo.InvariantCulture));
        string? current = await ReadRouteValueAsync(resource, cancellationToken).ConfigureAwait(false);
        if (value is null)
        {
            if (current is null)
            {
                return;
            }
            if (!string.Equals(current, expected, StringComparison.Ordinal))
            {
                throw new LinuxPlatformBackendException("write.route-collision", $"Cannot remove capture route '{resource.Prefix}': actual state '{current}' does not match the journaled resource '{expected}'.");
            }
            await RunIpCheckedAsync(resource.Family, new[] { "route", "del", resource.Prefix.ToString(), "dev", resource.InterfaceName, "table", resource.Table.ToString(CultureInfo.InvariantCulture) }, "route.delete", cancellationToken).ConfigureAwait(false);
            return;
        }
        if (!string.Equals(value, expected, StringComparison.Ordinal))
        {
            throw new LinuxPlatformBackendException("write.route", $"Route resource requires value '{expected}'; observed '{value}'.");
        }
        if (current is not null)
        {
            if (string.Equals(current, expected, StringComparison.Ordinal))
            {
                return;
            }
            throw new LinuxPlatformBackendException("write.route-collision", $"Cannot install capture route '{resource.Prefix}': existing route state '{current}' requires manual reconciliation.");
        }
        await RunIpCheckedAsync(resource.Family, new[] { "route", "replace", resource.Prefix.ToString(), "dev", resource.InterfaceName, "table", resource.Table.ToString(CultureInfo.InvariantCulture) }, "route.set", cancellationToken).ConfigureAwait(false);
    }

    private async ValueTask WriteRuleAsync(RuleResource resource, string? value, CancellationToken cancellationToken)
    {
        string expected = RuleValue(resource.Family, resource.Priority, resource.Selector, resource.Action, resource.Target);
        // Rules journaled by earlier builds carry CIDR host selectors (for example /32 or /128); accept
        // that spelling when it denotes the same rule, but compare and read back in the kernel's canonical
        // form where host prefix lengths are omitted.
        string? normalizedValue = value is null ? null : NormalizeRuleBody(value, resource.Family);
        string? current = await ReadRuleValueAsync(resource, cancellationToken).ConfigureAwait(false);
        if (normalizedValue is null)
        {
            if (current is null)
            {
                return;
            }
            if (!string.Equals(current, expected, StringComparison.Ordinal))
            {
                throw new LinuxPlatformBackendException("write.rule-collision", $"Cannot remove IPv{resource.Family} policy rule at priority {resource.Priority}: actual state '{current}' does not match the journaled resource '{expected}'.");
            }
            await RunIpCheckedAsync(resource.Family, new[] { "rule", "del", "priority", resource.Priority.ToString(CultureInfo.InvariantCulture) }, "rule.delete", cancellationToken).ConfigureAwait(false);
            return;
        }
        if (!string.Equals(normalizedValue, expected, StringComparison.Ordinal))
        {
            throw new LinuxPlatformBackendException("write.rule", $"Policy rule resource requires value '{expected}'; observed '{value}'.");
        }
        if (current is not null)
        {
            if (string.Equals(current, expected, StringComparison.Ordinal))
            {
                return;
            }
            throw new LinuxPlatformBackendException("write.rule-collision", $"Cannot install IPv{resource.Family} policy rule at priority {resource.Priority}: existing rule '{current}' requires manual reconciliation.");
        }
        List<string> arguments = new() { "rule", "add", "priority", resource.Priority.ToString(CultureInfo.InvariantCulture) };
        if (resource.Selector is not null)
        {
            arguments.Add("to");
            arguments.Add(resource.Selector.Value.ToString());
        }
        arguments.Add("lookup");
        arguments.Add(resource.Target);
        await RunIpCheckedAsync(resource.Family, arguments.ToArray(), "rule.add", cancellationToken).ConfigureAwait(false);
    }

    private async ValueTask AddAddressChangeAsync(ImmutableArray<PlatformResourceChange>.Builder changes, IPAddress? address, int family, string interfaceName, CancellationToken cancellationToken)
    {
        if (address is null)
        {
            return;
        }
        IpPrefix prefix = family == 4 ? IpPrefix.Create(address, 32) : IpPrefix.Create(address, 128);
        if (FamilyCode(prefix.Family) != family)
        {
            throw new ArgumentException($"The requested IPv{family} TUN interface address is not of the expected family.", nameof(address));
        }
        string expected = prefix.ToString();
        string? existing = await ReadAddressValueAsync(family, interfaceName, cancellationToken).ConfigureAwait(false);
        if (existing is not null)
        {
            throw new LinuxPlatformBackendException("address.collision", $"The TUN link '{interfaceName}' already has IPv{family} address state '{existing}'. Refusing to adopt or replace an existing interface address.");
        }
        changes.Add(Change(AddressKey(family, interfaceName, prefix), expected));
    }

    private async ValueTask<LinkSnapshot?> ReadLinkAsync(string interfaceName, CancellationToken cancellationToken)
    {
        CommandResult result = await RunIpRawAsync(null, new[] { "-d", "-o", "link", "show", "dev", interfaceName }, cancellationToken).ConfigureAwait(false);
        if (result.ExitCode != 0)
        {
            if (IsMissingLinkMessage(result.StandardError))
            {
                return null;
            }
            throw CommandFailure("link.inspect", result);
        }
        string output = result.StandardOutput;
        Match mtuMatch = LinkMtuPattern.Match(output);
        Match flagsMatch = LinkFlagsPattern.Match(output);
        if (!mtuMatch.Success || !int.TryParse(mtuMatch.Groups["mtu"].ValueSpan, NumberStyles.None, CultureInfo.InvariantCulture, out int mtu) || mtu is < 576 or > 65535 || !flagsMatch.Success)
        {
            throw new LinuxPlatformBackendException("link.inspect", $"Could not parse the Linux link snapshot for '{interfaceName}' from ip output.");
        }
        bool isUp = flagsMatch.Groups["flags"].Value.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).Contains("UP", StringComparer.Ordinal);
        return new LinkSnapshot(mtu, isUp ? "up" : "down", TunKindPattern.IsMatch(output));
    }

    private async ValueTask<string?> ReadAddressValueAsync(int family, string interfaceName, CancellationToken cancellationToken)
    {
        string output = await RunIpCheckedAsync(family, new[] { "-o", "addr", "show", "dev", interfaceName }, "address.inspect", cancellationToken).ConfigureAwait(false);
        List<string> values = new();
        foreach (Match match in AddressPattern.Matches(output))
        {
            if (IpPrefix.TryParse(match.Groups["prefix"].Value, out IpPrefix prefix) && FamilyCode(prefix.Family) == family)
            {
                // Linux may assign an IPv6 link-local prefix (fe80::/10) automatically when a TUN link comes up.
                // It is kernel-managed state, not a lease/user address: ignore it for collision checks and never
                // plan or execute its removal.
                if (IsKernelManagedIpv6LinkLocal(prefix))
                {
                    continue;
                }
                values.Add(prefix.ToString());
            }
        }
        return values.Count == 0 ? null : string.Join(",", values);
    }

    private static bool IsKernelManagedIpv6LinkLocal(IpPrefix prefix)
        => prefix.IsIPv6 && prefix.Network.IsIPv6LinkLocal;

    private async ValueTask<string?> ReadRouteValueAsync(RouteResource resource, CancellationToken cancellationToken)
    {
        CommandResult result = await RunIpRawAsync(resource.Family, new[] { "-o", "route", "show", "table", resource.Table.ToString(CultureInfo.InvariantCulture) }, cancellationToken).ConfigureAwait(false);
        string output;
        if (result.ExitCode != 0)
        {
            if (!IsMissingFibTableMessage(result))
                throw CommandFailure("route.inspect", result);
            output = string.Empty;
        }
        else
        {
            output = result.StandardOutput;
        }
        List<string> matching = new();
        foreach (string line in SplitLines(output))
        {
            string[] tokens = SerializeFields(line);
            if (tokens.Length == 0 || !TryParseRouteDestination(tokens[0], resource.Family, out IpPrefix destination) || destination != resource.Prefix)
            {
                continue;
            }
            if (tokens.Length >= 3 && tokens[1] == "dev" && tokens[2] == resource.InterfaceName)
            {
                matching.Add(RouteValue(resource.Prefix, resource.InterfaceName, resource.Table.ToString(CultureInfo.InvariantCulture)));
            }
            else
            {
                matching.Add(line.Trim());
            }
        }
        return matching.Count == 0 ? null : string.Join(" || ", matching);
    }

    private async ValueTask<IReadOnlyList<IpPrefix>> ReadMainRoutesUsingLinkAsync(int family, string interfaceName, CancellationToken cancellationToken)
    {
        string output = await RunIpCheckedAsync(family, new[] { "-o", "route", "show", "table", "main" }, "route.main-inspect", cancellationToken).ConfigureAwait(false);
        List<IpPrefix> destinations = new();
        foreach (string line in SplitLines(output))
        {
            string[] tokens = SerializeFields(line);
            if (tokens.Length == 0 || !TryParseRouteDestination(tokens[0], family, out IpPrefix destination))
            {
                continue;
            }
            for (int index = 1; index + 1 < tokens.Length; index++)
            {
                if (tokens[index] == "dev" && tokens[index + 1] == interfaceName)
                {
                    destinations.Add(destination);
                    break;
                }
            }
        }
        return destinations;
    }

    private async ValueTask<string?> ReadRuleValueAsync(RuleResource resource, CancellationToken cancellationToken)
    {
        string output = await RunIpCheckedAsync(resource.Family, new[] { "-o", "rule", "show" }, "rule.inspect", cancellationToken).ConfigureAwait(false);
        IReadOnlyList<PolicyRule> rules = ParseRules(output);
        string[] matching = rules.Where(rule => rule.Priority == resource.Priority).Select(rule => rule.Body).ToArray();
        return matching.Length == 0 ? null : string.Join(" || ", matching.Select(body => NormalizeRuleBody(body, resource.Family)));
    }

    private async ValueTask<CommandResult> RunIpRawAsync(int? family, IReadOnlyList<string> arguments, CancellationToken cancellationToken)
    {
        ImmutableArray<string>.Builder builder = ImmutableArray.CreateBuilder<string>(arguments.Count + 1);
        if (family is 4 or 6)
        {
            builder.Add("-" + family.Value.ToString(CultureInfo.InvariantCulture));
        }
        builder.AddRange(arguments);
        CommandRequest request = new(_ipPath, builder.ToImmutable());
        return await _runner.RunAsync(request, cancellationToken).ConfigureAwait(false);
    }

    private async ValueTask<string> RunIpCheckedAsync(int? family, IReadOnlyList<string> arguments, string operation, CancellationToken cancellationToken)
    {
        CommandResult result = await RunIpRawAsync(family, arguments, cancellationToken).ConfigureAwait(false);
        if (result.ExitCode != 0)
        {
            throw CommandFailure(operation, result);
        }
        return result.StandardOutput;
    }

    private static LinuxPlatformBackendException CommandFailure(string operation, CommandResult result)
    {
        string error = result.StandardError.Trim();
        string output = result.StandardOutput.Trim();
        string detail = string.IsNullOrEmpty(error) ? output : error;
        if (detail.Length > 600)
        {
            detail = detail[..600] + "...";
        }
        return new LinuxPlatformBackendException(operation, $"Linux ip command for '{operation}' exited with code {result.ExitCode}: {detail}", result.ExitCode);
    }

    private static bool IsMissingLinkMessage(string stderr)
    {
        return stderr.Contains("does not exist", StringComparison.OrdinalIgnoreCase)
            || stderr.Contains("Cannot find device", StringComparison.OrdinalIgnoreCase)
            || stderr.Contains("No such device", StringComparison.OrdinalIgnoreCase);
    }

    private static bool IsMissingFibTableMessage(CommandResult result)
    {
        string combined = result.StandardError + "\n" + result.StandardOutput;
        return combined.Contains("FIB table does not exist", StringComparison.OrdinalIgnoreCase);
    }

    private static IReadOnlyList<PolicyRule> ParseRules(string output)
    {
        List<PolicyRule> rules = new();
        foreach (string line in SplitLines(output))
        {
            Match match = RuleLinePattern.Match(line);
            if (!match.Success || !int.TryParse(match.Groups["priority"].ValueSpan, NumberStyles.None, CultureInfo.InvariantCulture, out int priority))
            {
                throw new LinuxPlatformBackendException("rule.inspect", $"Could not parse a Linux policy rule line from ip output: '{line.Trim()}'.");
            }
            rules.Add(new PolicyRule(priority, WhitespacePattern.Replace(match.Groups["body"].Value.Trim(), " ")));
        }
        return rules;
    }

    private bool RuleReferencesLookup(PolicyRule rule, string lookup, string interfaceName)
    {
        string[] tokens = rule.Body.Split(' ', StringSplitOptions.RemoveEmptyEntries);
        for (int index = 0; index + 1 < tokens.Length; index++)
        {
            if (tokens[index] == "lookup" && (tokens[index + 1] == lookup || tokens[index + 1] == interfaceName))
            {
                return true;
            }
        }
        return false;
    }

    private static IEnumerable<string> SplitLines(string output)
    {
        return output.Split(new[] { '\n', '\r' }, StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
    }

    private static string[] SerializeFields(string line)
    {
        return line.Split(new[] { ' ', '\t' }, StringSplitOptions.RemoveEmptyEntries);
    }

    private static bool TryParseRouteDestination(string token, int family, out IpPrefix destination)
    {
        if (token == "default")
        {
            destination = family == 4 ? IpPrefix.IPv4All : IpPrefix.IPv6All;
            return true;
        }
        if (TryParseKernelAddressOrPrefix(token, family, out destination))
            return true;
        destination = default;
        return false;
    }

    // iproute2 prints host destinations and policy-rule selectors without a prefix length: IPv4 /32 and
    // IPv6 /128 appear as a bare address (for example '255.255.255.255' or '2606:4700:4700::1111').
    // Accept both that kernel-canonical spelling and CIDR when parsing command output, but require an
    // address family to avoid adopting a malformed or cross-family token.
    private static bool TryParseKernelAddressOrPrefix(string token, int family, out IpPrefix prefix)
    {
        if (token.Contains('/', StringComparison.Ordinal))
        {
            if (IpPrefix.TryParse(token, out prefix) && FamilyCode(prefix.Family) == family)
                return true;
            prefix = default;
            return false;
        }
        if (token.Contains('%', StringComparison.Ordinal)
            || (!token.Contains('.', StringComparison.Ordinal) && !token.Contains(':', StringComparison.Ordinal)))
        {
            prefix = default;
            return false;
        }
        if (IPAddress.TryParse(token, out IPAddress? address) && FamilyCode(address.AddressFamily) == family)
        {
            prefix = IpPrefix.Create(address, family == 4 ? 32 : 128);
            return true;
        }
        prefix = default;
        return false;
    }

    private static PlatformResourceChange Change(PlatformResourceKey key, string value)
    {
        return new PlatformResourceChange { Key = key, Value = value };
    }

    private PlatformResourceKey LinkMtuKey(string interfaceName) => new(LinkMtuArea, interfaceName);
    private PlatformResourceKey LinkStateKey(string interfaceName) => new(LinkStateArea, interfaceName);
    private string TableText => _options.CaptureTable.ToString(CultureInfo.InvariantCulture);

    private PlatformResourceKey AddressKey(int family, string interfaceName, IpPrefix prefix)
        => new(AddressArea, $"{family}|{interfaceName}|{prefix}");

    private PlatformResourceKey RouteKey(int family, string table, IpPrefix prefix, string interfaceName)
        => new(RouteArea, $"{family}|{table}|{prefix}|{interfaceName}");

    private PlatformResourceKey RuleKey(int family, int priority, IpPrefix? selector, string action, string target)
        => new(RuleArea, $"{family}|{priority}|{(selector is null ? "all" : selector.Value.ToString())}|{action}|{target}");

    private static string RouteValue(IpPrefix prefix, string interfaceName, string table)
        => $"{prefix} dev {interfaceName} table {table}";

    private static string RuleValue(int family, int priority, IpPrefix? selector, string action, string target)
    {
        _ = family;
        _ = priority;
        // Match iproute2's canonical text: a destination of all addresses omits 'to', and host
        // selectors (/32 IPv4, /128 IPv6) print as a bare address without the prefix length.
        if (selector is null || selector.Value.PrefixLength == 0)
            return $"from all {action} {target}";
        return $"from all to {CanonicalRuleSelector(selector.Value)} {action} {target}";
    }

    private static string CanonicalRuleSelector(IpPrefix selector)
        => selector.HostBitLength == 0 ? selector.Network.ToString() : selector.ToString();

    // Normalize a policy-rule body read from iproute2 or a journal to the same canonical spelling.
    // Only the selector token after 'to' is rewritten; foreign selectors, marks and actions stay intact
    // so a mismatched rule is still rejected instead of being treated as our own.
    private static string NormalizeRuleBody(string body, int family)
    {
        string[] tokens = SerializeFields(body);
        List<string> normalized = new(tokens.Length);
        for (int index = 0; index < tokens.Length; index++)
        {
            string token = tokens[index];
            if (token == "to" && index + 1 < tokens.Length)
            {
                string selectorToken = tokens[index + 1];
                if (selectorToken == "all")
                {
                    index++;
                    continue;
                }
                if (TryParseKernelAddressOrPrefix(selectorToken, family, out IpPrefix selector))
                {
                    if (selector.PrefixLength != 0)
                    {
                        normalized.Add("to");
                        normalized.Add(CanonicalRuleSelector(selector));
                    }
                    index++;
                    continue;
                }
            }
            normalized.Add(token);
        }
        return string.Join(' ', normalized);
    }

    private static void ValidatePrefixFamily(IpPrefix prefix, int family, string parameterName)
    {
        if (FamilyCode(prefix.Family) != family)
        {
            throw new ArgumentException($"A prefix '{prefix}' has the wrong address family.", parameterName);
        }
    }

    private static void ValidateInterfaceRequest(TunInterfaceRequest request)
    {
        LinuxInterfaceName.Validate(request.Name, nameof(request));
        if (request.Mtu is < 576 or > 65535)
        {
            throw new ArgumentOutOfRangeException(nameof(request), request.Mtu, "The TUN interface MTU must be between 576 and 65535.");
        }
        if (request.IPv4Address is not null && request.IPv4Address.AddressFamily != AddressFamily.InterNetwork)
        {
            throw new ArgumentException("The TUN interface IPv4 address is not an IPv4 address.", nameof(request));
        }
        if (request.IPv6Address is not null && request.IPv6Address.AddressFamily != AddressFamily.InterNetworkV6)
        {
            throw new ArgumentException("The TUN interface IPv6 address is not a native IPv6 address.", nameof(request));
        }
    }

    private static int FamilyCode(AddressFamily family)
    {
        return family switch
        {
            AddressFamily.InterNetwork => 4,
            AddressFamily.InterNetworkV6 => 6,
            _ => 0,
        };
    }

    private AddressResource ParseAddressKey(PlatformResourceKey key)
    {
        string[] parts = key.Name.Split('|');
        if (parts.Length != 3 || !int.TryParse(parts[0], NumberStyles.None, CultureInfo.InvariantCulture, out int family) || family is not (4 or 6))
        {
            throw new ArgumentException($"Malformed Linux address resource key '{key}'.", nameof(key));
        }
        LinuxInterfaceName.Validate(parts[1], nameof(key));
        if (!IpPrefix.TryParse(parts[2], out IpPrefix prefix) || prefix.ToString() != parts[2] || FamilyCode(prefix.Family) != family || prefix.HostBitLength != 0)
        {
            throw new ArgumentException($"Malformed Linux address resource key '{key}': a canonical host prefix of the key family is required.", nameof(key));
        }
        return new AddressResource(family, parts[1], prefix);
    }

    private RouteResource ParseRouteKey(PlatformResourceKey key)
    {
        string[] parts = key.Name.Split('|');
        if (parts.Length != 4 || !int.TryParse(parts[0], NumberStyles.None, CultureInfo.InvariantCulture, out int family) || family is not (4 or 6)
            || !int.TryParse(parts[1], NumberStyles.None, CultureInfo.InvariantCulture, out int table) || table != _options.CaptureTable)
        {
            throw new ArgumentException($"Malformed Linux route resource key '{key}'.", nameof(key));
        }
        if (!IpPrefix.TryParse(parts[2], out IpPrefix prefix) || prefix.ToString() != parts[2] || FamilyCode(prefix.Family) != family)
        {
            throw new ArgumentException($"Malformed Linux route resource key '{key}': a canonical prefix of the key family is required.", nameof(key));
        }
        LinuxInterfaceName.Validate(parts[3], nameof(key));
        return new RouteResource(family, table, prefix, parts[3]);
    }

    private RuleResource ParseRuleKey(PlatformResourceKey key)
    {
        string[] parts = key.Name.Split('|');
        if (parts.Length != 5 || !int.TryParse(parts[0], NumberStyles.None, CultureInfo.InvariantCulture, out int family) || family is not (4 or 6)
            || !int.TryParse(parts[1], NumberStyles.None, CultureInfo.InvariantCulture, out int priority) || priority is < 1 or > MaximumRulePriority
            || parts[3] != "lookup" || (parts[4] != "main" && parts[4] != TableText))
        {
            throw new ArgumentException($"Malformed Linux policy-rule resource key '{key}'.", nameof(key));
        }
        if (parts[2] == "all")
        {
            if (parts[4] != TableText)
            {
                throw new ArgumentException($"Malformed Linux policy-rule resource key '{key}': an all-selector rule may only target the capture table.", nameof(key));
            }
            return new RuleResource(family, priority, null, parts[3], parts[4]);
        }
        if (parts[4] != "main" || !IpPrefix.TryParse(parts[2], out IpPrefix selector) || selector.ToString() != parts[2] || FamilyCode(selector.Family) != family)
        {
            throw new ArgumentException($"Malformed Linux policy-rule resource key '{key}': a canonical prefix selector of the key family targeting main is required.", nameof(key));
        }
        return new RuleResource(family, priority, selector, parts[3], parts[4]);
    }

    private sealed record LinkSnapshot(int Mtu, string State, bool IsTun);
    private sealed record PolicyRule(int Priority, string Body);
    private sealed record AddressResource(int Family, string InterfaceName, IpPrefix Prefix);
    private sealed record RouteResource(int Family, int Table, IpPrefix Prefix, string InterfaceName);
    private sealed record RuleResource(int Family, int Priority, IpPrefix? Selector, string Action, string Target);
}
