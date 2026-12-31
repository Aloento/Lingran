using System.Collections.Immutable;
using System.ComponentModel;
using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using TsubasaSharp.SplitTun.Addressing;
using TsubasaSharp.SplitTun.Platform;
using TsubasaSharp.Tun.Platform;
using TsubasaSharp.Tun.Windows;

namespace TsubasaSharp.L3.Hosts.Windows;

/// <summary>
/// Windows NetTCPIP backend for the L3 client TUN. It consumes the Wintun adapter already opened by L3TunHost and
/// never creates, deletes, resets, or re-opens the adapter. One journal entry captures the complete baseline and
/// desired lease/capture/bypass state; a write re-validates that the plan still reaches the same desired state, then
/// executes one ordered batch: interface flags/MTU/metric, lease host addresses, bypass routes, capture routes, and
/// the scoped inbound translated-ICMP firewall allowances owned by this transaction. Restore removes only exact
/// owned identities (firewall rules, capture routes, bypass routes, lease addresses) and restores only the
/// interface scalars it changed. It never touches DNS, proxy, WFP, or foreign firewall rules.
/// </summary>
internal sealed class WindowsL3ClientTunBackend : ITunPlatformBackend, ITunJournalAdapterScope
{
    internal const string PlatformIdValue = "windows-l3-client-tun";
    internal const string StateArea = "windows.l3.state";
    internal const string DefaultPowerShellExecutable = @"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe";
    internal const string ResponsePrefix = "__TSL3_RESPONSE__";
    private const string RequestPlaceholder = "__REQUEST_BASE64__";

    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNameCaseInsensitive = true,
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
    };

    private readonly ICommandRunner? _runner;
    private readonly string? _powerShellPath;
    private readonly IWindowsL3ClientTunPowerShellSession? _session;
    private readonly WindowsPlatformOptions _options;
    private PreparedState? _prepared;

    internal WindowsL3ClientTunBackend(ICommandRunner runner, string powerShellExecutablePath, WindowsPlatformOptions? options)
    {
        ArgumentNullException.ThrowIfNull(runner);
        ValidatePowerShellPath(powerShellExecutablePath);
        WindowsPlatformOptions validated = options ?? new WindowsPlatformOptions();
        WindowsL3ClientTunPlanner.ValidateOptions(validated);
        _runner = runner;
        _powerShellPath = powerShellExecutablePath;
        _session = null;
        _options = validated;
    }

    internal WindowsL3ClientTunBackend(IWindowsL3ClientTunPowerShellSession session, WindowsPlatformOptions? options)
    {
        ArgumentNullException.ThrowIfNull(session);
        WindowsPlatformOptions validated = options ?? new WindowsPlatformOptions();
        WindowsL3ClientTunPlanner.ValidateOptions(validated);
        _runner = null;
        _powerShellPath = null;
        _session = session;
        _options = validated;
    }

    public string PlatformId => PlatformIdValue;

    internal static void ValidatePowerShellPath(string powerShellExecutablePath)
    {
        if (string.IsNullOrEmpty(powerShellExecutablePath) || powerShellExecutablePath.Length < 3
            || !char.IsAsciiLetter(powerShellExecutablePath[0]) || powerShellExecutablePath[1] != ':'
            || (powerShellExecutablePath[2] != '\\' && powerShellExecutablePath[2] != '/')
            || powerShellExecutablePath.Any(char.IsControl))
        {
            throw new ArgumentException("The PowerShell executable path must be an absolute drive-rooted Windows path with no control characters.", nameof(powerShellExecutablePath));
        }
    }

    public bool OwnsJournal(PlatformTransactionJournal journal, string interfaceName)
    {
        ArgumentNullException.ThrowIfNull(journal);
        if (string.IsNullOrWhiteSpace(interfaceName) || journal.Entries.IsDefaultOrEmpty
            || !string.Equals(journal.PlatformId, PlatformId, StringComparison.Ordinal))
        {
            return false;
        }
        bool found = false;
        foreach (PlatformJournalEntry entry in journal.Entries)
        {
            if (entry is null || entry.Key.Area != StateArea) return false;
            int separator = entry.Key.Name.IndexOf('|', StringComparison.Ordinal);
            if (separator <= 0 || !string.Equals(entry.Key.Name[..separator], interfaceName, StringComparison.OrdinalIgnoreCase)) return false;
            found = true;
        }
        return found;
    }

    public async ValueTask<PlatformChangeSet> PrepareAsync(PlatformTunPlan plan, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(plan);
        cancellationToken.ThrowIfCancellationRequested();
        WindowsL3Requirements requirements = WindowsL3ClientTunPlanner.RequirementsFromPlan(plan);
        WindowsL3Snapshot snapshot = await ReadSnapshotAsync(cancellationToken).ConfigureAwait(false);
        WindowsL3Decision decision = WindowsL3ClientTunPlanner.BuildDecision(snapshot, requirements, _options);
        PlatformResourceKey key = new(StateArea, BuildKeyName(plan.Interface.Name, decision.BaselineHash, decision.DesiredHash));
        WindowsL3Payload payload = new()
        {
            Version = 1,
            Phase = WindowsL3ClientTunPlanner.PhaseApply,
            Alias = plan.Interface.Name,
            Baseline = decision.Baseline,
            Desired = decision.Desired,
            Requirements = requirements,
        };
        string value = WindowsL3ClientTunPlanner.Serialize(payload);
        _prepared = new PreparedState(key, requirements, decision, payload, value);
        return new PlatformChangeSet
        {
            Description = decision.Description,
            Changes = ImmutableArray.Create(new PlatformResourceChange { Key = key, Value = value }),
        };
    }

    public async ValueTask<string?> ReadAsync(PlatformResourceKey key, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        if (key.Area != StateArea) throw new ArgumentException($"Unknown Windows L3 client TUN resource key '{key}'.", nameof(key));
        PreparedState prepared = _prepared ?? throw new WindowsPlatformBackendException("read.prepared", "ReadAsync was called without a successful PrepareAsync on this Windows L3 client backend.");
        if (!prepared.Key.Equals(key)) throw new WindowsPlatformBackendException("read.key", $"ReadAsync key '{key}' does not match the prepared transaction key '{prepared.Key}'.");
        WindowsL3Snapshot snapshot = await ReadSnapshotAsync(cancellationToken).ConfigureAwait(false);
        WindowsL3Decision live = WindowsL3ClientTunPlanner.BuildDecision(snapshot, prepared.Requirements, _options);
        if (!string.Equals(live.DesiredHash, prepared.Decision.DesiredHash, StringComparison.Ordinal))
        {
            throw new WindowsPlatformBackendException("read.plan-collision", "The Windows L3 TUN plan no longer reaches the desired state prepared in this transaction (adapter, address, metric, route, or priority state changed). Refusing to journal a stale baseline; prepare a fresh transaction.");
        }
        if (!string.Equals(live.BaselineHash, prepared.Decision.BaselineHash, StringComparison.Ordinal))
        {
            throw new WindowsPlatformBackendException("read.baseline-collision", "The Windows L3 TUN baseline changed between PrepareAsync and ReadAsync (relevant adapter, address, interface, default, or route state changed). Refusing to journal a changed baseline; prepare a fresh transaction.");
        }
        // OriginalValue must contain the owned identities as well as the baseline so a later rollback can remove only
        // this transaction's state using the original value that PlatformTunTransactionManager passes to WriteAsync.
        WindowsL3Payload restore = new()
        {
            Version = 1,
            Phase = WindowsL3ClientTunPlanner.PhaseRestore,
            Alias = prepared.Payload.Alias,
            Baseline = prepared.Payload.Baseline,
            Desired = prepared.Payload.Desired,
            Requirements = prepared.Payload.Requirements,
        };
        return WindowsL3ClientTunPlanner.Serialize(restore);
    }

    public async ValueTask WriteAsync(PlatformResourceKey key, string? value, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        if (key.Area != StateArea) throw new ArgumentException($"Unknown Windows L3 client TUN resource key '{key}'.", nameof(key));
        ParsedKey parsedKey = ParseKeyName(key.Name);
        if (string.IsNullOrWhiteSpace(value)) throw new ArgumentException($"Windows L3 client TUN resource '{key}' requires a state payload value.", nameof(value));
        WindowsL3Payload payload;
        try
        {
            payload = WindowsL3ClientTunPlanner.Deserialize<WindowsL3Payload>(value);
        }
        catch (JsonException exception)
        {
            throw new WindowsPlatformBackendException("write.value", "Could not parse the Windows L3 client TUN state payload.", innerException: exception);
        }
        ValidatePayload(payload, parsedKey);
        if (payload.Phase == WindowsL3ClientTunPlanner.PhaseApply)
        {
            await WriteApplyAsync(payload, parsedKey, cancellationToken).ConfigureAwait(false);
            return;
        }
        if (payload.Phase == WindowsL3ClientTunPlanner.PhaseRestore)
        {
            await WriteRestoreAsync(payload, cancellationToken).ConfigureAwait(false);
            return;
        }
        throw new WindowsPlatformBackendException("write.phase", $"Unsupported Windows L3 client TUN state payload phase '{payload.Phase}'.");
    }

    private async ValueTask WriteApplyAsync(WindowsL3Payload payload, ParsedKey parsedKey, CancellationToken cancellationToken)
    {
        WindowsL3Snapshot snapshot = await ReadSnapshotAsync(cancellationToken).ConfigureAwait(false);
        WindowsL3Decision live = WindowsL3ClientTunPlanner.BuildDecision(snapshot, payload.Requirements!, _options);
        if (!string.Equals(live.DesiredHash, parsedKey.DesiredHash, StringComparison.Ordinal))
        {
            throw new WindowsPlatformBackendException("write.plan-collision", "The Windows L3 TUN plan changed between journal preparation and apply: the current snapshot would reach a different desired state. Refusing to apply a stale plan; no command was sent.");
        }
        IReadOnlyList<WindowsL3MutationOperation> operations = WindowsL3ClientTunPlanner.BuildApplyOperations(payload.Baseline!, payload.Desired!);
        WindowsL3Snapshot? afterMutation = operations.Count != 0
            ? await RunMutationAsync(operations, "write.apply", cancellationToken).ConfigureAwait(false)
            : null;
        WindowsL3Snapshot after = afterMutation ?? await ReadSnapshotAsync(cancellationToken).ConfigureAwait(false);
        WindowsL3ClientTunPlanner.PostVerifyApply(after, payload.Baseline!, payload.Desired!, payload.Requirements!);
    }

    private async ValueTask WriteRestoreAsync(WindowsL3Payload payload, CancellationToken cancellationToken)
    {
        WindowsL3Snapshot snapshot = await ReadSnapshotAsync(cancellationToken).ConfigureAwait(false);
        IReadOnlyList<WindowsL3MutationOperation> operations = WindowsL3ClientTunPlanner.BuildRestoreOperations(snapshot, payload.Baseline!, payload.Desired!, payload.Requirements!);
        WindowsL3Snapshot? afterMutation = operations.Count != 0
            ? await RunMutationAsync(operations, "write.restore", cancellationToken).ConfigureAwait(false)
            : null;
        // Always verify against a fresh snapshot, including the zero-mutation path: an identity lookup or empty
        // cleanup plan must never mark a transaction RolledBack without proving owned routes/addresses/fields are gone.
        WindowsL3Snapshot after = afterMutation ?? await ReadSnapshotAsync(cancellationToken).ConfigureAwait(false);
        WindowsL3ClientTunPlanner.PostVerifyRestore(after, payload.Baseline!, payload.Desired!);
    }

    private static void ValidatePayload(WindowsL3Payload payload, ParsedKey key)
    {
        if (payload.Version != 1) throw new WindowsPlatformBackendException("write.value", $"Unsupported Windows L3 client TUN state payload version {payload.Version}.");
        WindowsL3ClientTunPlanner.ValidateAlias(payload.Alias, nameof(payload));
        if (!string.Equals(payload.Alias, key.Alias, StringComparison.OrdinalIgnoreCase))
        {
            throw new WindowsPlatformBackendException("write.value", $"State payload alias '{payload.Alias}' does not match resource key alias '{key.Alias}'.");
        }
        if (payload.Baseline is null || payload.Desired is null || payload.Requirements is null)
        {
            throw new WindowsPlatformBackendException("write.value", "Windows L3 client TUN state payload is missing baseline, desired, or requirements state.");
        }
        if (!string.Equals(payload.Requirements.Alias, payload.Alias, StringComparison.OrdinalIgnoreCase))
        {
            throw new WindowsPlatformBackendException("write.value", "Windows L3 client TUN requirements alias does not match the state payload alias.");
        }
        string baselineHash = WindowsL3ClientTunPlanner.Hash(payload.Baseline);
        if (!string.Equals(baselineHash, key.BaselineHash, StringComparison.Ordinal))
        {
            throw new WindowsPlatformBackendException("write.baseline-digest", "Windows L3 client TUN baseline payload does not match the resource key digest; refusing a modified or foreign journal value.");
        }
        string desiredHash = WindowsL3ClientTunPlanner.Hash(payload.Desired);
        if (!string.Equals(desiredHash, key.DesiredHash, StringComparison.Ordinal))
        {
            throw new WindowsPlatformBackendException("write.desired-digest", "Windows L3 client TUN desired payload does not match the resource key digest; refusing a modified or foreign journal value.");
        }
    }

    private static string BuildKeyName(string alias, string baselineHash, string desiredHash)
        => alias + "|b=" + baselineHash + "|d=" + desiredHash;

    private static ParsedKey ParseKeyName(string name)
    {
        string[] parts = name.Split('|');
        if (parts.Length != 3 || !parts[1].StartsWith("b=", StringComparison.Ordinal) || !parts[2].StartsWith("d=", StringComparison.Ordinal))
        {
            throw new ArgumentException($"Malformed Windows L3 client TUN resource key '{name}'.", nameof(name));
        }
        WindowsL3ClientTunPlanner.ValidateAlias(parts[0], nameof(name));
        string baselineHash = parts[1][2..];
        string desiredHash = parts[2][2..];
        if (!IsLowerHexDigest(baselineHash) || !IsLowerHexDigest(desiredHash))
        {
            throw new ArgumentException($"Malformed Windows L3 client TUN resource key '{name}': baseline and desired SHA-256 digests are required.", nameof(name));
        }
        return new ParsedKey(parts[0], baselineHash, desiredHash);
    }

    private static bool IsLowerHexDigest(string value)
    {
        if (value.Length != 64) return false;
        foreach (char character in value)
        {
            if (!((character is >= '0' and <= '9') || (character is >= 'a' and <= 'f'))) return false;
        }
        return true;
    }

    internal ValueTask<WindowsL3Snapshot> ReadSnapshotForTestingAsync(CancellationToken cancellationToken = default)
        => ReadSnapshotAsync(cancellationToken);

    private async ValueTask<WindowsL3Snapshot> ReadSnapshotAsync(CancellationToken cancellationToken)
    {
        if (_session is not null)
        {
            string responseText = await _session.SendAsync("{\"op\":\"snapshot\"}", cancellationToken).ConfigureAwait(false);
            MutationDto? response;
            try
            {
                response = JsonSerializer.Deserialize<MutationDto>(responseText, JsonOptions);
            }
            catch (JsonException exception)
            {
                throw new WindowsPlatformBackendException("snapshot.parse", "Could not parse the JSON snapshot returned by the Windows NetTCPIP worker: " + exception.Message, innerException: exception);
            }
            if (response is null || !response.Ok || response.Snapshot is null)
            {
                throw new WindowsPlatformBackendException("snapshot.parse", "The Windows NetTCPIP worker returned a snapshot response without snapshot data.");
            }
            return NormalizeSnapshot(response.Snapshot);
        }
        CommandRequest request = BuildRequest("snapshot", null);
        CommandResult result = await RunRequestAsync(request, cancellationToken).ConfigureAwait(false);
        if (result.ExitCode != 0) throw CommandFailure("snapshot.read", result);
        SnapshotDto? document;
        try
        {
            document = JsonSerializer.Deserialize<SnapshotDto>(result.StandardOutput.Trim(), JsonOptions);
        }
        catch (JsonException exception)
        {
            throw new WindowsPlatformBackendException("snapshot.parse", "Could not parse the JSON snapshot returned by the Windows NetTCPIP script: " + exception.Message, innerException: exception);
        }
        if (document is null) throw new WindowsPlatformBackendException("snapshot.parse", "The Windows NetTCPIP snapshot was empty JSON null.");
        return NormalizeSnapshot(document);
    }

    private async ValueTask<WindowsL3Snapshot?> RunMutationAsync(IReadOnlyList<WindowsL3MutationOperation> operations, string operation, CancellationToken cancellationToken)
    {
        if (_session is not null)
        {
            string responseText = await _session.SendAsync(SerializeRequest("mutate", operations), cancellationToken).ConfigureAwait(false);
            MutationDto? response;
            try
            {
                response = JsonSerializer.Deserialize<MutationDto>(responseText, JsonOptions);
            }
            catch (JsonException exception)
            {
                throw new WindowsPlatformBackendException("write.parse", "Could not parse the JSON result returned by the Windows NetTCPIP worker mutation: " + exception.Message, innerException: exception);
            }
            if (response is null || !response.Ok)
            {
                throw new WindowsPlatformBackendException(operation, "The Windows NetTCPIP worker mutation result was empty or did not report success.");
            }
            return response.Snapshot is null ? null : NormalizeSnapshot(response.Snapshot);
        }
        CommandRequest request = BuildRequest("mutate", operations);
        CommandResult result = await RunRequestAsync(request, cancellationToken).ConfigureAwait(false);
        if (result.ExitCode != 0) throw CommandFailure(operation, result);
        string output = result.StandardOutput.Trim();
        if (output.Length == 0) return null;
        MutationDto? document;
        try
        {
            document = JsonSerializer.Deserialize<MutationDto>(output, JsonOptions);
        }
        catch (JsonException exception)
        {
            throw new WindowsPlatformBackendException("write.parse", "Could not parse the JSON result returned by the Windows NetTCPIP mutation: " + exception.Message, innerException: exception);
        }
        if (document is null || !document.Ok) throw new WindowsPlatformBackendException(operation, "The Windows NetTCPIP mutation result was empty or did not report success.");
        return document.Snapshot is null ? null : NormalizeSnapshot(document.Snapshot);
    }

    private async ValueTask<CommandResult> RunRequestAsync(CommandRequest request, CancellationToken cancellationToken)
    {
        try
        {
            ICommandRunner runner = _runner ?? throw new InvalidOperationException("The one-shot command runner is unavailable on a persistent-session backend.");
            return await runner.RunAsync(request, cancellationToken).ConfigureAwait(false);
        }
        catch (CommandRunnerException exception)
        {
            throw new WindowsPlatformBackendException(exception.Operation, "Could not start Windows PowerShell for the Windows L3 client TUN adapter: " + exception.Message, innerException: exception);
        }
        catch (Win32Exception exception)
        {
            throw new WindowsPlatformBackendException("process.start", "Could not start Windows PowerShell for the Windows L3 client TUN adapter: " + exception.Message, innerException: exception);
        }
    }

    private CommandRequest BuildRequest(string op, IReadOnlyList<WindowsL3MutationOperation>? operations)
    {
        string requestJson = SerializeRequest(op, operations);
        string requestBase64 = Convert.ToBase64String(Encoding.UTF8.GetBytes(requestJson));
        string script = PowerShellScriptTemplate.Replace(RequestPlaceholder, requestBase64, StringComparison.Ordinal);
        string encoded = Convert.ToBase64String(Encoding.Unicode.GetBytes(script));
        return new CommandRequest(
            _powerShellPath ?? throw new InvalidOperationException("The one-shot PowerShell path is unavailable on a persistent-session backend."),
            ImmutableArray.Create("-NoLogo", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-EncodedCommand", encoded));
    }

    private static string SerializeRequest(string op, IReadOnlyList<WindowsL3MutationOperation>? operations)
    {
        Dictionary<string, object?> payload = new(StringComparer.Ordinal) { ["op"] = op };
        if (operations is not null) payload["operations"] = operations;
        return JsonSerializer.Serialize(payload, JsonOptions);
    }

    private static WindowsPlatformBackendException CommandFailure(string operation, CommandResult result)
    {
        string error = result.StandardError.Trim();
        string output = result.StandardOutput.Trim();
        string detail = string.IsNullOrEmpty(error) ? output : error;
        if (detail.Length > 600) detail = detail[..600] + "...";
        return new WindowsPlatformBackendException(operation, $"Windows PowerShell command for '{operation}' exited with code {result.ExitCode}: {detail}", result.ExitCode);
    }

    private static WindowsL3Snapshot NormalizeSnapshot(SnapshotDto document)
    {
        if (document.Adapters is null || document.IpInterfaces is null || document.Addresses is null || document.Routes is null || document.FirewallRules is null)
        {
            throw ParseFailure("snapshot JSON is missing one of adapters, ipInterfaces, addresses, routes, or firewallRules");
        }
        List<WindowsL3Adapter> adapters = new();
        foreach (AdapterDto? adapter in document.Adapters)
        {
            if (adapter is null || adapter.InterfaceIndex <= 0) throw ParseFailure("adapter record is null or has a non-positive InterfaceIndex");
            adapters.Add(new WindowsL3Adapter(
                adapter.Name ?? "",
                adapter.InterfaceIndex,
                adapter.InterfaceDescription ?? "",
                adapter.DriverDescription ?? "",
                adapter.ComponentID ?? "",
                adapter.Status ?? "",
                adapter.InterfaceGuid ?? ""));
        }
        List<WindowsL3IpInterface> interfaces = new();
        foreach (IpInterfaceDto? ip in document.IpInterfaces)
        {
            if (ip is null || ip.InterfaceIndex <= 0 || ip.NlMtu is null or < 0 or > 4294967295L || ip.InterfaceMetric is < 0 or > 65535 || ip.DadTransmits is < 0)
            {
                throw ParseFailure("IP interface record is null or has invalid numeric fields");
            }
            string family = RequireFamily(ip.AddressFamily, "IP interface AddressFamily");
            interfaces.Add(new WindowsL3IpInterface(
                ip.InterfaceIndex,
                ip.InterfaceAlias ?? "",
                family,
                ip.NlMtu.Value,
                ip.InterfaceMetric,
                ip.ConnectionState ?? "",
                ip.Dhcp ?? "",
                ip.RouterDiscovery ?? "",
                ip.AutomaticMetric ?? "",
                ip.ManagedAddressConfiguration ?? "",
                ip.OtherStatefulConfiguration ?? "",
                ip.DadTransmits));
        }
        List<WindowsL3Address> addresses = new();
        foreach (AddressDto? address in document.Addresses)
        {
            if (address is null || address.InterfaceIndex <= 0) throw ParseFailure("address record is null or has a non-positive InterfaceIndex");
            string family = RequireFamily(address.AddressFamily, "address AddressFamily");
            IPAddress parsed = ParseSnapshotAddress(address.IPAddress, family, "address");
            int maxPrefix = family == "IPv4" ? 32 : 128;
            if (address.PrefixLength is < 0 || address.PrefixLength > maxPrefix) throw ParseFailure("address PrefixLength is outside the address family range");
            addresses.Add(new WindowsL3Address(
                address.InterfaceIndex,
                address.InterfaceAlias ?? "",
                family,
                parsed,
                address.PrefixLength,
                address.PrefixOrigin ?? "",
                address.SuffixOrigin ?? "",
                address.AddressState ?? "",
                address.SkipAsSource ?? false));
        }
        List<WindowsL3Route> routes = new();
        foreach (RouteDto? route in document.Routes)
        {
            if (route is null || route.InterfaceIndex <= 0 || route.RouteMetric is < 0 or > 65535)
            {
                throw ParseFailure("route record is null or has invalid numeric fields");
            }
            string family = RequireFamily(route.AddressFamily, "route AddressFamily");
            if (!IpPrefix.TryParse(route.DestinationPrefix, out IpPrefix prefix) || !string.Equals(prefix.ToString(), route.DestinationPrefix, StringComparison.Ordinal))
            {
                throw ParseFailure($"route DestinationPrefix '{route.DestinationPrefix}' is not a canonical CIDR prefix");
            }
            if ((family == "IPv4") != prefix.IsIPv4) throw ParseFailure("route AddressFamily disagrees with DestinationPrefix");
            IPAddress nextHop = ParseSnapshotAddress(route.NextHop, family, "route NextHop");
            routes.Add(new WindowsL3Route(
                route.InterfaceIndex,
                family,
                prefix,
                nextHop,
                route.RouteMetric,
                RouteProtocolName(route.Protocol)));
        }
        List<WindowsL3FirewallRule> firewallRules = new();
        string firewallError = document.FirewallError ?? "";
        if (string.IsNullOrEmpty(firewallError))
        {
            foreach (FirewallRuleDto? rule in document.FirewallRules)
            {
                if (rule is null || string.IsNullOrWhiteSpace(rule.Name) || !rule.Name.StartsWith(WindowsL3ClientTunPlanner.FirewallRulePrefix, StringComparison.Ordinal))
                {
                    throw ParseFailure("firewall rule record is null or outside the owned TsubasaSharp-L3- name prefix");
                }
                if (!string.Equals(rule.Direction, "Inbound", StringComparison.OrdinalIgnoreCase))
                {
                    throw ParseFailure($"firewall rule '{rule.Name}' Direction '{rule.Direction ?? "<null>"}' is not Inbound");
                }
                if (!string.Equals(rule.Action, "Allow", StringComparison.OrdinalIgnoreCase))
                {
                    throw ParseFailure($"firewall rule '{rule.Name}' Action '{rule.Action ?? "<null>"}' is not Allow");
                }
                if (!string.Equals(rule.Profile, "Any", StringComparison.OrdinalIgnoreCase))
                {
                    throw ParseFailure($"firewall rule '{rule.Name}' Profile '{rule.Profile ?? "<null>"}' is not Any");
                }
                string protocol = NormalizeFirewallProtocol(rule.Protocol, rule.Name);
                int icmpType = ParseFirewallIcmpType(rule.IcmpType, rule.Name);
                string interfaceAlias = rule.InterfaceAlias ?? "";
                if (string.IsNullOrWhiteSpace(interfaceAlias) || interfaceAlias.Contains(',') || interfaceAlias.Any(char.IsControl))
                {
                    throw ParseFailure($"firewall rule '{rule.Name}' has an invalid InterfaceAlias readback");
                }
                if (string.IsNullOrWhiteSpace(rule.LocalAddress) || !IPAddress.TryParse(rule.LocalAddress, out IPAddress? localAddress))
                {
                    throw ParseFailure($"firewall rule '{rule.Name}' LocalAddress '{rule.LocalAddress ?? "<null>"}' is not a single IP address");
                }
                firewallRules.Add(new WindowsL3FirewallRule(
                    rule.Name,
                    rule.DisplayName ?? "",
                    rule.Description ?? "",
                    "Inbound",
                    "Allow",
                    protocol,
                    icmpType,
                    interfaceAlias,
                    WindowsL3ClientTunPlanner.CanonicalAddress(localAddress),
                    "Any",
                    ParseFirewallEnabled(rule.Enabled, rule.Name)));
            }
        }
        if (firewallError.Length > 400) firewallError = firewallError[..400];
        return new WindowsL3Snapshot(
            ImmutableArray.CreateRange(adapters),
            ImmutableArray.CreateRange(interfaces),
            ImmutableArray.CreateRange(addresses),
            ImmutableArray.CreateRange(routes),
            ImmutableArray.CreateRange(firewallRules),
            firewallError.Length == 0,
            firewallError);
    }

    private static string NormalizeFirewallProtocol(string? protocol, string ruleName)
    {
        string value = (protocol ?? "").Trim();
        if (string.Equals(value, "ICMPv4", StringComparison.OrdinalIgnoreCase) || value == "1") return "ICMPv4";
        if (string.Equals(value, "ICMPv6", StringComparison.OrdinalIgnoreCase) || value == "58") return "ICMPv6";
        throw ParseFailure($"firewall rule '{ruleName}' Protocol '{protocol ?? "<null>"}' is not ICMPv4 or ICMPv6");
    }

    private static int ParseFirewallIcmpType(JsonElement element, string ruleName)
    {
        if (element.ValueKind == JsonValueKind.Number && element.TryGetInt32(out int numeric) && numeric is >= 0 and <= 255) return numeric;
        if (element.ValueKind == JsonValueKind.String
            && int.TryParse(element.GetString(), NumberStyles.Integer, CultureInfo.InvariantCulture, out int parsed)
            && parsed is >= 0 and <= 255)
        {
            return parsed;
        }
        throw ParseFailure($"firewall rule '{ruleName}' IcmpType is not a single ICMP type value 0-255");
    }

    private static bool ParseFirewallEnabled(JsonElement element, string ruleName)
    {
        if (element.ValueKind == JsonValueKind.True) return true;
        if (element.ValueKind == JsonValueKind.False) return false;
        if (element.ValueKind == JsonValueKind.String
            && bool.TryParse(element.GetString(), out bool parsed))
        {
            return parsed;
        }
        throw ParseFailure($"firewall rule '{ruleName}' Enabled is not a boolean value");
    }

    private static string RequireFamily(string? family, string what)
    {
        if (family is "IPv4" or "IPv6") return family;
        throw ParseFailure($"{what} is '{family ?? "<null>"}', not IPv4 or IPv6");
    }

    private static IPAddress ParseSnapshotAddress(string? text, string family, string what)
    {
        if (string.IsNullOrWhiteSpace(text) || !IPAddress.TryParse(text, out IPAddress? parsed))
        {
            throw ParseFailure($"{what} '{text ?? "<null>"}' is not an IP address");
        }
        IPAddress canonical = WindowsL3ClientTunPlanner.StripScope(parsed);
        bool isV4 = canonical.AddressFamily == AddressFamily.InterNetwork;
        bool isV6 = canonical.AddressFamily == AddressFamily.InterNetworkV6;
        if (!(isV4 || isV6) || (family == "IPv4") != isV4)
        {
            throw ParseFailure($"{what} '{text}' is not a native {family} address");
        }
        return canonical;
    }

    private static string RouteProtocolName(JsonElement protocol)
    {
        if (protocol.ValueKind == JsonValueKind.String)
        {
            string? value = protocol.GetString();
            if (!string.IsNullOrWhiteSpace(value)) return value;
            throw ParseFailure("route Protocol is an empty or null string");
        }
        if (protocol.ValueKind == JsonValueKind.Number && protocol.TryGetInt32(out int number))
        {
            return number switch
            {
                1 => "Other",
                2 => "Local",
                3 => "NetMgmt",
                4 => "Icmp",
                5 => "Egp",
                6 => "Ggp",
                7 => "Hello",
                8 => "Rip",
                9 => "IsIs",
                10 => "EsIs",
                11 => "Igrp",
                12 => "Bbn",
                13 => "Ospf",
                14 => "Bgp",
                15 => "Idpr",
                16 => "Eigrp",
                17 => "Dvmrp",
                18 => "Rpl",
                19 => "Dhcp",
                _ => throw ParseFailure("route Protocol has an unknown numeric value " + number.ToString(CultureInfo.InvariantCulture)),
            };
        }
        throw ParseFailure("route Protocol is neither an enum number nor a string");
    }

    private static WindowsPlatformBackendException ParseFailure(string detail)
        => new("snapshot.parse", "The Windows NetTCPIP snapshot is malformed: " + detail + ".");

    private sealed record PreparedState(
        PlatformResourceKey Key,
        WindowsL3Requirements Requirements,
        WindowsL3Decision Decision,
        WindowsL3Payload Payload,
        string Value);

    private sealed record ParsedKey(string Alias, string BaselineHash, string DesiredHash);

    private sealed class MutationDto
    {
        public bool Ok { get; init; }
        public SnapshotDto? Snapshot { get; init; }
    }

    private sealed class SnapshotDto
    {
        public List<AdapterDto>? Adapters { get; init; }
        public List<IpInterfaceDto>? IpInterfaces { get; init; }
        public List<AddressDto>? Addresses { get; init; }
        public List<RouteDto>? Routes { get; init; }
        public List<FirewallRuleDto>? FirewallRules { get; init; }
        public string? FirewallError { get; init; }
    }

    private sealed class FirewallRuleDto
    {
        public string? Name { get; init; }
        public string? DisplayName { get; init; }
        public string? Description { get; init; }
        public string? Direction { get; init; }
        public string? Action { get; init; }
        public string? Protocol { get; init; }
        public JsonElement IcmpType { get; init; }
        public string? InterfaceAlias { get; init; }
        public string? LocalAddress { get; init; }
        public string? Profile { get; init; }
        public JsonElement Enabled { get; init; }
    }

    private sealed class AdapterDto
    {
        public string? Name { get; init; }
        public int InterfaceIndex { get; init; }
        public string? InterfaceDescription { get; init; }
        public string? DriverDescription { get; init; }
        public string? ComponentID { get; init; }
        public string? Status { get; init; }
        public string? InterfaceGuid { get; init; }
    }

    private sealed class IpInterfaceDto
    {
        public int InterfaceIndex { get; init; }
        public string? InterfaceAlias { get; init; }
        public string? AddressFamily { get; init; }
        public long? NlMtu { get; init; }
        public int InterfaceMetric { get; init; }
        public string? ConnectionState { get; init; }
        public string? Dhcp { get; init; }
        public string? RouterDiscovery { get; init; }
        public string? AutomaticMetric { get; init; }
        public string? ManagedAddressConfiguration { get; init; }
        public string? OtherStatefulConfiguration { get; init; }
        public int? DadTransmits { get; init; }
    }

    private sealed class AddressDto
    {
        public int InterfaceIndex { get; init; }
        public string? InterfaceAlias { get; init; }
        public string? AddressFamily { get; init; }
        public string? IPAddress { get; init; }
        public int PrefixLength { get; init; }
        public string? PrefixOrigin { get; init; }
        public string? SuffixOrigin { get; init; }
        public string? AddressState { get; init; }
        public bool? SkipAsSource { get; init; }
    }

    private sealed class RouteDto
    {
        public string? DestinationPrefix { get; init; }
        public int InterfaceIndex { get; init; }
        public string? AddressFamily { get; init; }
        public string? NextHop { get; init; }
        public int RouteMetric { get; init; }
        public JsonElement Protocol { get; init; }
    }

    internal static string PowerShellWorkerScript { get; } = BuildPowerShellWorkerScript();

    private static readonly string PowerShellScriptTemplate = PowerShellFunctions + "\n" + """
        $requestText = [System.Text.Encoding]::UTF8.GetString([System.Convert]::FromBase64String('__REQUEST_BASE64__'))
        $request = ConvertFrom-Json -InputObject $requestText

        if ([string]$request.op -eq 'snapshot') {
            Get-Tsl3Snapshot | ConvertTo-Json -Depth 6 -Compress
            exit 0
        }

        if ([string]$request.op -eq 'mutate') {
            Invoke-Tsl3Mutations -Operations @($request.operations) | ConvertTo-Json -Depth 6 -Compress
            exit 0
        }

        throw 'Unsupported Windows L3 client TUN platform operation.'
        """;

    private static string BuildPowerShellWorkerScript()
        => PowerShellFunctions + "\n" + """
        while ($true) {
            $line = [Console]::In.ReadLine()
            if ($null -eq $line) { break }
            if ($line -ceq 'QUIT') { break }
            if ([string]::IsNullOrWhiteSpace($line)) { continue }
            try {
                $requestText = [System.Text.Encoding]::UTF8.GetString([System.Convert]::FromBase64String($line))
                $request = ConvertFrom-Json -InputObject $requestText
                $op = [string]$request.op
                if ($op -eq 'warmup') {
                    $null = Get-Tsl3Snapshot
                    $response = [ordered]@{ ok = $true }
                }
                elseif ($op -eq 'snapshot') {
                    $response = [ordered]@{ ok = $true; snapshot = (Get-Tsl3Snapshot) }
                }
                elseif ($op -eq 'mutate') {
                    $response = Invoke-Tsl3Mutations -Operations @($request.operations)
                }
                else {
                    throw ('Unsupported Windows L3 client TUN platform operation: ' + $op)
                }
            }
            catch {
                $response = [ordered]@{ ok = $false; error = [string]$_.Exception.Message }
            }
            $json = $response | ConvertTo-Json -Depth 6 -Compress
            $encoded = [System.Convert]::ToBase64String([System.Text.Encoding]::UTF8.GetBytes($json))
            [Console]::Out.WriteLine('__TSL3_RESPONSE__' + $encoded)
            [Console]::Out.Flush()
        }
        """.Replace("__TSL3_RESPONSE__", ResponsePrefix, StringComparison.Ordinal);

    // One request/snapshot or mutate implementation shared by the one-shot script (fake-runner path) and the
    // persistent pre-warmed worker used by the production Windows platform. Mutation and verification semantics are identical.
    private const string PowerShellFunctions = """
        $ErrorActionPreference = 'Stop'
        $ProgressPreference = 'SilentlyContinue'
        $WarningPreference = 'SilentlyContinue'
        $VerbosePreference = 'SilentlyContinue'
        $InformationPreference = 'SilentlyContinue'
        Import-Module NetSecurity -ErrorAction Stop

        # Query both address families in one NetTCPIP call per object type. The pre-warmed worker amortizes module
        # import once per platform instead of paying a cold process plus four CIM queries inside every request.
        function Get-Tsl3Snapshot {
            $adapters = @(Get-NetAdapter -ErrorAction Stop | Select-Object Name, InterfaceIndex, InterfaceDescription, DriverDescription, ComponentID, Status, InterfaceGuid)
            $ipInterfaces = @(Get-NetIPInterface -PolicyStore ActiveStore -ErrorAction Stop | Select-Object InterfaceIndex, InterfaceAlias, @{Name='AddressFamily';Expression={[string]$_.AddressFamily}}, NlMtu, InterfaceMetric, @{Name='ConnectionState';Expression={[string]$_.ConnectionState}}, @{Name='Dhcp';Expression={[string]$_.Dhcp}}, @{Name='RouterDiscovery';Expression={[string]$_.RouterDiscovery}}, @{Name='AutomaticMetric';Expression={[string]$_.AutomaticMetric}}, @{Name='ManagedAddressConfiguration';Expression={[string]$_.ManagedAddressConfiguration}}, @{Name='OtherStatefulConfiguration';Expression={[string]$_.OtherStatefulConfiguration}}, DadTransmits)
            $addresses = @(Get-NetIPAddress -PolicyStore ActiveStore -ErrorAction Stop | Select-Object InterfaceIndex, InterfaceAlias, @{Name='AddressFamily';Expression={[string]$_.AddressFamily}}, IPAddress, PrefixLength, @{Name='PrefixOrigin';Expression={[string]$_.PrefixOrigin}}, @{Name='SuffixOrigin';Expression={[string]$_.SuffixOrigin}}, @{Name='AddressState';Expression={[string]$_.AddressState}}, SkipAsSource)
            $routes = @(Get-NetRoute -PolicyStore ActiveStore -ErrorAction Stop | Select-Object DestinationPrefix, InterfaceIndex, @{Name='AddressFamily';Expression={[string]$_.AddressFamily}}, NextHop, RouteMetric, @{Name='Protocol';Expression={[string]$_.Protocol}})
            $firewallRules = @()
            $firewallError = ''
            try {
                $ownedFirewallRules = @(Get-CimInstance -Namespace 'root/StandardCimv2' -ClassName 'MSFT_NetFirewallRule' -Filter "ElementName LIKE 'TsubasaSharp-L3-%'" -ErrorAction Stop)
                foreach ($rule in $ownedFirewallRules) {
                    # ElementName is the CIM property holding the rule's New-NetFirewallRule -Name value; the raw
                    # MSFT_NetFirewallRule class has no queryable Name property (PowerShell adds a Name alias).
                    $ruleName = [string]$rule.ElementName
                    if (-not $ruleName.StartsWith('TsubasaSharp-L3-', [System.StringComparison]::Ordinal)) { continue }
                    # The raw CIM enumeration is used only for the zero-match-safe name scan. Re-read the matched rule
                    # through Get-NetFirewallRule so enum properties (Direction/Action/Profile/Enabled) are emitted as
                    # their typed names rather than raw uint16 values.
                    $typedRules = @(Get-NetFirewallRule -Name $ruleName -ErrorAction Stop)
                    if ($typedRules.Count -ne 1) { throw ('Owned firewall rule lookup was not unique: ' + $ruleName) }
                    $typedRule = $typedRules[0]
                    $addressFilters = @(Get-NetFirewallAddressFilter -AssociatedNetFirewallRule $typedRule -ErrorAction Stop)
                    $interfaceFilters = @(Get-NetFirewallInterfaceFilter -AssociatedNetFirewallRule $typedRule -ErrorAction Stop)
                    $portFilters = @(Get-NetFirewallPortFilter -AssociatedNetFirewallRule $typedRule -ErrorAction Stop)
                    if ($addressFilters.Count -ne 1 -or $interfaceFilters.Count -ne 1 -or $portFilters.Count -ne 1) { throw ('Owned firewall rule has unexpected filter cardinality: ' + $ruleName) }
                    $firewallRules += [pscustomobject]@{
                        name = $ruleName
                        displayName = [string]$typedRule.DisplayName
                        description = [string]$typedRule.Description
                        direction = [string]$typedRule.Direction
                        action = [string]$typedRule.Action
                        protocol = [string]$portFilters[0].Protocol
                        icmpType = ($portFilters[0].IcmpType -join ',')
                        interfaceAlias = ($interfaceFilters[0].InterfaceAlias -join ',')
                        localAddress = ($addressFilters[0].LocalAddress -join ',')
                        profile = [string]$typedRule.Profile
                        enabled = [string]$typedRule.Enabled
                    }
                }
            }
            catch {
                $firewallRules = @()
                $firewallError = [string]$_.Exception.Message
            }
            return [ordered]@{
                adapters = @($adapters)
                ipInterfaces = @($ipInterfaces)
                addresses = @($addresses)
                routes = @($routes)
                firewallRules = @($firewallRules)
                firewallError = [string]$firewallError
            }
        }

        function Invoke-Tsl3Mutations {
            param([object[]]$Operations)
            $operationIndex = 0
            foreach ($operation in @($Operations)) {
                if ($null -eq $operation) { continue }
                $kind = [string]$operation.kind
                $propertyNames = @($operation.PSObject.Properties | ForEach-Object { $_.Name })
                try {
                switch ($kind) {
                    'setInterface' {
                        # Apply non-metric interface properties separately from metric/automatic-metric policy. Restoring a
                        # fresh Wintun baseline (MTU 65535, AutomaticMetric Enabled, metric 5) after a full-tunnel apply
                        # that lowered the interface metric must not send MTU, InterfaceMetric and AutomaticMetric=Enabled
                        # in one Set-NetIPInterface call: Windows rejects that combination with 'The parameter is incorrect.'
                        # Enabling AutomaticMetric recomputes the interface metric, so an explicit InterfaceMetric is
                        # omitted from the enabling call (the journaled baseline was observed with automatic metric on).
                        $baseParameters = @{ InterfaceIndex = [int]$operation.ifIndex; AddressFamily = [string]$operation.addressFamily; PolicyStore = 'ActiveStore'; ErrorAction = 'Stop' }
                        $metricParameters = @{ InterfaceIndex = [int]$operation.ifIndex; AddressFamily = [string]$operation.addressFamily; PolicyStore = 'ActiveStore'; ErrorAction = 'Stop' }
                        $hasBaseChange = $false
                        $hasMetricChange = $false
                        if ($propertyNames -contains 'mtu' -and $null -ne $operation.mtu) { $baseParameters['NlMtuBytes'] = [int]$operation.mtu; $hasBaseChange = $true }
                        if ($propertyNames -contains 'dhcp' -and $null -ne $operation.dhcp) { $baseParameters['Dhcp'] = [string]$operation.dhcp; $hasBaseChange = $true }
                        if ($propertyNames -contains 'routerDiscovery' -and $null -ne $operation.routerDiscovery) { $baseParameters['RouterDiscovery'] = [string]$operation.routerDiscovery; $hasBaseChange = $true }
                        if ($propertyNames -contains 'managedAddressConfiguration' -and $null -ne $operation.managedAddressConfiguration) { $baseParameters['ManagedAddressConfiguration'] = [string]$operation.managedAddressConfiguration; $hasBaseChange = $true }
                        if ($propertyNames -contains 'dadTransmits' -and $null -ne $operation.dadTransmits) { $baseParameters['DadTransmits'] = [int]$operation.dadTransmits; $hasBaseChange = $true }
                        $automaticMetric = $null
                        if ($propertyNames -contains 'automaticMetric' -and $null -ne $operation.automaticMetric) {
                            $automaticMetric = [string]$operation.automaticMetric
                            $metricParameters['AutomaticMetric'] = $automaticMetric
                            $hasMetricChange = $true
                        }
                        if ($propertyNames -contains 'metric' -and $null -ne $operation.metric) {
                            if ($automaticMetric -ne 'Enabled') { $metricParameters['InterfaceMetric'] = [int]$operation.metric; $hasMetricChange = $true }
                        }
                        if ($hasBaseChange) { Set-NetIPInterface @baseParameters | Out-Null }
                        if ($hasMetricChange) { Set-NetIPInterface @metricParameters | Out-Null }
                    }
                    'addAddress' {
                        New-NetIPAddress -InterfaceIndex ([int]$operation.ifIndex) -AddressFamily ([string]$operation.addressFamily) -IPAddress ([string]$operation.ipAddress) -PrefixLength ([int]$operation.prefixLength) -SkipAsSource $false -PolicyStore ActiveStore -ErrorAction Stop | Out-Null
                    }
                    'removeAddress' {
                        Remove-NetIPAddress -InterfaceIndex ([int]$operation.ifIndex) -AddressFamily ([string]$operation.addressFamily) -IPAddress ([string]$operation.ipAddress) -PrefixLength ([int]$operation.prefixLength) -PolicyStore ActiveStore -Confirm:$false -ErrorAction Stop | Out-Null
                    }
                    'addRoute' {
                        New-NetRoute -DestinationPrefix ([string]$operation.destinationPrefix) -InterfaceIndex ([int]$operation.ifIndex) -AddressFamily ([string]$operation.addressFamily) -NextHop ([string]$operation.nextHop) -RouteMetric ([int]$operation.routeMetric) -PolicyStore ActiveStore -ErrorAction Stop | Out-Null
                    }
                    'removeRoute' {
                        $matches = @(Get-NetRoute -DestinationPrefix ([string]$operation.destinationPrefix) -InterfaceIndex ([int]$operation.ifIndex) -AddressFamily ([string]$operation.addressFamily) -NextHop ([string]$operation.nextHop) -RouteMetric ([int]$operation.routeMetric) -PolicyStore ActiveStore -ErrorAction Stop | Where-Object { [string]$_.Protocol -eq 'NetMgmt' })
                        if ($matches.Count -eq 0) { throw ('Owned NetMgmt route was not found for removal: ' + [string]$operation.destinationPrefix) }
                        $matches | Remove-NetRoute -Confirm:$false -ErrorAction Stop | Out-Null
                    }
                    'addFirewallRule' {
                        $enabledValue = if ([bool]$operation.enabled) { 'True' } else { 'False' }
                        New-NetFirewallRule -Name ([string]$operation.name) -DisplayName ([string]$operation.displayName) -Description ([string]$operation.description) -Direction ([string]$operation.direction) -Action ([string]$operation.action) -Protocol ([string]$operation.protocol) -IcmpType ([string]$operation.icmpType) -InterfaceAlias ([string]$operation.interfaceAlias) -LocalAddress ([string]$operation.localAddress) -Profile ([string]$operation.profile) -Enabled $enabledValue -ErrorAction Stop | Out-Null
                    }
                    'removeFirewallRule' {
                        $foundRules = @(Get-NetFirewallRule -Name ([string]$operation.name) -ErrorAction Stop)
                        if ($foundRules.Count -eq 0) { throw ('Owned firewall rule was not found for removal: ' + [string]$operation.name) }
                        $foundRules | Remove-NetFirewallRule -Confirm:$false -ErrorAction Stop | Out-Null
                    }
                    default { throw ('Unsupported Windows L3 client TUN mutation: ' + $kind) }
                }
                } catch {
                    $target = ''
                    if ($propertyNames -contains 'destinationPrefix') { $target = [string]$operation.destinationPrefix }
                    elseif ($propertyNames -contains 'name') { $target = [string]$operation.name }
                    elseif ($propertyNames -contains 'ipAddress') { $target = [string]$operation.ipAddress }
                    $ifIndexText = if ($propertyNames -contains 'ifIndex') { [string]$operation.ifIndex } else { '' }
                    throw ('Windows L3 mutation failed at operation index ' + $operationIndex + ' (kind=' + $kind + ', ifIndex=' + $ifIndexText + ', target=' + $target + '): ' + [string]$_.Exception.Message)
                }
                $operationIndex++
            }
            return [ordered]@{ ok = $true; snapshot = (Get-Tsl3Snapshot) }
        }
        """;
}
