using System.Collections.Immutable;
using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;
using TsubasaSharp.SplitTun.Addressing;
using TsubasaSharp.SplitTun.Platform;
using TsubasaSharp.Tun.Platform;

namespace TsubasaSharp.Tun.Windows;

/// <summary>
/// Bounded Windows NetTCPIP adapter for the platform-neutral SplitTun plan. It supports an existing, up, IPv4 Wintun
/// adapter (identified by name and the Wintun interface-description prefix), its MTU, interface metric, one explicit
/// /32 IPv4 address, IPv4 capture routes on that adapter, and IPv4 bypass routes through the unambiguous lowest-metric
/// non-Wintun IPv4 default path. IPv6 and plans with overlapping/duplicate requirements are refused before any write.
/// Prepare is read-only. Writes use only the injected absolute PowerShell executable path and its argument vector (no
/// cmd.exe, no shell, no command-string interpolation); script parameters travel as a base64 JSON request inside an
/// encoded PowerShell payload. This adapter does not configure DNS, firewall, WFP, DHCP, NRPT, proxy, or adapter
/// creation/enablement, and it does not create the Wintun device. It is validated only through a scripted fake runner;
/// no live Windows route/address/MTU path has been exercised by this repository's ordinary tests.
/// </summary>
public sealed class WindowsTunPlatformBackend : ITunPlatformBackend
{
    public const string DefaultPowerShellPath = @"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe";
    internal const string WintunDescriptionPrefix = "Wintun Userspace Tunnel";

    private const string InterfaceMtuArea = "windows.interface.mtu";
    private const string InterfaceMetricArea = "windows.interface.metric";
    private const string AddressArea = "windows.address.v4";
    private const string RouteArea = "windows.route.v4";
    private const string NetMgmtProtocol = "NetMgmt";
    private const string CaptureRole = "capture";
    private const string BypassRole = "bypass";

    private static readonly JsonSerializerOptions JsonOptions = new() { PropertyNameCaseInsensitive = true };

    private const string PowerShellScriptTemplate = """
        $ErrorActionPreference = 'Stop'
        $ProgressPreference = 'SilentlyContinue'
        $WarningPreference = 'SilentlyContinue'
        $requestText = [System.Text.Encoding]::UTF8.GetString([System.Convert]::FromBase64String('__REQUEST_BASE64__'))
        $request = ConvertFrom-Json -InputObject $requestText

        switch ([string]$request.op) {
            'snapshot' {
                $adapters = @(Get-NetAdapter -ErrorAction SilentlyContinue | Select-Object Name, InterfaceIndex, InterfaceDescription, Status)
                $ipInterfaces = @(Get-NetIPInterface -AddressFamily IPv4 -PolicyStore ActiveStore -ErrorAction SilentlyContinue | Select-Object InterfaceIndex, InterfaceAlias, NlMtuBytes, InterfaceMetric, ConnectionState, Dhcp)
                $addresses = @(Get-NetIPAddress -AddressFamily IPv4 -PolicyStore ActiveStore -ErrorAction SilentlyContinue | Select-Object InterfaceIndex, IPAddress, PrefixLength, AddressState, PrefixOrigin)
                $routes = @(Get-NetRoute -AddressFamily IPv4 -PolicyStore ActiveStore -ErrorAction SilentlyContinue | Select-Object DestinationPrefix, InterfaceIndex, NextHop, RouteMetric, Protocol)
                $result = [ordered]@{
                    adapters = @($adapters)
                    ipInterfaces = @($ipInterfaces)
                    addresses = @($addresses)
                    routes = @($routes)
                }
                $result | ConvertTo-Json -Depth 5 -Compress
                break
            }
            'setMtu' {
                Set-NetIPInterface -InterfaceIndex ([int]$request.ifIndex) -AddressFamily IPv4 -NlMtuBytes ([int]$request.mtu) -PolicyStore ActiveStore -ErrorAction Stop | Out-Null
                '{"ok":true}'
                break
            }
            'setMetric' {
                Set-NetIPInterface -InterfaceIndex ([int]$request.ifIndex) -AddressFamily IPv4 -InterfaceMetric ([int]$request.metric) -PolicyStore ActiveStore -ErrorAction Stop | Out-Null
                '{"ok":true}'
                break
            }
            'addAddress' {
                New-NetIPAddress -InterfaceIndex ([int]$request.ifIndex) -AddressFamily IPv4 -IPAddress ([string]$request.ipAddress) -PrefixLength ([int]$request.prefixLength) -PolicyStore ActiveStore -ErrorAction Stop | Out-Null
                '{"ok":true}'
                break
            }
            'removeAddress' {
                Remove-NetIPAddress -InterfaceIndex ([int]$request.ifIndex) -AddressFamily IPv4 -IPAddress ([string]$request.ipAddress) -PrefixLength ([int]$request.prefixLength) -PolicyStore ActiveStore -Confirm:$false -ErrorAction Stop | Out-Null
                '{"ok":true}'
                break
            }
            'addRoute' {
                New-NetRoute -DestinationPrefix ([string]$request.destinationPrefix) -InterfaceIndex ([int]$request.ifIndex) -NextHop ([string]$request.nextHop) -RouteMetric ([int]$request.routeMetric) -PolicyStore ActiveStore -ErrorAction Stop | Out-Null
                '{"ok":true}'
                break
            }
            'removeRoute' {
                Get-NetRoute -DestinationPrefix ([string]$request.destinationPrefix) -InterfaceIndex ([int]$request.ifIndex) -NextHop ([string]$request.nextHop) -RouteMetric ([int]$request.routeMetric) -PolicyStore ActiveStore -ErrorAction Stop | Remove-NetRoute -Confirm:$false -ErrorAction Stop | Out-Null
                '{"ok":true}'
                break
            }
            default {
                throw 'Unsupported Windows TUN platform operation.'
            }
        }
        """;

    private readonly ICommandRunner _runner;
    private readonly string _powerShellPath;
    private readonly WindowsPlatformOptions _options;

    public WindowsTunPlatformBackend(string powerShellExecutablePath = DefaultPowerShellPath, WindowsPlatformOptions? options = null)
        : this(CreateSystemBackend(powerShellExecutablePath, options))
    {
    }

    private WindowsTunPlatformBackend((ICommandRunner Runner, string Path, WindowsPlatformOptions Options) setup)
        : this(setup.Runner, setup.Path, setup.Options)
    {
    }

    internal WindowsTunPlatformBackend(ICommandRunner runner, string powerShellExecutablePath = DefaultPowerShellPath, WindowsPlatformOptions? options = null)
    {
        ArgumentNullException.ThrowIfNull(runner);
        ValidatePowerShellPath(powerShellExecutablePath);
        WindowsPlatformOptions validated = options ?? new WindowsPlatformOptions();
        validated.Validate();
        _runner = runner;
        _powerShellPath = powerShellExecutablePath;
        _options = validated;
    }

    private static (ICommandRunner Runner, string Path, WindowsPlatformOptions Options) CreateSystemBackend(string path, WindowsPlatformOptions? options)
    {
        if (!OperatingSystem.IsWindows())
        {
            throw new PlatformNotSupportedException("The Windows NetTCPIP TUN platform backend is implemented only for Windows; other operating systems are explicitly unsupported.");
        }
        WindowsPlatformOptions validated = options ?? new WindowsPlatformOptions();
        validated.Validate();
        return (new SystemCommandRunner(), path, validated);
    }

    internal static WindowsTunPlatformBackend CreateForTesting(ICommandRunner runner, string powerShellExecutablePath = DefaultPowerShellPath, WindowsPlatformOptions? options = null)
        => new(runner, powerShellExecutablePath, options);

    public string PlatformId => "windows-tun";

    public async ValueTask<PlatformChangeSet> PrepareAsync(PlatformTunPlan plan, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(plan);
        cancellationToken.ThrowIfCancellationRequested();
        ValidatePlanRequest(plan);
        TunInterfaceRequest requested = plan.Interface;
        Snapshot snapshot = await ReadSnapshotAsync(cancellationToken).ConfigureAwait(false);
        SnapshotAdapter adapter = RequireWintunAdapter(snapshot, requested.Name, "interface.missing", "interface.kind");
        if (!string.Equals(adapter.Status, "Up", StringComparison.OrdinalIgnoreCase))
        {
            throw new WindowsPlatformBackendException("interface.not-up", $"The Wintun adapter '{adapter.Name}' is in status '{adapter.Status}', not Up. Bring the Wintun session up before preparing a transaction.");
        }
        SnapshotIpInterface ip = RequireIpInterface(snapshot, adapter.InterfaceIndex, "interface.ipv4-missing");
        if (ip.NlMtuBytes is < 1 or > 65535)
        {
            throw new WindowsPlatformBackendException("interface.mtu-invalid", $"The Wintun adapter '{adapter.Name}' reports an invalid IPv4 MTU {ip.NlMtuBytes}.");
        }
        if (ip.InterfaceMetric is < 1 or > 65535)
        {
            throw new WindowsPlatformBackendException("interface.metric-invalid", $"The Wintun adapter '{adapter.Name}' reports an invalid IPv4 interface metric {ip.InterfaceMetric}.");
        }
        string alias = adapter.Name;
        ImmutableArray<PlatformResourceChange>.Builder changes = ImmutableArray.CreateBuilder<PlatformResourceChange>();

        // Scalar resources carry their observed baseline and requested value in the key. A write may move only between
        // those two values, so a concurrent foreign MTU or metric change is refused instead of overwritten.
        changes.Add(Change(
            new PlatformResourceKey(InterfaceMtuArea, MtuKeyName(alias, ip.NlMtuBytes, requested.Mtu)),
            requested.Mtu.ToString(CultureInfo.InvariantCulture)));

        if (requested.IPv4Address is not null)
        {
            string addressText = FormatAddress(requested.IPv4Address, 32);
            string[] existingAddresses = snapshot.Addresses
                .Where(address => address.InterfaceIndex == adapter.InterfaceIndex)
                .Select(address => FormatAddress(address.Address, address.PrefixLength))
                .OrderBy(text => text, StringComparer.Ordinal)
                .ToArray();
            if (existingAddresses.Length != 0)
            {
                throw new WindowsPlatformBackendException(
                    "address.collision",
                    $"The Wintun interface '{alias}' already has IPv4 address state '{string.Join(",", existingAddresses)}'. Refusing to adopt or replace an existing interface address.");
            }
            changes.Add(Change(new PlatformResourceKey(AddressArea, alias + "|" + addressText), addressText));
        }

        ImmutableArray<PlatformRouteRequirement> captures = plan.CaptureRoutes;
        // The plan always carries IPv6 protection prefixes. They are inert here: this adapter installs no IPv6
        // capture route, so IPv6 stays on the original OS path without any IPv6 mutation. Any IPv6 capture request
        // was already refused fail-closed by ValidatePlanRequest.
        ImmutableArray<PlatformRouteRequirement> bypasses = plan.BypassRoutes.Where(route => route.Prefix.IsIPv4).ToImmutableArray();
        bool hasCapture = captures.Length != 0;
        int plannedTunMetric = ip.InterfaceMetric;

        if (hasCapture)
        {
            plannedTunMetric = Math.Min(ip.InterfaceMetric, _options.TunInterfaceMetric);
            changes.Add(Change(
                new PlatformResourceKey(InterfaceMetricArea, MetricKeyName(alias, ip.InterfaceMetric, plannedTunMetric)),
                plannedTunMetric.ToString(CultureInfo.InvariantCulture)));

            // No route, present or future, may already steer any part of a bypass prefix into the owned Wintun adapter.
            if (bypasses.Length != 0)
            {
                foreach (SnapshotRoute existing in snapshot.Routes.Where(route => route.InterfaceIndex == adapter.InterfaceIndex))
                {
                    foreach (PlatformRouteRequirement bypass in bypasses)
                    {
                        if (IpPrefixMath.Intersect(new[] { existing.Prefix }, new[] { bypass.Prefix }).Length != 0)
                        {
                            throw new WindowsPlatformBackendException(
                                "route.collision",
                                $"The owned Wintun interface '{alias}' already has IPv4 route {existing.Prefix}, which overlaps bypass prefix {bypass.Prefix}. Refusing to share the bypass path with an existing TUN route.");
                        }
                    }
                }
            }

            foreach (PlatformRouteRequirement capture in captures)
            {
                SnapshotRoute? onTun = snapshot.Routes.FirstOrDefault(route => route.Prefix == capture.Prefix && route.InterfaceIndex == adapter.InterfaceIndex);
                if (onTun is not null)
                {
                    throw new WindowsPlatformBackendException(
                        "route.collision",
                        $"The owned Wintun interface '{alias}' already has IPv4 route {capture.Prefix} (next hop {onTun.NextHop}, metric {onTun.RouteMetric}, protocol {onTun.Protocol}). Refusing to adopt or replace it.");
                }
            }

            int captureEffectiveMetric = checked(plannedTunMetric + _options.CaptureRouteMetric);
            foreach (PlatformRouteRequirement capture in captures)
            {
                foreach (SnapshotRoute existing in snapshot.Routes.Where(route => route.Prefix == capture.Prefix && route.InterfaceIndex != adapter.InterfaceIndex))
                {
                    int existingEffective = EffectiveMetric(snapshot, existing);
                    if (existingEffective <= captureEffectiveMetric)
                    {
                        throw new WindowsPlatformBackendException(
                            "route.metric-conflict",
                            $"Existing IPv4 route {existing.Prefix} on interface index {existing.InterfaceIndex} has effective metric {existingEffective}; the planned Wintun capture route would have effective metric {captureEffectiveMetric}. Refusing a route that would not win prefix selection.");
                    }
                }
            }

            PhysicalPath? physical = null;
            if (bypasses.Length != 0)
            {
                physical = SelectPhysicalPath(snapshot, adapter.InterfaceIndex);
                int bypassEffectiveMetric = checked(physical.Value.Interface.InterfaceMetric + _options.BypassRouteMetric);
                foreach (PlatformRouteRequirement bypass in bypasses)
                {
                    SnapshotRoute? onPhysical = snapshot.Routes.FirstOrDefault(route => route.Prefix == bypass.Prefix && route.InterfaceIndex == physical.Value.Route.InterfaceIndex);
                    if (onPhysical is not null)
                    {
                        throw new WindowsPlatformBackendException(
                            "route.collision",
                            $"The original non-Wintun interface '{physical.Value.Adapter.Name}' already has IPv4 route {bypass.Prefix} (next hop {onPhysical.NextHop}, metric {onPhysical.RouteMetric}, protocol {onPhysical.Protocol}). Refusing to adopt or replace a foreign bypass route.");
                    }
                }
                foreach (PlatformRouteRequirement bypass in bypasses)
                {
                    foreach (SnapshotRoute existing in snapshot.Routes.Where(route => route.Prefix == bypass.Prefix && route.InterfaceIndex != physical.Value.Route.InterfaceIndex))
                    {
                        int existingEffective = EffectiveMetric(snapshot, existing);
                        if (existingEffective <= bypassEffectiveMetric)
                        {
                            throw new WindowsPlatformBackendException(
                                "route.metric-conflict",
                                $"Existing IPv4 route {existing.Prefix} on interface index {existing.InterfaceIndex} has effective metric {existingEffective}; the planned bypass route would have effective metric {bypassEffectiveMetric}. Refusing an ambiguous bypass path.");
                        }
                    }
                }
            }

            // Bypass routes must exist before any capture route, otherwise a default capture briefly sends protected
            // destinations into the TUN before the physical-path exception is installed.
            if (physical is not null)
            {
                string physicalAlias = physical.Value.Adapter.Name;
                string physicalNextHop = physical.Value.Route.NextHop.ToString();
                foreach (PlatformRouteRequirement bypass in bypasses)
                {
                    string prefix = bypass.Prefix.ToString();
                    string routeValue = RouteValue(prefix, physicalAlias, physicalNextHop, _options.BypassRouteMetric, NetMgmtProtocol);
                    changes.Add(Change(
                        new PlatformResourceKey(RouteArea, RouteKeyName(BypassRole, prefix, physicalAlias, physicalNextHop, _options.BypassRouteMetric)),
                        routeValue));
                }
            }

            string captureNextHop = IPAddress.Any.ToString();
            foreach (PlatformRouteRequirement capture in captures)
            {
                string prefix = capture.Prefix.ToString();
                string routeValue = RouteValue(prefix, alias, captureNextHop, _options.CaptureRouteMetric, NetMgmtProtocol);
                changes.Add(Change(
                    new PlatformResourceKey(RouteArea, RouteKeyName(CaptureRole, prefix, alias, captureNextHop, _options.CaptureRouteMetric)),
                    routeValue));
            }
        }

        string physicalDescription = hasCapture && bypasses.Length != 0
            ? "through the lowest-metric non-Wintun IPv4 default path"
            : "without bypass routes";
        return new PlatformChangeSet
        {
            Description = $"Windows TUN plan for '{alias}' (IPv4 captures: {captures.Length}; bypass requirements: {bypasses.Length}; {physicalDescription}); IPv6, DNS, firewall and WFP are not changed.",
            Changes = changes.ToImmutable(),
        };
    }

    public async ValueTask<string?> ReadAsync(PlatformResourceKey key, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        if (key.Area == InterfaceMtuArea)
        {
            MtuResource mtu = ParseMtuKey(key);
            Snapshot snapshot = await ReadSnapshotAsync(cancellationToken).ConfigureAwait(false);
            SnapshotAdapter? adapter = FindAdapter(snapshot, mtu.Alias);
            if (adapter is null)
            {
                return null;
            }
            SnapshotIpInterface? ip = FindIpInterface(snapshot, adapter.InterfaceIndex);
            return ip?.NlMtuBytes.ToString(CultureInfo.InvariantCulture);
        }
        if (key.Area == InterfaceMetricArea)
        {
            MetricResource metric = ParseMetricKey(key);
            Snapshot snapshot = await ReadSnapshotAsync(cancellationToken).ConfigureAwait(false);
            SnapshotAdapter? adapter = FindAdapter(snapshot, metric.Alias);
            if (adapter is null)
            {
                return null;
            }
            SnapshotIpInterface? ip = FindIpInterface(snapshot, adapter.InterfaceIndex);
            return ip?.InterfaceMetric.ToString(CultureInfo.InvariantCulture);
        }
        if (key.Area == AddressArea)
        {
            AddressResource address = ParseAddressKey(key);
            Snapshot snapshot = await ReadSnapshotAsync(cancellationToken).ConfigureAwait(false);
            SnapshotAdapter? adapter = FindAdapter(snapshot, address.Alias);
            return adapter is null ? null : ReadAddressValue(snapshot, adapter.InterfaceIndex);
        }
        if (key.Area == RouteArea)
        {
            RouteResource route = ParseRouteKey(key);
            Snapshot snapshot = await ReadSnapshotAsync(cancellationToken).ConfigureAwait(false);
            SnapshotAdapter? adapter = FindAdapter(snapshot, route.TargetAlias);
            return adapter is null ? null : ReadRouteValue(snapshot, route, adapter.InterfaceIndex);
        }
        throw new ArgumentException($"Unknown Windows TUN platform resource key '{key}'.", nameof(key));
    }

    public async ValueTask WriteAsync(PlatformResourceKey key, string? value, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        if (key.Area == InterfaceMtuArea)
        {
            await WriteMtuAsync(key, value, cancellationToken).ConfigureAwait(false);
            return;
        }
        if (key.Area == InterfaceMetricArea)
        {
            await WriteMetricAsync(key, value, cancellationToken).ConfigureAwait(false);
            return;
        }
        if (key.Area == AddressArea)
        {
            await WriteAddressAsync(key, value, cancellationToken).ConfigureAwait(false);
            return;
        }
        if (key.Area == RouteArea)
        {
            await WriteRouteAsync(key, value, cancellationToken).ConfigureAwait(false);
            return;
        }
        throw new ArgumentException($"Unknown Windows TUN platform resource key '{key}'.", nameof(key));
    }

    private async ValueTask WriteMtuAsync(PlatformResourceKey key, string? value, CancellationToken cancellationToken)
    {
        MtuResource resource = ParseMtuKey(key);
        if (!int.TryParse(value, NumberStyles.None, CultureInfo.InvariantCulture, out int target) || target is < 1 or > 65535)
        {
            throw new WindowsPlatformBackendException("write.mtu", $"MTU resource '{key}' requires a decimal MTU between 1 and 65535; observed value '{value ?? "<null>"}'.");
        }
        if (target != resource.Original && target != resource.Desired)
        {
            throw new WindowsPlatformBackendException("write.mtu", $"MTU resource '{key}' permits only the prepared baseline {resource.Original} or desired value {resource.Desired}; observed '{target}'.");
        }
        Snapshot snapshot = await ReadSnapshotAsync(cancellationToken).ConfigureAwait(false);
        SnapshotAdapter adapter = RequireWintunAdapter(snapshot, resource.Alias, "write.mtu.interface-missing", "write.mtu.interface-kind");
        SnapshotIpInterface ip = RequireIpInterface(snapshot, adapter.InterfaceIndex, "write.mtu.ipv4-missing");
        if (ip.NlMtuBytes == target)
        {
            return;
        }
        bool allowedTransition = (ip.NlMtuBytes == resource.Original && target == resource.Desired)
            || (ip.NlMtuBytes == resource.Desired && target == resource.Original);
        if (!allowedTransition)
        {
            throw new WindowsPlatformBackendException(
                "write.mtu-collision",
                $"Cannot write MTU {target} for '{resource.Alias}': current MTU {ip.NlMtuBytes} is neither the expected side of the prepared baseline {resource.Original} -> {resource.Desired} nor the target. Refusing to overwrite a concurrent change.");
        }
        await RunMutationAsync("setMtu", new Dictionary<string, object?> { ["ifIndex"] = adapter.InterfaceIndex, ["mtu"] = target }, "mtu.set", cancellationToken).ConfigureAwait(false);
    }

    private async ValueTask WriteMetricAsync(PlatformResourceKey key, string? value, CancellationToken cancellationToken)
    {
        MetricResource resource = ParseMetricKey(key);
        if (!int.TryParse(value, NumberStyles.None, CultureInfo.InvariantCulture, out int target) || target is < 1 or > 9999)
        {
            throw new WindowsPlatformBackendException("write.metric", $"Interface-metric resource '{key}' requires a decimal metric between 1 and 9999; observed value '{value ?? "<null>"}'.");
        }
        if (target != resource.Original && target != resource.Desired)
        {
            throw new WindowsPlatformBackendException("write.metric", $"Interface-metric resource '{key}' permits only the prepared baseline {resource.Original} or desired value {resource.Desired}; observed '{target}'.");
        }
        Snapshot snapshot = await ReadSnapshotAsync(cancellationToken).ConfigureAwait(false);
        SnapshotAdapter adapter = RequireWintunAdapter(snapshot, resource.Alias, "write.metric.interface-missing", "write.metric.interface-kind");
        SnapshotIpInterface ip = RequireIpInterface(snapshot, adapter.InterfaceIndex, "write.metric.ipv4-missing");
        if (ip.InterfaceMetric == target)
        {
            return;
        }
        bool allowedTransition = (ip.InterfaceMetric == resource.Original && target == resource.Desired)
            || (ip.InterfaceMetric == resource.Desired && target == resource.Original);
        if (!allowedTransition)
        {
            throw new WindowsPlatformBackendException(
                "write.metric-collision",
                $"Cannot write interface metric {target} for '{resource.Alias}': current metric {ip.InterfaceMetric} is neither the expected side of the prepared baseline {resource.Original} -> {resource.Desired} nor the target. Refusing to overwrite a concurrent change.");
        }
        await RunMutationAsync("setMetric", new Dictionary<string, object?> { ["ifIndex"] = adapter.InterfaceIndex, ["metric"] = target }, "metric.set", cancellationToken).ConfigureAwait(false);
    }

    private async ValueTask WriteAddressAsync(PlatformResourceKey key, string? value, CancellationToken cancellationToken)
    {
        AddressResource resource = ParseAddressKey(key);
        string expected = FormatAddress(resource.Address, resource.PrefixLength);
        if (value is not null && !string.Equals(value, expected, StringComparison.Ordinal))
        {
            throw new WindowsPlatformBackendException("write.address", $"Address resource '{key}' requires value '{expected}'; observed '{value}'.");
        }
        Snapshot snapshot = await ReadSnapshotAsync(cancellationToken).ConfigureAwait(false);
        SnapshotAdapter adapter = RequireWintunAdapter(snapshot, resource.Alias, "write.address.interface-missing", "write.address.interface-kind");
        string? current = ReadAddressValue(snapshot, adapter.InterfaceIndex);
        if (value is null)
        {
            if (current is null)
            {
                return;
            }
            if (!string.Equals(current, expected, StringComparison.Ordinal))
            {
                throw new WindowsPlatformBackendException(
                    "write.address-collision",
                    $"Cannot remove IPv4 address resource '{expected}' from '{adapter.Name}': current interface address state '{current}' does not match. Refusing to delete or adopt a foreign address.");
            }
            await RunMutationAsync(
                "removeAddress",
                new Dictionary<string, object?>
                {
                    ["ifIndex"] = adapter.InterfaceIndex,
                    ["ipAddress"] = resource.Address.ToString(),
                    ["prefixLength"] = resource.PrefixLength,
                },
                "address.remove",
                cancellationToken).ConfigureAwait(false);
            return;
        }
        if (string.Equals(current, expected, StringComparison.Ordinal))
        {
            return;
        }
        if (current is not null)
        {
            throw new WindowsPlatformBackendException(
                "write.address-collision",
                $"Cannot add IPv4 address '{expected}' to '{adapter.Name}': current interface address state '{current}' requires manual reconciliation.");
        }
        await RunMutationAsync(
            "addAddress",
            new Dictionary<string, object?>
            {
                ["ifIndex"] = adapter.InterfaceIndex,
                ["ipAddress"] = resource.Address.ToString(),
                ["prefixLength"] = resource.PrefixLength,
            },
            "address.add",
            cancellationToken).ConfigureAwait(false);
    }

    private async ValueTask WriteRouteAsync(PlatformResourceKey key, string? value, CancellationToken cancellationToken)
    {
        RouteResource resource = ParseRouteKey(key);
        string expected = ExpectedRouteValue(resource);
        if (value is not null && !string.Equals(value, expected, StringComparison.Ordinal))
        {
            throw new WindowsPlatformBackendException("write.route", $"Route resource '{key}' requires value '{expected}'; observed '{value}'.");
        }
        Snapshot snapshot = await ReadSnapshotAsync(cancellationToken).ConfigureAwait(false);
        SnapshotAdapter adapter = snapshot.Adapters.FirstOrDefault(candidate => string.Equals(candidate.Name, resource.TargetAlias, StringComparison.OrdinalIgnoreCase))
            ?? throw new WindowsPlatformBackendException("write.route.interface-missing", $"Cannot write route {resource.Prefix}: target interface '{resource.TargetAlias}' no longer exists.");
        bool isWintun = IsWintun(adapter);
        if (resource.Role == CaptureRole ? !isWintun : isWintun)
        {
            throw new WindowsPlatformBackendException(
                "write.route.interface-kind",
                resource.Role == CaptureRole
                    ? $"Capture route {resource.Prefix} may target only the owned Wintun adapter; '{adapter.Name}' has description '{adapter.Description}'."
                    : $"Bypass route {resource.Prefix} must target a non-Wintun path; '{adapter.Name}' is a Wintun adapter.");
        }
        string? current = ReadRouteValue(snapshot, resource, adapter.InterfaceIndex);
        if (value is null)
        {
            if (current is null)
            {
                return;
            }
            if (!string.Equals(current, expected, StringComparison.Ordinal))
            {
                throw new WindowsPlatformBackendException(
                    "write.route-collision",
                    $"Cannot remove {resource.Role} route '{resource.Prefix}' from '{adapter.Name}': actual state '{current}' does not match the journaled route '{expected}'. Refusing to delete a changed or foreign route.");
            }
            await RunMutationAsync(
                "removeRoute",
                new Dictionary<string, object?>
                {
                    ["destinationPrefix"] = resource.Prefix.ToString(),
                    ["ifIndex"] = adapter.InterfaceIndex,
                    ["nextHop"] = resource.NextHop.ToString(),
                    ["routeMetric"] = resource.RouteMetric,
                },
                "route.remove",
                cancellationToken).ConfigureAwait(false);
            return;
        }
        if (string.Equals(current, expected, StringComparison.Ordinal))
        {
            EnsureRoutePriority(snapshot, resource, adapter.InterfaceIndex);
            return;
        }
        if (current is not null)
        {
            throw new WindowsPlatformBackendException(
                "write.route-collision",
                $"Cannot install {resource.Role} route '{resource.Prefix}' on '{adapter.Name}': actual state '{current}' does not match the expected route '{expected}'. Refusing manual reconciliation by overwrite.");
        }
        EnsureRoutePriority(snapshot, resource, adapter.InterfaceIndex);
        await RunMutationAsync(
            "addRoute",
            new Dictionary<string, object?>
            {
                ["destinationPrefix"] = resource.Prefix.ToString(),
                ["ifIndex"] = adapter.InterfaceIndex,
                ["nextHop"] = resource.NextHop.ToString(),
                ["routeMetric"] = resource.RouteMetric,
            },
            resource.Role == CaptureRole ? "route.capture-add" : "route.bypass-add",
            cancellationToken).ConfigureAwait(false);
    }

    private void EnsureRoutePriority(Snapshot snapshot, RouteResource resource, int targetInterfaceIndex)
    {
        SnapshotIpInterface targetIp = RequireIpInterface(snapshot, targetInterfaceIndex, "write.route.ipv4-missing");
        int desiredEffectiveMetric = checked(targetIp.InterfaceMetric + resource.RouteMetric);
        foreach (SnapshotRoute existing in snapshot.Routes)
        {
            if (existing.Prefix != resource.Prefix || existing.InterfaceIndex == targetInterfaceIndex)
            {
                continue;
            }
            int existingEffectiveMetric = EffectiveMetric(snapshot, existing);
            if (existingEffectiveMetric <= desiredEffectiveMetric)
            {
                throw new WindowsPlatformBackendException(
                    "route.metric-conflict",
                    $"Cannot install {resource.Role} route '{resource.Prefix}' with effective metric {desiredEffectiveMetric}: interface index {existing.InterfaceIndex} already has route {existing.Prefix} with effective metric {existingEffectiveMetric}. Refusing a route that would not win prefix selection.");
            }
        }
    }

    private PhysicalPath SelectPhysicalPath(Snapshot snapshot, int tunInterfaceIndex)
    {
        SnapshotRoute[] candidates = snapshot.Routes
            .Where(route => route.Prefix == IpPrefix.IPv4All && route.InterfaceIndex != tunInterfaceIndex)
            .ToArray();
        if (candidates.Length == 0)
        {
            throw new WindowsPlatformBackendException("route.no-physical-default", "No non-Wintun IPv4 default route exists to preserve the bypass path. Refusing to prepare capture routes without a verified original path.");
        }
        (SnapshotRoute Route, int EffectiveMetric)[] measured = candidates
            .Select(route => (Route: route, EffectiveMetric: EffectiveMetric(snapshot, route)))
            .ToArray();
        int best = measured.Min(item => item.EffectiveMetric);
        (SnapshotRoute Route, int EffectiveMetric)[] winners = measured.Where(item => item.EffectiveMetric == best).ToArray();
        if (winners.Length != 1)
        {
            throw new WindowsPlatformBackendException(
                "route.ambiguous-default",
                $"Found {winners.Length} non-Wintun IPv4 default routes tied at effective metric {best}. Refusing to choose a bypass path without a unique original default.");
        }
        SnapshotRoute chosen = winners[0].Route;
        SnapshotIpInterface chosenIp = RequireIpInterface(snapshot, chosen.InterfaceIndex, "snapshot.incomplete");
        SnapshotAdapter chosenAdapter = snapshot.Adapters.FirstOrDefault(adapter => adapter.InterfaceIndex == chosen.InterfaceIndex)
            ?? throw new WindowsPlatformBackendException("snapshot.incomplete", $"The original default route references interface index {chosen.InterfaceIndex}, which has no adapter record.");
        if (IsWintun(chosenAdapter))
        {
            throw new WindowsPlatformBackendException(
                "route.physical-is-wintun",
                $"The best non-target IPv4 default route is on Wintun interface '{chosenAdapter.Name}'. Refusing to install bypass routes on another Wintun interface.");
        }
        ValidateDiscoveredAlias(chosenAdapter.Name, chosenIp.InterfaceAlias);
        return new PhysicalPath(chosen, chosenIp, chosenAdapter);
    }

    private async ValueTask<Snapshot> ReadSnapshotAsync(CancellationToken cancellationToken)
    {
        CommandRequest request = BuildRequest("snapshot", new Dictionary<string, object?>());
        CommandResult result = await _runner.RunAsync(request, cancellationToken).ConfigureAwait(false);
        if (result.ExitCode != 0)
        {
            throw CommandFailure("snapshot.read", result);
        }
        SnapshotDto? document;
        try
        {
            document = JsonSerializer.Deserialize<SnapshotDto>(result.StandardOutput, JsonOptions);
        }
        catch (JsonException exception)
        {
            throw new WindowsPlatformBackendException("snapshot.parse", "Could not parse the JSON snapshot returned by the Windows NetTCPIP script.", innerException: exception);
        }
        if (document is null)
        {
            throw new WindowsPlatformBackendException("snapshot.parse", "The Windows NetTCPIP snapshot was empty JSON null.");
        }
        return NormalizeSnapshot(document);
    }

    private async ValueTask RunMutationAsync(string op, Dictionary<string, object?> parameters, string operation, CancellationToken cancellationToken)
    {
        CommandRequest request = BuildRequest(op, parameters);
        CommandResult result = await _runner.RunAsync(request, cancellationToken).ConfigureAwait(false);
        if (result.ExitCode != 0)
        {
            throw CommandFailure(operation, result);
        }
    }

    private CommandRequest BuildRequest(string op, Dictionary<string, object?> parameters)
    {
        Dictionary<string, object?> payload = new(parameters, StringComparer.Ordinal) { ["op"] = op };
        string requestJson = JsonSerializer.Serialize(payload);
        string requestBase64 = Convert.ToBase64String(Encoding.UTF8.GetBytes(requestJson));
        string script = PowerShellScriptTemplate.Replace("__REQUEST_BASE64__", requestBase64, StringComparison.Ordinal);
        string encoded = Convert.ToBase64String(Encoding.Unicode.GetBytes(script));
        return new CommandRequest(
            _powerShellPath,
            ImmutableArray.Create("-NoLogo", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-EncodedCommand", encoded));
    }

    private static WindowsPlatformBackendException CommandFailure(string operation, CommandResult result)
    {
        string error = result.StandardError.Trim();
        string output = result.StandardOutput.Trim();
        string detail = string.IsNullOrEmpty(error) ? output : error;
        if (detail.Length > 600)
        {
            detail = detail[..600] + "...";
        }
        return new WindowsPlatformBackendException(operation, $"Windows PowerShell command for '{operation}' exited with code {result.ExitCode}: {detail}", result.ExitCode);
    }

    private static Snapshot NormalizeSnapshot(SnapshotDto document)
    {
        List<SnapshotAdapter> adapters = new();
        foreach (AdapterDto adapter in document.Adapters ?? [])
        {
            if (adapter is null || adapter.InterfaceIndex <= 0)
            {
                throw ParseFailure("adapter record is null or has a non-positive InterfaceIndex");
            }
            adapters.Add(new SnapshotAdapter(adapter.Name ?? "", adapter.InterfaceIndex, adapter.InterfaceDescription ?? "", adapter.Status ?? ""));
        }
        List<SnapshotIpInterface> interfaces = new();
        foreach (IpInterfaceDto ip in document.IpInterfaces ?? [])
        {
            if (ip is null || ip.InterfaceIndex <= 0 || ip.NlMtuBytes is < 0 or > 65535 || ip.InterfaceMetric is < 0 or > 65535)
            {
                throw ParseFailure("IP interface record is null or has invalid numeric fields");
            }
            interfaces.Add(new SnapshotIpInterface(ip.InterfaceIndex, ip.InterfaceAlias ?? "", ip.NlMtuBytes, ip.InterfaceMetric));
        }
        List<SnapshotAddress> addresses = new();
        foreach (AddressDto address in document.Addresses ?? [])
        {
            if (address is null || address.InterfaceIndex <= 0 || address.PrefixLength is < 0 or > 32
                || !IPAddress.TryParse(address.IPAddress, out IPAddress? parsed) || parsed.AddressFamily != AddressFamily.InterNetwork)
            {
                throw ParseFailure("address record is null or invalid");
            }
            addresses.Add(new SnapshotAddress(address.InterfaceIndex, parsed, address.PrefixLength));
        }
        List<SnapshotRoute> routes = new();
        foreach (RouteDto route in document.Routes ?? [])
        {
            if (route is null || route.InterfaceIndex <= 0 || route.RouteMetric is < 0 or > 65535
                || !IpPrefix.TryParse(route.DestinationPrefix, out IpPrefix prefix) || !prefix.IsIPv4
                || !IPAddress.TryParse(route.NextHop, out IPAddress? nextHop) || nextHop.AddressFamily != AddressFamily.InterNetwork)
            {
                throw ParseFailure("route record is null or invalid");
            }
            routes.Add(new SnapshotRoute(prefix, route.InterfaceIndex, nextHop, route.RouteMetric, route.Protocol ?? ""));
        }
        return new Snapshot(adapters, interfaces, addresses, routes);
    }

    private static WindowsPlatformBackendException ParseFailure(string detail)
        => new("snapshot.parse", "The Windows NetTCPIP snapshot is malformed: " + detail + ".");

    private static SnapshotAdapter? FindAdapter(Snapshot snapshot, string alias)
        => snapshot.Adapters.FirstOrDefault(adapter => string.Equals(adapter.Name, alias, StringComparison.OrdinalIgnoreCase));

    private static SnapshotIpInterface? FindIpInterface(Snapshot snapshot, int interfaceIndex)
        => snapshot.IpInterfaces.FirstOrDefault(ip => ip.InterfaceIndex == interfaceIndex);

    private static SnapshotIpInterface RequireIpInterface(Snapshot snapshot, int interfaceIndex, string operation)
        => FindIpInterface(snapshot, interfaceIndex)
            ?? throw new WindowsPlatformBackendException(operation, $"Interface index {interfaceIndex} has no active IPv4 NetIPInterface record; IPv6 and inactive IPv4 interfaces are unsupported.");

    private static SnapshotAdapter RequireWintunAdapter(Snapshot snapshot, string alias, string missingOperation, string kindOperation)
    {
        SnapshotAdapter adapter = FindAdapter(snapshot, alias)
            ?? throw new WindowsPlatformBackendException(missingOperation, $"The requested Wintun adapter '{alias}' does not exist.");
        if (!IsWintun(adapter))
        {
            throw new WindowsPlatformBackendException(kindOperation, $"The adapter '{adapter.Name}' has description '{adapter.Description}', not a Wintun Userspace Tunnel adapter. Refusing to configure a foreign adapter.");
        }
        return adapter;
    }

    private static bool IsWintun(SnapshotAdapter adapter)
        => adapter.Description.StartsWith(WintunDescriptionPrefix, StringComparison.OrdinalIgnoreCase);

    private static int EffectiveMetric(Snapshot snapshot, SnapshotRoute route)
    {
        SnapshotIpInterface ip = FindIpInterface(snapshot, route.InterfaceIndex)
            ?? throw new WindowsPlatformBackendException("snapshot.incomplete", $"Route {route.Prefix} references interface index {route.InterfaceIndex} without an IPv4 NetIPInterface record; effective metric is unknown.");
        return checked(ip.InterfaceMetric + route.RouteMetric);
    }

    private static string? ReadRouteValue(Snapshot snapshot, RouteResource resource, int targetInterfaceIndex)
    {
        string[] values = snapshot.Routes
            .Where(route => route.Prefix == resource.Prefix && route.InterfaceIndex == targetInterfaceIndex)
            .Select(route => RouteValue(route.Prefix.ToString(), resource.TargetAlias, route.NextHop.ToString(), route.RouteMetric, route.Protocol))
            .OrderBy(value => value, StringComparer.Ordinal)
            .ToArray();
        return values.Length == 0 ? null : string.Join(" || ", values);
    }

    private static string? ReadAddressValue(Snapshot snapshot, int interfaceIndex)
    {
        string[] values = snapshot.Addresses
            .Where(address => address.InterfaceIndex == interfaceIndex)
            .Select(address => FormatAddress(address.Address, address.PrefixLength))
            .OrderBy(value => value, StringComparer.Ordinal)
            .ToArray();
        return values.Length == 0 ? null : string.Join(",", values);
    }

    private static string ExpectedRouteValue(RouteResource resource)
        => RouteValue(resource.Prefix.ToString(), resource.TargetAlias, resource.NextHop.ToString(), resource.RouteMetric, NetMgmtProtocol);

    private static string RouteValue(string prefix, string alias, string nextHop, int metric, string protocol)
        => prefix + "|" + alias + "|" + nextHop + "|" + metric.ToString(CultureInfo.InvariantCulture) + "|" + protocol;

    private static string FormatAddress(IPAddress address, int prefixLength)
        => address.ToString() + "/" + prefixLength.ToString(CultureInfo.InvariantCulture);

    private static string MtuKeyName(string alias, int original, int desired)
        => alias + "|" + original.ToString(CultureInfo.InvariantCulture) + "|" + desired.ToString(CultureInfo.InvariantCulture);

    private static string MetricKeyName(string alias, int original, int desired)
        => alias + "|" + original.ToString(CultureInfo.InvariantCulture) + "|" + desired.ToString(CultureInfo.InvariantCulture);

    private static string RouteKeyName(string role, string prefix, string targetAlias, string nextHop, int metric)
        => role + "|" + prefix + "|" + targetAlias + "|" + nextHop + "|" + metric.ToString(CultureInfo.InvariantCulture);

    private static PlatformResourceChange Change(PlatformResourceKey key, string value)
        => new() { Key = key, Value = value };

    private static void ValidatePlanRequest(PlatformTunPlan plan)
    {
        ValidateAlias(plan.Interface.Name, nameof(plan));
        if (plan.Interface.IPv6Address is not null)
        {
            throw new WindowsPlatformBackendException("unsupported.ipv6", "The Windows TUN platform adapter supports IPv4 only. It refuses a plan with an IPv6 interface address instead of partially configuring IPv6.");
        }
        if (plan.Interface.IPv4Address is not null && plan.Interface.IPv4Address.AddressFamily != AddressFamily.InterNetwork)
        {
            throw new ArgumentException("The Windows TUN interface IPv4 address is not IPv4.", nameof(plan));
        }
        ValidateRequirements(plan.CaptureRoutes, PlatformRoutePurpose.Capture, "CaptureRoutes", rejectIpv6: true);
        ValidateRequirements(plan.BypassRoutes, PlatformRoutePurpose.Bypass, "BypassRoutes", rejectIpv6: false);
        IpPrefix[] capturePrefixes = plan.CaptureRoutes.Select(route => route.Prefix).ToArray();
        IpPrefix[] bypassIpv4Prefixes = plan.BypassRoutes.Where(route => route.Prefix.IsIPv4).Select(route => route.Prefix).ToArray();
        if (capturePrefixes.Distinct().Count() != capturePrefixes.Length)
        {
            throw new ArgumentException("CaptureRoutes contains duplicate IPv4 prefixes.", nameof(plan));
        }
        if (bypassIpv4Prefixes.Distinct().Count() != bypassIpv4Prefixes.Length)
        {
            throw new ArgumentException("BypassRoutes contains duplicate IPv4 prefixes.", nameof(plan));
        }
        if (IpPrefixMath.Intersect(capturePrefixes, bypassIpv4Prefixes).Length != 0)
        {
            throw new WindowsPlatformBackendException("plan.overlap", "CaptureRoutes and IPv4 BypassRoutes overlap. The Windows adapter cannot express contradictory capture and bypass prefixes in the single main route table and refuses the plan.");
        }
    }

    private static void ValidateRequirements(ImmutableArray<PlatformRouteRequirement> routes, PlatformRoutePurpose expectedPurpose, string parameterName, bool rejectIpv6)
    {
        foreach (PlatformRouteRequirement route in routes)
        {
            if (route is null)
            {
                throw new ArgumentException(parameterName + " contains a null requirement.", parameterName);
            }
            if (route.Purpose != expectedPurpose)
            {
                throw new ArgumentException(parameterName + " contains a requirement whose purpose is not " + expectedPurpose + ".", parameterName);
            }
            if (route.Prefix.IsIPv6)
            {
                if (rejectIpv6)
                {
                    throw new WindowsPlatformBackendException("unsupported.ipv6", $"The Windows TUN platform adapter supports IPv4 only; it refuses IPv6 {parameterName} requirement '{route.Id}' for {route.Prefix}.");
                }
                // IPv6 bypass requirements are satisfied by installing no IPv6 capture route. They cause no command.
                continue;
            }
            if (!route.Prefix.IsIPv4)
            {
                throw new ArgumentException(parameterName + " contains a requirement whose prefix is not IPv4.", parameterName);
            }
        }
    }

    private static void ValidateAlias(string alias, string parameterName)
    {
        if (string.IsNullOrWhiteSpace(alias) || alias.Length > 255 || alias != alias.Trim() || alias.Contains('|') || alias.Any(char.IsControl))
        {
            throw new ArgumentException("A Windows adapter alias must be non-empty, at most 255 characters, trimmed, and must not contain control characters or '|'.", parameterName);
        }
    }

    private static void ValidateDiscoveredAlias(string adapterAlias, string interfaceAlias)
    {
        if (!string.Equals(adapterAlias, interfaceAlias, StringComparison.OrdinalIgnoreCase))
        {
            throw new WindowsPlatformBackendException("snapshot.incomplete", $"Adapter alias '{adapterAlias}' and IP interface alias '{interfaceAlias}' disagree for the same interface index.");
        }
        try
        {
            ValidateAlias(adapterAlias, nameof(adapterAlias));
        }
        catch (ArgumentException exception)
        {
            throw new WindowsPlatformBackendException("route.unsupported-interface-name", "The original non-Wintun adapter alias cannot be represented in a journaled Windows resource key: " + exception.Message, innerException: exception);
        }
    }

    private static void ValidatePowerShellPath(string powerShellExecutablePath)
    {
        if (string.IsNullOrEmpty(powerShellExecutablePath) || powerShellExecutablePath.Length < 3
            || !char.IsAsciiLetter(powerShellExecutablePath[0]) || powerShellExecutablePath[1] != ':'
            || (powerShellExecutablePath[2] != '\\' && powerShellExecutablePath[2] != '/')
            || powerShellExecutablePath.Any(char.IsControl))
        {
            throw new ArgumentException("The PowerShell executable path must be an absolute drive-rooted Windows path with no control characters.", nameof(powerShellExecutablePath));
        }
    }

    private static MtuResource ParseMtuKey(PlatformResourceKey key)
    {
        string[] parts = key.Name.Split('|');
        if (parts.Length != 3
            || !int.TryParse(parts[1], NumberStyles.None, CultureInfo.InvariantCulture, out int original) || original is < 1 or > 65535
            || !int.TryParse(parts[2], NumberStyles.None, CultureInfo.InvariantCulture, out int desired) || desired is < 1 or > 65535)
        {
            throw new ArgumentException($"Malformed Windows MTU resource key '{key}'.", nameof(key));
        }
        ValidateAlias(parts[0], nameof(key));
        return new MtuResource(parts[0], original, desired);
    }

    private static MetricResource ParseMetricKey(PlatformResourceKey key)
    {
        string[] parts = key.Name.Split('|');
        if (parts.Length != 3
            || !int.TryParse(parts[1], NumberStyles.None, CultureInfo.InvariantCulture, out int original) || original is < 0 or > 65535
            || !int.TryParse(parts[2], NumberStyles.None, CultureInfo.InvariantCulture, out int desired) || desired is < 1 or > 9999)
        {
            throw new ArgumentException($"Malformed Windows interface-metric resource key '{key}'.", nameof(key));
        }
        ValidateAlias(parts[0], nameof(key));
        return new MetricResource(parts[0], original, desired);
    }

    private static AddressResource ParseAddressKey(PlatformResourceKey key)
    {
        string[] parts = key.Name.Split('|');
        if (parts.Length != 2)
        {
            throw new ArgumentException($"Malformed Windows IPv4 address resource key '{key}'.", nameof(key));
        }
        ValidateAlias(parts[0], nameof(key));
        int slash = parts[1].LastIndexOf('/');
        if (slash <= 0 || !IPAddress.TryParse(parts[1][..slash], out IPAddress? address) || address.AddressFamily != AddressFamily.InterNetwork
            || !int.TryParse(parts[1][(slash + 1)..], NumberStyles.None, CultureInfo.InvariantCulture, out int prefixLength) || prefixLength is < 0 or > 32
            || !string.Equals(parts[1], FormatAddress(address, prefixLength), StringComparison.Ordinal))
        {
            throw new ArgumentException($"Malformed Windows IPv4 address resource key '{key}': a canonical address/prefix of at most 32 bits is required.", nameof(key));
        }
        return new AddressResource(parts[0], address, prefixLength);
    }

    private static RouteResource ParseRouteKey(PlatformResourceKey key)
    {
        string[] parts = key.Name.Split('|');
        if (parts.Length != 5 || (parts[0] != CaptureRole && parts[0] != BypassRole)
            || !IpPrefix.TryParse(parts[1], out IpPrefix prefix) || !prefix.IsIPv4 || !string.Equals(parts[1], prefix.ToString(), StringComparison.Ordinal)
            || !IPAddress.TryParse(parts[3], out IPAddress? nextHop) || nextHop.AddressFamily != AddressFamily.InterNetwork
            || !string.Equals(parts[3], nextHop.ToString(), StringComparison.Ordinal)
            || !int.TryParse(parts[4], NumberStyles.None, CultureInfo.InvariantCulture, out int metric) || metric is < 1 or > 65535)
        {
            throw new ArgumentException($"Malformed Windows IPv4 route resource key '{key}': role|prefix|targetAlias|nextHop|metric is required.", nameof(key));
        }
        ValidateAlias(parts[2], nameof(key));
        return new RouteResource(parts[0], prefix, parts[2], nextHop, metric);
    }

    private sealed record SnapshotAdapter(string Name, int InterfaceIndex, string Description, string Status);
    private sealed record SnapshotIpInterface(int InterfaceIndex, string InterfaceAlias, int NlMtuBytes, int InterfaceMetric);
    private sealed record SnapshotAddress(int InterfaceIndex, IPAddress Address, int PrefixLength);
    private sealed record SnapshotRoute(IpPrefix Prefix, int InterfaceIndex, IPAddress NextHop, int RouteMetric, string Protocol);
    private sealed record Snapshot(
        IReadOnlyList<SnapshotAdapter> Adapters,
        IReadOnlyList<SnapshotIpInterface> IpInterfaces,
        IReadOnlyList<SnapshotAddress> Addresses,
        IReadOnlyList<SnapshotRoute> Routes);
    private readonly record struct PhysicalPath(SnapshotRoute Route, SnapshotIpInterface Interface, SnapshotAdapter Adapter);
    private sealed record MtuResource(string Alias, int Original, int Desired);
    private sealed record MetricResource(string Alias, int Original, int Desired);
    private sealed record AddressResource(string Alias, IPAddress Address, int PrefixLength);
    private sealed record RouteResource(string Role, IpPrefix Prefix, string TargetAlias, IPAddress NextHop, int RouteMetric);

    private sealed class SnapshotDto
    {
        public List<AdapterDto>? Adapters { get; init; }
        public List<IpInterfaceDto>? IpInterfaces { get; init; }
        public List<AddressDto>? Addresses { get; init; }
        public List<RouteDto>? Routes { get; init; }
    }

    private sealed class AdapterDto
    {
        public string? Name { get; init; }
        public int InterfaceIndex { get; init; }
        public string? InterfaceDescription { get; init; }
        public string? Status { get; init; }
    }

    private sealed class IpInterfaceDto
    {
        public int InterfaceIndex { get; init; }
        public string? InterfaceAlias { get; init; }
        public int NlMtuBytes { get; init; }
        public int InterfaceMetric { get; init; }
    }

    private sealed class AddressDto
    {
        public int InterfaceIndex { get; init; }
        public string? IPAddress { get; init; }
        public int PrefixLength { get; init; }
    }

    private sealed class RouteDto
    {
        public string? DestinationPrefix { get; init; }
        public int InterfaceIndex { get; init; }
        public string? NextHop { get; init; }
        public int RouteMetric { get; init; }
        public string? Protocol { get; init; }
    }
}
