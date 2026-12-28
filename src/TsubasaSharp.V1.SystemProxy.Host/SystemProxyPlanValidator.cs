using System.Globalization;
using System.Net;
using System.Net.Sockets;
using TsubasaSharp.V1.Entry.SystemProxy;

namespace TsubasaSharp.V1.SystemProxy.Host;

/// <summary>Machine-readable reasons a plan is not safe to apply.</summary>
public enum SystemProxyPlanIssueCode
{
    /// <summary>The endpoint is not a normalized, numeric, loopback-only endpoint.</summary>
    InvalidEndpoint,
    /// <summary>The platform is not one the host supports.</summary>
    UnsupportedPlatform,
    /// <summary>A step has the wrong type, order, count, executable, or argument shape.</summary>
    InvalidStep,
    /// <summary>A Windows step is not a valid registry value for its field.</summary>
    InvalidRegistryValue,
    /// <summary>A Windows step names a subkey or value outside the approved Internet Settings field set.</summary>
    UnsupportedSetting,
    /// <summary>A required field is absent.</summary>
    MissingRequiredSetting,
    /// <summary>The same field occurs more than once.</summary>
    DuplicateSetting,
    /// <summary>A value is malformed, contains control characters, or is otherwise not allowed.</summary>
    InvalidSettingValue,
    /// <summary>A value does not point at the approved loopback endpoint or loopback bypass list.</summary>
    EndpointMismatch,
    /// <summary>A command argument contains a control character or exceeds the validation bound.</summary>
    UnsafeArgument,
    /// <summary>A macOS network service name is empty, has surrounding whitespace, starts with a dash, or contains control characters.</summary>
    InvalidServiceName,
    /// <summary>The plan does not enable the proxy; use RestoreAsync to turn it off instead of an enable plan.</summary>
    EnableRequired,
    /// <summary>The Windows ProxyEnable step is not the final step, so a partial plan could expose settings early.</summary>
    EnableMustBeLast,
}

/// <summary>One concrete validation finding.</summary>
public sealed record SystemProxyPlanIssue(SystemProxyPlanIssueCode Code, string Message);

/// <summary>Pure validation report for a <see cref="SystemProxyPlan"/>. Notes are preserved verbatim.</summary>
public sealed class SystemProxyPlanValidation
{
    internal SystemProxyPlanValidation(
        SystemProxyPlatform platform,
        SystemProxyEndpoint endpoint,
        IReadOnlyList<string> notes,
        IReadOnlyList<SystemProxyPlanIssue> issues,
        string? networkService)
    {
        Platform = platform;
        Intent = platform == SystemProxyPlatform.LinuxEnvironment
            ? SystemProxyPlanIntent.EnvironmentOnly
            : SystemProxyPlanIntent.Enable;
        Endpoint = endpoint;
        Notes = Array.AsReadOnly(notes.ToArray());
        Issues = Array.AsReadOnly(issues.ToArray());
        NetworkService = networkService;
    }

    /// <summary>True when there are no issues and the plan may be handed to the corresponding backend.</summary>
    public bool IsValid => Issues.Count == 0;

    /// <summary>The plan's platform.</summary>
    public SystemProxyPlatform Platform { get; }

    /// <summary>The only intent a valid plan can have: enable a system proxy, or child-only environment.</summary>
    public SystemProxyPlanIntent Intent { get; }

    /// <summary>The validated endpoint (or the original endpoint when validation failed).</summary>
    public SystemProxyEndpoint Endpoint { get; }

    /// <summary>The plan's notes copied exactly, in order.</summary>
    public IReadOnlyList<string> Notes { get; }

    /// <summary>All validation findings. Empty for a valid plan.</summary>
    public IReadOnlyList<SystemProxyPlanIssue> Issues { get; }

    /// <summary>The validated macOS network service name, when applicable.</summary>
    public string? NetworkService { get; }
}

/// <summary>
/// Pure, fail-closed validation of host-applicable system-proxy plans. It accepts no endpoints
/// other than numeric loopback addresses, requires enabling semantics and canonical loopback
/// values, and never performs I/O.
/// </summary>
public static class SystemProxyPlanValidator
{
    internal const string WindowsInternetSettingsSubKey = @"Software\Microsoft\Windows\CurrentVersion\Internet Settings";
    internal const string WindowsLoopbackOverride = "<local>;localhost;127.0.0.1;::1";
    internal const string EnvironmentLoopbackBypass = "localhost,127.0.0.1,::1";
    internal const int MaxValueLength = 4096;

    private const string HttpProxyField = "http_proxy";
    private const string HttpsProxyField = "https_proxy";
    private const string AllProxyField = "all_proxy";
    private const string NoProxyField = "no_proxy";

    /// <summary>Validates a plan without reading or writing any operating-system state.</summary>
    public static SystemProxyPlanValidation Validate(SystemProxyPlan plan)
    {
        ArgumentNullException.ThrowIfNull(plan);
        var issues = new List<SystemProxyPlanIssue>();
        string? networkService = null;

        if (!IsValidLoopbackEndpoint(plan.Endpoint))
        {
            issues.Add(new(SystemProxyPlanIssueCode.InvalidEndpoint,
                "The endpoint must be a normalized numeric loopback address with a port in 1..65535."));
            return new(plan.Platform, plan.Endpoint, plan.Notes, issues, null);
        }

        switch (plan.Platform)
        {
            case SystemProxyPlatform.Windows:
                ValidateWindows(plan, issues);
                break;
            case SystemProxyPlatform.LinuxEnvironment:
                ValidateLinuxEnvironment(plan, issues);
                break;
            case SystemProxyPlatform.LinuxGnome:
                ValidateLinuxGnome(plan, issues);
                break;
            case SystemProxyPlatform.MacOs:
                networkService = ValidateMacOs(plan, issues);
                break;
            default:
                issues.Add(new(SystemProxyPlanIssueCode.UnsupportedPlatform, "The system-proxy platform is not supported."));
                break;
        }

        return new(plan.Platform, plan.Endpoint, plan.Notes, issues, networkService);
    }

    internal static bool IsValidLoopbackEndpoint(SystemProxyEndpoint endpoint)
    {
        IPAddress address = endpoint.Address;
        if (address.AddressFamily is not (AddressFamily.InterNetwork or AddressFamily.InterNetworkV6)) return false;
        if (address.IsIPv4MappedToIPv6) return false;
        if (!IPAddress.IsLoopback(address)) return false;
        if (address.AddressFamily == AddressFamily.InterNetworkV6 && address.ScopeId != 0) return false;
        if (endpoint.Port is < 1 or > 65535) return false;
        if (!string.Equals(endpoint.Host, address.ToString(), StringComparison.Ordinal)) return false;
        if (!IPAddress.TryParse(endpoint.Host, out IPAddress? parsed) || !parsed.Equals(address)) return false;
        string hostPort = address.AddressFamily == AddressFamily.InterNetworkV6
            ? "[" + endpoint.Host + "]:" + endpoint.Port.ToString(CultureInfo.InvariantCulture)
            : endpoint.Host + ":" + endpoint.Port.ToString(CultureInfo.InvariantCulture);
        return string.Equals(endpoint.HostPort, hostPort, StringComparison.Ordinal)
            && string.Equals(endpoint.HttpProxyUrl, "http://" + hostPort, StringComparison.Ordinal)
            && string.Equals(endpoint.Socks5ProxyUrl, "socks5h://" + hostPort, StringComparison.Ordinal);
    }

    internal static bool IsSafeText(string? value, bool allowEmpty, int maxLength)
    {
        if (value is null || value.Length > maxLength) return false;
        if (!allowEmpty && value.Length == 0) return false;
        foreach (char c in value)
        {
            if (char.IsControl(c)) return false;
        }
        return true;
    }

    internal static string ExpectedWindowsProxyServer(SystemProxyEndpoint endpoint) =>
        "http=" + endpoint.HostPort + ";https=" + endpoint.HostPort + ";socks=" + endpoint.HostPort;

    private static void ValidateWindows(SystemProxyPlan plan, List<SystemProxyPlanIssue> issues)
    {
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        string expectedProxyServer = ExpectedWindowsProxyServer(plan.Endpoint);
        foreach (SystemProxyPlanStep step in plan.Steps)
        {
            if (step is not SystemProxyRegistrySet registry)
            {
                issues.Add(new(SystemProxyPlanIssueCode.InvalidStep, "A Windows plan accepts only SystemProxyRegistrySet steps."));
                continue;
            }
            if (!string.Equals(registry.Hive, SystemProxyRegistrySet.CurrentUserHive, StringComparison.Ordinal))
            {
                issues.Add(new(SystemProxyPlanIssueCode.UnsupportedSetting, "Only HKEY_CURRENT_USER is allowed."));
                continue;
            }
            if (!string.Equals(registry.SubKey, WindowsInternetSettingsSubKey, StringComparison.OrdinalIgnoreCase))
            {
                issues.Add(new(SystemProxyPlanIssueCode.UnsupportedSetting, "Only the per-user Internet Settings subkey is allowed."));
                continue;
            }
            if (registry.Name is not ("ProxyServer" or "ProxyOverride" or "ProxyEnable" or "AutoConfigURL"))
            {
                issues.Add(new(SystemProxyPlanIssueCode.UnsupportedSetting, "The registry value is outside the approved proxy field set."));
                continue;
            }
            if (!seen.Add(registry.Name))
            {
                issues.Add(new(SystemProxyPlanIssueCode.DuplicateSetting, "A registry field occurs more than once: " + registry.Name + "."));
                continue;
            }

            switch (registry.Name)
            {
                case "ProxyEnable":
                    if (registry.Kind != SystemProxyRegistryValueKind.DWord || registry.DWordValue is null)
                    {
                        issues.Add(new(SystemProxyPlanIssueCode.InvalidRegistryValue, "ProxyEnable must be a REG_DWORD."));
                    }
                    else if (registry.DWordValue != 1)
                    {
                        issues.Add(new(SystemProxyPlanIssueCode.EnableRequired,
                            "ProxyEnable must be 1; apply only enables. Use RestoreAsync to turn the proxy off."));
                    }
                    break;
                case "ProxyServer":
                    if (registry.Kind != SystemProxyRegistryValueKind.String || registry.StringValue is null)
                        issues.Add(new(SystemProxyPlanIssueCode.InvalidRegistryValue, "ProxyServer must be a REG_SZ."));
                    else if (!IsSafeText(registry.StringValue, false, MaxValueLength))
                        issues.Add(new(SystemProxyPlanIssueCode.InvalidSettingValue, "ProxyServer must be non-empty printable text without control characters."));
                    else if (!string.Equals(registry.StringValue, expectedProxyServer, StringComparison.Ordinal))
                        issues.Add(new(SystemProxyPlanIssueCode.EndpointMismatch, "ProxyServer must map http, https and socks exactly to the approved loopback endpoint."));
                    break;
                case "ProxyOverride":
                    if (registry.Kind != SystemProxyRegistryValueKind.String || registry.StringValue is null)
                        issues.Add(new(SystemProxyPlanIssueCode.InvalidRegistryValue, "ProxyOverride must be a REG_SZ."));
                    else if (!IsSafeText(registry.StringValue, false, MaxValueLength))
                        issues.Add(new(SystemProxyPlanIssueCode.InvalidSettingValue, "ProxyOverride must be printable text without control characters."));
                    else if (!string.Equals(registry.StringValue, WindowsLoopbackOverride, StringComparison.Ordinal))
                        issues.Add(new(SystemProxyPlanIssueCode.InvalidSettingValue, "ProxyOverride must equal the planned loopback bypass list."));
                    break;
                default: // AutoConfigURL
                    if (registry.Kind != SystemProxyRegistryValueKind.String || registry.StringValue is null)
                    {
                        issues.Add(new(SystemProxyPlanIssueCode.InvalidRegistryValue, "AutoConfigURL must be a REG_SZ."));
                    }
                    else if (!IsSafeText(registry.StringValue, true, MaxValueLength))
                    {
                        issues.Add(new(SystemProxyPlanIssueCode.InvalidSettingValue, "AutoConfigURL must be printable text without control characters."));
                    }
                    else if (registry.StringValue.Length != 0)
                    {
                        issues.Add(new(SystemProxyPlanIssueCode.UnsupportedSetting,
                            "A non-empty AutoConfigURL is not validated by the loopback-only planner; only an empty value (clearing PAC) is accepted."));
                    }
                    break;
            }
        }

        foreach (string required in new[] { "ProxyServer", "ProxyOverride", "ProxyEnable" })
        {
            if (!seen.Contains(required))
                issues.Add(new(SystemProxyPlanIssueCode.MissingRequiredSetting, "Missing required registry field: " + required + "."));
        }
        if (plan.Steps.Count == 0 || plan.Steps[^1] is not SystemProxyRegistrySet { Name: "ProxyEnable" })
            issues.Add(new(SystemProxyPlanIssueCode.EnableMustBeLast, "ProxyEnable must be the last step."));
    }

    private static void ValidateLinuxEnvironment(SystemProxyPlan plan, List<SystemProxyPlanIssue> issues)
    {
        (string Name, string Value)[] expected =
        [
            (HttpProxyField, plan.Endpoint.HttpProxyUrl),
            (HttpsProxyField, plan.Endpoint.HttpProxyUrl),
            (AllProxyField, plan.Endpoint.Socks5ProxyUrl),
            (NoProxyField, EnvironmentLoopbackBypass),
        ];
        if (plan.Steps.Count != expected.Length)
            issues.Add(new(SystemProxyPlanIssueCode.InvalidStep, "An environment plan must contain exactly the four loopback proxy variables."));
        for (int i = 0; i < expected.Length && i < plan.Steps.Count; i++)
        {
            if (plan.Steps[i] is not SystemProxyEnvironmentSet step)
            {
                issues.Add(new(SystemProxyPlanIssueCode.InvalidStep, "An environment plan accepts only SystemProxyEnvironmentSet steps in planner order."));
                continue;
            }
            if (!string.Equals(step.Name, expected[i].Name, StringComparison.Ordinal)
                || !string.Equals(step.Value, expected[i].Value, StringComparison.Ordinal)
                || !IsSafeText(step.Name, false, 128) || !IsSafeText(step.Value, false, MaxValueLength))
            {
                issues.Add(new(SystemProxyPlanIssueCode.EndpointMismatch, "Environment step " + (i + 1) + " does not match the approved loopback variable order/value."));
            }
        }
    }

    private static void ValidateLinuxGnome(SystemProxyPlan plan, List<SystemProxyPlanIssue> issues)
    {
        IReadOnlyList<GnomeField> fields = GnomeSettings.Fields;
        if (plan.Steps.Count != fields.Count)
            issues.Add(new(SystemProxyPlanIssueCode.InvalidStep, "A GNOME plan must contain exactly nine gsettings set steps."));
        for (int i = 0; i < fields.Count && i < plan.Steps.Count; i++)
        {
            if (plan.Steps[i] is not SystemProxyCommand command)
            {
                issues.Add(new(SystemProxyPlanIssueCode.InvalidStep, "A GNOME plan accepts only SystemProxyCommand steps."));
                continue;
            }
            if (!string.Equals(command.FileName, "gsettings", StringComparison.Ordinal))
            {
                issues.Add(new(SystemProxyPlanIssueCode.InvalidStep, "GNOME steps must invoke gsettings directly."));
                continue;
            }
            if (command.Arguments.Count != 4
                || !string.Equals(command.Arguments[0], "set", StringComparison.Ordinal)
                || !string.Equals(command.Arguments[1], fields[i].Schema, StringComparison.Ordinal)
                || !string.Equals(command.Arguments[2], fields[i].Key, StringComparison.Ordinal))
            {
                issues.Add(new(SystemProxyPlanIssueCode.InvalidStep, "GNOME step " + (i + 1) + " is not the expected gsettings set schema/key in planner order."));
                continue;
            }
            bool safe = true;
            foreach (string argument in command.Arguments)
            {
                if (!IsSafeText(argument, false, MaxValueLength)) { safe = false; break; }
            }
            if (!safe)
            {
                issues.Add(new(SystemProxyPlanIssueCode.UnsafeArgument, "A gsettings argument contains a control character or exceeds the validation bound."));
                continue;
            }
            if (!GnomeSettings.TryNormalize(fields[i].Type, command.Arguments[3], out string? actual))
            {
                issues.Add(new(SystemProxyPlanIssueCode.InvalidSettingValue, "A GNOME value is not a valid literal for its gsettings field."));
                continue;
            }
            string expected = GnomeSettings.DesiredCanonical(fields[i], plan.Endpoint);
            if (!string.Equals(actual, expected, StringComparison.Ordinal))
            {
                issues.Add(new(SystemProxyPlanIssueCode.EndpointMismatch,
                    "GNOME step " + (i + 1) + " does not encode the approved loopback endpoint, disabled use-same-proxy, loopback bypass list, and mode manual."));
            }
        }
    }

    private static string? ValidateMacOs(SystemProxyPlan plan, List<SystemProxyPlanIssue> issues)
    {
        const int expectedCount = 7;
        string? service = null;
        bool serviceValid = false;
        if (plan.Steps.Count > 0 && plan.Steps[0] is SystemProxyCommand first && first.Arguments.Count > 1)
        {
            service = first.Arguments[1];
            serviceValid = MacOsSettings.IsValidServiceName(service);
            if (!serviceValid)
                issues.Add(new(SystemProxyPlanIssueCode.InvalidServiceName, "The networksetup network service name is not a valid single argument."));
        }
        else
        {
            issues.Add(new(SystemProxyPlanIssueCode.InvalidStep, "The first macOS command does not carry a network service argument."));
        }
        if (plan.Steps.Count != expectedCount)
            issues.Add(new(SystemProxyPlanIssueCode.InvalidStep, "A macOS plan must contain exactly seven networksetup steps in planner order."));
        foreach (SystemProxyPlanStep step in plan.Steps)
        {
            if (step is not SystemProxyCommand command)
            {
                issues.Add(new(SystemProxyPlanIssueCode.InvalidStep, "A macOS plan accepts only SystemProxyCommand steps."));
                continue;
            }
            if (!string.Equals(command.FileName, "networksetup", StringComparison.Ordinal))
            {
                issues.Add(new(SystemProxyPlanIssueCode.InvalidStep, "macOS steps must invoke networksetup directly."));
                continue;
            }
            bool safe = true;
            foreach (string argument in command.Arguments)
            {
                if (!IsSafeText(argument, true, MaxValueLength)) { safe = false; break; }
            }
            if (!safe)
                issues.Add(new(SystemProxyPlanIssueCode.UnsafeArgument, "A networksetup argument contains a control character or exceeds the validation bound."));
        }
        if (serviceValid && plan.Steps.Count == expectedCount)
        {
            string[][] expected = MacOsSettings.ExpectedCommands(service!, plan.Endpoint);
            for (int i = 0; i < expectedCount; i++)
            {
                if (plan.Steps[i] is SystemProxyCommand command
                    && string.Equals(command.FileName, "networksetup", StringComparison.Ordinal)
                    && command.Arguments.SequenceEqual(expected[i], StringComparer.Ordinal))
                {
                    continue;
                }
                issues.Add(new(SystemProxyPlanIssueCode.EndpointMismatch,
                    "macOS step " + (i + 1) + " does not match the approved networksetup argument vector for the endpoint and service."));
            }
        }
        return serviceValid ? service : null;
    }
}
