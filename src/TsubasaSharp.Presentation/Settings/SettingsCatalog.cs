using TsubasaSharp.Client.Core;

namespace TsubasaSharp.Presentation.Settings;

/// <summary>Value representation used by the shared setting catalog and its generic editor.</summary>
public enum SettingValueKind
{
    Integer,
    Long,
    FloatingPoint,
    Boolean,
    Enumeration,

    /// <summary>An empty value means null; otherwise an integer in the published range.</summary>
    OptionalInteger,

    /// <summary>An empty value means null; otherwise a 64-bit integer in the published range.</summary>
    OptionalLong,

    /// <summary>An empty value means null; otherwise true/false. The editor accepts on/off and true/false.</summary>
    OptionalBoolean,

    /// <summary>Newline-separated CIDR prefixes; empty means defaults (unset).</summary>
    StringList,
}

/// <summary>Where a setting is persisted and by which consumers it is understood.</summary>
[Flags]
public enum SettingScope
{
    None = 0,
    ClientProfileTuning = 1,
    ServerTuning = 2,
    ServerConfig = 4,
    ClientProfileL3 = 8,
}

/// <summary>One metadata descriptor shared by GUI editors and the CLI <c>settings describe</c> command.</summary>
public sealed record SettingDescriptor
{
    /// <summary>Stable catalog id, for example <c>tuning.fecMinRepairs</c>.</summary>
    public required string Name { get; init; }
    /// <summary>The corresponding <see cref="TuningOptions"/> property or server field name.</summary>
    public required string PropertyName { get; init; }
    public required SettingValueKind Kind { get; init; }
    public object? DefaultValue { get; init; }
    public object? Minimum { get; init; }
    public object? Maximum { get; init; }
    public bool MinimumExclusive { get; init; }
    public bool MaximumExclusive { get; init; }
    public IReadOnlyList<string> Choices { get; init; } = Array.Empty<string>();
    /// <summary>The equivalent desktop CLI option, or null when the value is edited only in a file/profile.</summary>
    public string? CliFlag { get; init; }
    public required string LabelKey { get; init; }
    public required string HintKey { get; init; }
    public required string Unit { get; init; }
    public required SettingScope Scopes { get; init; }
    public string? Storage { get; init; }
    public string? ServerLiveFlag { get; init; }
}

/// <summary>A persisted or deliberately unsupported capability, shared with CLI consumers and tests.</summary>
public sealed record CapabilityDescriptor
{
    public required string Name { get; init; }
    public required bool Supported { get; init; }
    public required bool Persisted { get; init; }
    public string? Storage { get; init; }
    public required string HintKey { get; init; }
}

/// <summary>
/// Single source of truth for profile/server tuning metadata and client capability persistence.
/// The GUI builds both editors from these descriptors (label keys, hints, types, bounds, defaults and
/// choices); the CLI exposes the same catalog as JSON. Domain validation remains in TuningOptions
/// / ServerConfigFile and tests pin the descriptor bounds to those validators.
/// </summary>
public static class SettingsCatalog
{
    public const string Schema = "tsubasa-sharp.settings-catalog";
    public const int Version = 1;

    public const SettingScope TuningScopes = SettingScope.ClientProfileTuning | SettingScope.ServerTuning;

    public static IReadOnlyList<SettingDescriptor> Settings { get; } =
    [
        Int("fecMinRepairs", 0, 0, 64, "repairs", "--fec-min"),
        Fraction("fecResidualTarget", 0.001, "--fec-target"),
        Int("fecFlushMs", 25, 1, null, "milliseconds", "--fec-flush-ms"),
        Int("reorderHoldMs", 40, 1, null, "milliseconds", "--reorder-hold-ms"),
        Int("reorderDepth", 256, 8, 1048576, "packets", "--reorder-depth"),
        Int("keepaliveMs", 15000, 10, null, "milliseconds", "--keepalive-ms"),
        Int("connectTimeoutMs", 15000, 1, null, "milliseconds", "--connect-timeout-ms"),
        Int("sessionIdleTimeoutMs", 120000, 1, null, "milliseconds", "--idle-timeout-ms"),
        Int("restRetentionSeconds", 86400, 1, 604800, "seconds", null),
        Bool("restOnCarrierLoss", true),
        Int("maxRetainedSessions", 64, 0, null, "sessions", null),
        Bool("pathMtuCalibrationEnabled", true, "--calibrate"),
        Bool("pathMtuDiscoveryEnabled", true, "--pmtu"),
        Choice("sizingPolicy", "auto", ["auto", "padup", "split"], "--policy"),
        Int("maxWireDatagram", 1452, 128, 65507, "wire bytes", "--wire-mtu"),
        OptionalInt("pathMtuWindowLow", 0, null, "wire bytes", "--window"),
        OptionalInt("pathMtuWindowHigh", 0, null, "wire bytes", "--window"),
        Bytes("connectionWindowBytes", 64L * 1024 * 1024, "--conn-window"),
        Bytes("streamWindowBytes", 32L * 1024 * 1024, "--stream-window"),
        OptionalLong("maxRateBitsPerSecond", 1L, TuningOptions.MaxRateLimitBitsPerSecond, "bits per second", "--max-rate RATE"),
        OptionalBool("tailRepairEnabled", "--tail-repair on|off"),
        new()
        {
            Name = "server.firewall", PropertyName = "Firewall", Kind = SettingValueKind.Boolean,
            DefaultValue = true, CliFlag = "--firewall on|off", LabelKey = "Settings.Server.Firewall.Label",
            HintKey = "Settings.Server.Firewall.Hint", Unit = "enabled", Scopes = SettingScope.ServerConfig,
            Storage = "server.json firewall", ServerLiveFlag = "--firewall on|off",
        },
        new()
        {
            Name = "profile.routes", PropertyName = "Routes", Kind = SettingValueKind.StringList,
            DefaultValue = "default", Minimum = 0, Maximum = 256, CliFlag = "--routes CIDR[,CIDR...]|default",
            LabelKey = "Settings.Profile.L3.Routes.Label", HintKey = "Settings.Profile.L3.Routes.Hint", Unit = "CIDR prefixes",
            Scopes = SettingScope.ClientProfileL3, Storage = "profile.json routes",
        },
        L3Int("Enabled", "profile.reconnect.enabled", SettingValueKind.Boolean, true, null, null, "enabled", "--reconnect on|off"),
        L3Int("InitialDelayMs", "profile.reconnect.initialDelayMs", SettingValueKind.Integer, 1000, 1, null, "milliseconds", "--reconnect-initial-delay-ms"),
        L3Int("MaxDelayMs", "profile.reconnect.maxDelayMs", SettingValueKind.Integer, 30000, 1, null, "milliseconds", "--reconnect-max-delay-ms"),
        L3Int("MaxAttempts", "profile.reconnect.maxAttempts", SettingValueKind.Integer, 0, 0, null, "attempts", "--reconnect-attempts"),
        L3Int("AttemptTimeoutMs", "profile.reconnect.attemptTimeoutMs", SettingValueKind.Integer, 30000, 1, null, "milliseconds", "--reconnect-timeout-ms"),
        L3Int("HealthCheckIntervalMs", "profile.reconnect.healthCheckIntervalMs", SettingValueKind.Integer, 2000, 1, null, "milliseconds", "--reconnect-health-ms"),
    ];

    /// <summary>Features the desktop/client currently understands, including intentional schema gaps.</summary>
    public static IReadOnlyList<CapabilityDescriptor> Capabilities { get; } =
    [
        Cap("profile.obfsPrefix", true, true, "profile.json obfsPrefix", "Settings.Capability.ObfsPrefix"),
        Cap("profile.lookName", true, true, "profile.json lookName", "Settings.Capability.LookName"),
        Cap("profile.carrier", true, true, "profile.json carrier", "Settings.Capability.Carrier"),
        Cap("profile.failoverServers", true, true, "profile.json servers", "Settings.Capability.FailoverServers"),
        Cap("profile.tuning", true, true, "profile.json tuning", "Settings.Capability.ProfileTuning"),
        Cap("profile.routes", true, true, "profile.json routes", "Settings.Capability.Routes"),
        Cap("profile.reconnect", true, true, "profile.json reconnect", "Settings.Capability.Reconnect"),
        Cap("profile.shareTuning", false, false, null, "Settings.Capability.ShareTuning"),
        Cap("server.tuning", true, true, "server.json tuning", "Settings.Capability.ServerTuning"),
        Cap("server.firewall", true, true, "server.json firewall", "Settings.Capability.ServerFirewall"),
        Cap("server.controlLiveSettings", true, true, "control API /v1/settings", "Settings.Capability.ControlLiveSettings"),
        Cap("server.controlReload", true, true, "control API /v1/reload", "Settings.Capability.ControlReload"),
    ];

    private static readonly IReadOnlyDictionary<string, SettingDescriptor> ByName =
        Settings.ToDictionary(item => item.Name, StringComparer.Ordinal);

    private static readonly IReadOnlyDictionary<string, SettingDescriptor> ByProperty =
        Settings.Where(item => item.Scopes.HasFlag(SettingScope.ClientProfileTuning)).ToDictionary(item => item.PropertyName, StringComparer.OrdinalIgnoreCase);

    public static SettingDescriptor? Find(string name) => ByName.GetValueOrDefault(name);

    public static SettingDescriptor? FindTuningProperty(string propertyName) => ByProperty.GetValueOrDefault(propertyName);

    /// <summary>All tuning descriptors in stable display order, excluding server-only non-tuning settings.</summary>
    public static IReadOnlyList<SettingDescriptor> Tuning { get; } =
        Settings.Where(item => item.Scopes.HasFlag(SettingScope.ClientProfileTuning) || item.Scopes.HasFlag(SettingScope.ServerTuning)).ToArray();

    /// <summary>Renders the numeric bounds/choices/default as text without restating them in localization resources.</summary>
    public static string DescribeConstraints(SettingDescriptor descriptor)
    {
        ArgumentNullException.ThrowIfNull(descriptor);
        var parts = new List<string>();
        if (descriptor.DefaultValue is bool defaultBool) parts.Add("default " + (defaultBool ? "on" : "off"));
        else if (descriptor.DefaultValue is not null) parts.Add("default " + FormatValue(descriptor.DefaultValue));
        if (descriptor.Kind is SettingValueKind.OptionalInteger or SettingValueKind.OptionalLong or SettingValueKind.OptionalBoolean)
            parts.Add("optional; blank = unset");
        if (descriptor.Choices.Count > 0) parts.Add("values " + string.Join(" | ", descriptor.Choices));
        if (descriptor.Minimum is not null || descriptor.Maximum is not null)
        {
            string lower = descriptor.Minimum is null ? "-" : FormatValue(descriptor.Minimum);
            string upper = descriptor.Maximum is null ? "-" : FormatValue(descriptor.Maximum);
            char lowerBracket = descriptor.MinimumExclusive ? '(' : '[';
            char upperBracket = descriptor.MaximumExclusive ? ')' : ']';
            parts.Add($"range {lowerBracket}{lower}..{upper}{upperBracket}");
        }
        if (descriptor.Kind is SettingValueKind.Integer or SettingValueKind.Long or SettingValueKind.FloatingPoint or SettingValueKind.OptionalInteger or SettingValueKind.OptionalLong or SettingValueKind.StringList)
            parts.Add(descriptor.Unit);
        if (descriptor.CliFlag is not null) parts.Add("CLI " + descriptor.CliFlag);
        return string.Join(" · ", parts);
    }

    public static string FormatValue(object value) => value switch
    {
        bool flag => flag ? "true" : "false",
        IFormattable formattable => formattable.ToString(null, System.Globalization.CultureInfo.InvariantCulture),
        _ => value.ToString() ?? string.Empty,
    };

    private static SettingDescriptor Make(string property, SettingValueKind kind, object? defaultValue,
        object? minimum = null, object? maximum = null, string unit = "", string? cli = null,
        IReadOnlyList<string>? choices = null, SettingScope? scopes = null, string? name = null)
    {
        // Model properties are camelCase, while the generated localization constants use PascalCase.
        string labelStem = char.ToUpperInvariant(property[0]) + property[1..];
        string label = "Settings.Tuning." + labelStem + ".Label";
        return new SettingDescriptor
        {
            Name = name ?? "tuning." + char.ToLowerInvariant(property[0]) + property[1..],
            PropertyName = property,
            Kind = kind,
            DefaultValue = defaultValue,
            Minimum = minimum,
            Maximum = maximum,
            MinimumExclusive = kind == SettingValueKind.FloatingPoint,
            MaximumExclusive = kind == SettingValueKind.FloatingPoint,
            Choices = choices ?? Array.Empty<string>(),
            CliFlag = cli,
            LabelKey = label,
            HintKey = "Settings.Tuning." + labelStem + ".Hint",
            Unit = unit,
            Scopes = scopes ?? TuningScopes,
            Storage = (scopes ?? TuningScopes) == SettingScope.ServerConfig ? "server.json" : "profile.json tuning / server.json tuning",
        };
    }

    private static SettingDescriptor Int(string property, int defaultValue, int? minimum, int? maximum, string unit, string? cli) =>
        Make(property, SettingValueKind.Integer, defaultValue, minimum, maximum, unit, cli);

    private static SettingDescriptor OptionalInt(string property, int? minimum, int? maximum, string unit, string? cli) =>
        Make(property, SettingValueKind.OptionalInteger, null, minimum, maximum, unit, cli);

    private static SettingDescriptor OptionalLong(string property, long minimum, long maximum, string unit, string? cli) =>
        Make(property, SettingValueKind.OptionalLong, null, minimum, maximum, unit, cli);

    private static SettingDescriptor OptionalBool(string property, string? cli) =>
        Make(property, SettingValueKind.OptionalBoolean, null, unit: "policy", cli: cli);

    private static SettingDescriptor Bytes(string property, long defaultValue, string? cli) =>
        Make(property, SettingValueKind.Long, defaultValue, 1L, TuningOptions.MaxStreamWindowBytes, "bytes", cli);

    private static SettingDescriptor Fraction(string property, double defaultValue, string? cli) =>
        Make(property, SettingValueKind.FloatingPoint, defaultValue, 0.0, 1.0, "fraction", cli);

    private static SettingDescriptor Bool(string property, bool defaultValue, string? cli = null) =>
        Make(property, SettingValueKind.Boolean, defaultValue, unit: "enabled", cli: cli);

    private static SettingDescriptor Choice(string property, string defaultValue, IReadOnlyList<string> choices, string? cli) =>
        Make(property, SettingValueKind.Enumeration, defaultValue, unit: "policy", cli: cli, choices: choices);

    private static SettingDescriptor L3Int(string property, string name, SettingValueKind kind, object defaultValue, object? minimum, object? maximum, string unit, string cliFlag)
    {
        string suffix = property;
        return new()
        {
            Name = name, PropertyName = "Reconnect." + property, Kind = kind, DefaultValue = defaultValue, Minimum = minimum, Maximum = maximum,
            CliFlag = cliFlag, LabelKey = "Settings.Profile.L3.Reconnect" + suffix + ".Label", HintKey = "Settings.Profile.L3.Reconnect" + suffix + ".Hint",
            Unit = unit, Scopes = SettingScope.ClientProfileL3, Storage = "profile.json reconnect",
        };
    }

    private static CapabilityDescriptor Cap(string name, bool supported, bool persisted, string? storage, string hintKey) =>
        new() { Name = name, Supported = supported, Persisted = persisted, Storage = storage, HintKey = hintKey };
}
