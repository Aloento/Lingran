using System.Globalization;
using System.Text.RegularExpressions;
using TsubasaSharp.SelfUpdate;
using TsubasaSharp.Update;

namespace TsubasaSharp.Cli;

/// <summary>Raw self-update settings collected from flags before environment fallback and validation.</summary>
internal sealed record SelfUpdateCliInputs
{
    public string? FeedUrl { get; init; }
    public string? TrustPath { get; init; }
    public string? KeyId { get; init; }
    public string? Channel { get; init; }
    public string? Platform { get; init; }
    public string? RuntimeIdentifier { get; init; }
    public string? AssetKind { get; init; }
    public string? InstallDirectory { get; init; }
    public string? BinaryFileName { get; init; }
    public string? StateDirectory { get; init; }
    public string? PayloadEntryPath { get; init; }
    public string? TrialDuration { get; init; }
    public string? InstalledVersion { get; init; }
    public bool AllowInsecureLoopbackForTests { get; init; }

    public bool IsEmpty =>
        FeedUrl is null && TrustPath is null && KeyId is null && Channel is null && Platform is null &&
        RuntimeIdentifier is null && AssetKind is null && InstallDirectory is null && BinaryFileName is null &&
        StateDirectory is null && PayloadEntryPath is null && TrialDuration is null && InstalledVersion is null &&
        !AllowInsecureLoopbackForTests;
}

/// <summary>
/// Canonical self-update option set shared by the self-update CLI command and serve. Values are applied in
/// order; duplicates, unknown names, empty values and values for the flag-only option are usage errors.
/// </summary>
internal sealed class SelfUpdateCliInputBuilder
{
    /// <summary>Canonical names without the leading dashes, in help order.</summary>
    internal static readonly string[] OptionNames =
    [
        "feed", "trust", "key-id", "channel", "platform", "rid", "asset-kind",
        "install-dir", "binary", "state-dir", "payload-entry", "trial-duration", "installed-version",
        "allow-insecure-loopback",
    ];

    /// <summary>Options that describe only the install/state layout and may be used without feed or trust.</summary>
    internal static readonly string[] LayoutOptionNames =
    [
        "install-dir", "binary", "state-dir", "installed-version",
    ];

    private readonly Dictionary<string, string?> _values = new(StringComparer.Ordinal);

    public bool IsEmpty => _values.Count == 0;

    public bool Contains(string canonicalName) => _values.ContainsKey(canonicalName);

    public static bool IsKnownOption(string canonicalName) => Array.IndexOf(OptionNames, canonicalName) >= 0;

    /// <summary>Applies one canonical option; <paramref name="value"/> is null only for allow-insecure-loopback.</summary>
    public void Set(string canonicalName, string? value, string? displayName = null)
    {
        if (!IsKnownOption(canonicalName)) throw new CommandLineException("unknown self-update option.");
        string display = displayName ?? "--" + canonicalName;
        if (_values.ContainsKey(canonicalName)) throw new CommandLineException($"option {display} may be specified only once");
        if (canonicalName == "allow-insecure-loopback")
        {
            if (value is not null) throw new CommandLineException($"option {display} takes no value");
            _values.Add(canonicalName, null);
            return;
        }
        if (string.IsNullOrEmpty(value)) throw new CommandLineException($"option {display} requires a non-empty value");
        _values.Add(canonicalName, value);
    }

    public SelfUpdateCliInputs ToInputs()
    {
        string? Read(string name) => _values.TryGetValue(name, out string? value) ? value : null;
        return new SelfUpdateCliInputs
        {
            FeedUrl = Read("feed"),
            TrustPath = Read("trust"),
            KeyId = Read("key-id"),
            Channel = Read("channel"),
            Platform = Read("platform"),
            RuntimeIdentifier = Read("rid"),
            AssetKind = Read("asset-kind"),
            InstallDirectory = Read("install-dir"),
            BinaryFileName = Read("binary"),
            StateDirectory = Read("state-dir"),
            PayloadEntryPath = Read("payload-entry"),
            TrialDuration = Read("trial-duration"),
            InstalledVersion = Read("installed-version"),
            AllowInsecureLoopbackForTests = _values.ContainsKey("allow-insecure-loopback"),
        };
    }
}

/// <summary>
/// Validated host configuration for the self-update core. Feed and trust material are resolved together from
/// flags or TSUBASA_SELF_UPDATE_* environment variables; there is deliberately no built-in demo key.
/// </summary>
internal sealed record SelfUpdateHostConfig
{
    public required SelfUpdateLayout Layout { get; init; }
    public string? FeedUrl { get; init; }
    public required string Channel { get; init; }
    public required UpdatePlatform Platform { get; init; }
    public required string RuntimeIdentifier { get; init; }
    public required UpdateAssetKind AssetKind { get; init; }
    public required string InstalledVersion { get; init; }
    public required string PayloadEntryPath { get; init; }
    public TimeSpan TrialDuration { get; init; }
    public UpdateTrustStore? TrustStore { get; init; }
    public bool AllowInsecureLoopbackForTests { get; init; }

    /// <summary>True when both the signed feed URL and a pinned trust store are present.</summary>
    public bool HasFeed => FeedUrl is not null && TrustStore is not null;

    /// <summary>Builds the core options. The trust store has no default; a config without feed/trust is refused.</summary>
    public SelfUpdateOptions ToOptions(Func<DateTimeOffset>? utcNow = null, Func<Uri, CancellationToken, Task<byte[]>>? feedFetch = null)
    {
        if (FeedUrl is null || TrustStore is null)
            throw new InvalidOperationException("The self-update feed URL and pinned trust store are not configured.");
        return new SelfUpdateOptions
        {
            FeedUrl = FeedUrl,
            Channel = Channel,
            Platform = Platform,
            RuntimeIdentifier = RuntimeIdentifier,
            AssetKind = AssetKind,
            TrustStore = TrustStore,
            InstalledVersion = InstalledVersion,
            PayloadEntryPath = PayloadEntryPath,
            TrialDuration = TrialDuration,
            UtcNow = utcNow,
            FeedFetch = feedFetch,
            AllowInsecureLoopbackForTests = AllowInsecureLoopbackForTests,
        };
    }
}

/// <summary>
/// Shared option builder for the self-update command and serve. It resolves flags over environment defaults,
/// validates every field strictly, loads the pinned trust store and never falls back to a demo key.
/// </summary>
internal static class SelfUpdateOptionsBuilder
{
    internal const string EnvironmentPrefix = "TSUBASA_SELF_UPDATE_";
    internal const string FeedEnvironmentVariable = EnvironmentPrefix + "FEED";
    internal const string TrustEnvironmentVariable = EnvironmentPrefix + "TRUST";
    internal const string KeyIdEnvironmentVariable = EnvironmentPrefix + "KEY_ID";
    internal const string ChannelEnvironmentVariable = EnvironmentPrefix + "CHANNEL";
    internal const string PlatformEnvironmentVariable = EnvironmentPrefix + "PLATFORM";
    internal const string RuntimeIdentifierEnvironmentVariable = EnvironmentPrefix + "RID";
    internal const string AssetKindEnvironmentVariable = EnvironmentPrefix + "ASSET_KIND";
    internal const string InstallDirectoryEnvironmentVariable = EnvironmentPrefix + "INSTALL_DIR";
    internal const string BinaryEnvironmentVariable = EnvironmentPrefix + "BINARY";
    internal const string StateDirectoryEnvironmentVariable = EnvironmentPrefix + "STATE_DIR";
    internal const string PayloadEntryEnvironmentVariable = EnvironmentPrefix + "PAYLOAD_ENTRY";
    internal const string TrialDurationEnvironmentVariable = EnvironmentPrefix + "TRIAL_DURATION";
    internal const string InstalledVersionEnvironmentVariable = EnvironmentPrefix + "INSTALLED_VERSION";

    private static readonly string[] EnvironmentNames =
    [
        FeedEnvironmentVariable, TrustEnvironmentVariable, KeyIdEnvironmentVariable, ChannelEnvironmentVariable,
        PlatformEnvironmentVariable, RuntimeIdentifierEnvironmentVariable, AssetKindEnvironmentVariable,
        InstallDirectoryEnvironmentVariable, BinaryEnvironmentVariable, StateDirectoryEnvironmentVariable,
        PayloadEntryEnvironmentVariable, TrialDurationEnvironmentVariable, InstalledVersionEnvironmentVariable,
    ];

    private static readonly Regex ChannelPattern = new("^[a-z0-9][a-z0-9-]{0,31}$", RegexOptions.CultureInvariant);
    private static readonly Regex RuntimeIdentifierPattern = new("^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$", RegexOptions.CultureInvariant);

    /// <summary>True when any TSUBASA_SELF_UPDATE_* setting is present; used by serve to opt in from the environment.</summary>
    public static bool HasEnvironmentConfiguration(Func<string, string?>? getEnvironmentVariable = null)
    {
        Func<string, string?> read = getEnvironmentVariable ?? Environment.GetEnvironmentVariable;
        foreach (string name in EnvironmentNames)
        {
            if (!string.IsNullOrWhiteSpace(read(name))) return true;
        }
        return false;
    }

    /// <summary>True when a line names one of the canonical option names; used by serve for --self-update-* flags.</summary>
    public static bool IsKnownOption(string canonicalName) => SelfUpdateCliInputBuilder.IsKnownOption(canonicalName);

    /// <summary>
    /// Resolves layout-only configuration (status, keep, rollback, recover, evaluate). Feed and trust inputs are
    /// refused so a layout-only command cannot silently accept a half-configured update source.
    /// </summary>
    public static SelfUpdateHostConfig ResolveLayout(
        SelfUpdateCliInputs inputs, Func<string, string?>? getEnvironmentVariable = null, string? installedVersionDefault = null)
    {
        ArgumentNullException.ThrowIfNull(inputs);
        if (inputs.FeedUrl is not null || inputs.TrustPath is not null || inputs.KeyId is not null ||
            inputs.Channel is not null || inputs.Platform is not null || inputs.RuntimeIdentifier is not null ||
            inputs.AssetKind is not null || inputs.PayloadEntryPath is not null || inputs.TrialDuration is not null ||
            inputs.AllowInsecureLoopbackForTests)
            throw new CommandLineException("feed, trust and asset options are valid only with check and trigger.");
        return ResolveLayoutCore(inputs, getEnvironmentVariable ?? Environment.GetEnvironmentVariable, installedVersionDefault);
    }

    /// <summary>
    /// Resolves and validates the complete self-update configuration: feed URL, pinned trust store, channel,
    /// platform/runtime identifier/asset kind and the install layout.
    /// </summary>
    public static SelfUpdateHostConfig Resolve(
        SelfUpdateCliInputs inputs, Func<string, string?>? getEnvironmentVariable = null, string? installedVersionDefault = null)
    {
        ArgumentNullException.ThrowIfNull(inputs);
        Func<string, string?> read = getEnvironmentVariable ?? Environment.GetEnvironmentVariable;
        SelfUpdateHostConfig layout = ResolveLayoutCore(inputs, read, installedVersionDefault);

        string? feedValue = InputOrEnvironment(inputs.FeedUrl, read, FeedEnvironmentVariable);
        if (feedValue is null)
            throw new CommandLineException("a signed update feed URL is required: pass --feed URL or set TSUBASA_SELF_UPDATE_FEED.");
        string feedUrl = ValidateFeedUrl(feedValue, inputs.AllowInsecureLoopbackForTests);

        string? trustPath = InputOrEnvironment(inputs.TrustPath, read, TrustEnvironmentVariable);
        string? keyId = InputOrEnvironment(inputs.KeyId, read, KeyIdEnvironmentVariable);
        if (trustPath is null && keyId is not null)
            throw new CommandLineException("option --key-id requires --trust (or TSUBASA_SELF_UPDATE_TRUST).");
        if (trustPath is null)
            throw new CommandLineException("a pinned update trust anchor is required: pass --trust FILE (and --key-id ID for a PEM file) or set TSUBASA_SELF_UPDATE_TRUST / TSUBASA_SELF_UPDATE_KEY_ID. This command has no built-in demo key.");
        UpdateTrustStore trustStore = SelfUpdateTrustFile.Load(trustPath, keyId);

        return layout with { FeedUrl = feedUrl, TrustStore = trustStore };
    }

    private static SelfUpdateHostConfig ResolveLayoutCore(
        SelfUpdateCliInputs inputs, Func<string, string?> read, string? installedVersionDefault)
    {
        string installValue = InputOrEnvironment(inputs.InstallDirectory, read, InstallDirectoryEnvironmentVariable)
            ?? Path.GetFullPath(AppContext.BaseDirectory);
        string installDirectory = FullPath(installValue, "install directory");
        string defaultBinary = OperatingSystem.IsWindows() ? "tsubasa-sharp.exe" : "tsubasa-sharp";
        string binaryFileName = InputOrEnvironment(inputs.BinaryFileName, read, BinaryEnvironmentVariable) ?? defaultBinary;
        if (!SelfUpdateLayout.IsSafePlainFileName(binaryFileName))
            throw new CommandLineException("binary name must be a plain file name without directory separators, drive syntax or trailing dots.");
        string? stateValue = InputOrEnvironment(inputs.StateDirectory, read, StateDirectoryEnvironmentVariable);
        string? stateDirectory = stateValue is null ? null : FullPath(stateValue, "state directory");
        SelfUpdateLayout layout;
        try
        {
            layout = new SelfUpdateLayout(installDirectory, binaryFileName, stateDirectory);
        }
        catch (Exception ex) when (ex is ArgumentException or NotSupportedException or PathTooLongException)
        {
            throw new CommandLineException("the self-update install/state layout is not valid.");
        }

        string payloadEntry = InputOrEnvironment(inputs.PayloadEntryPath, read, PayloadEntryEnvironmentVariable)
            ?? SelfUpdateOptions.DefaultPayloadEntryPath;
        if (!SelfUpdateLayout.IsSafeRelativePath(payloadEntry))
            throw new CommandLineException("payload entry must be a safe forward-slash relative path inside the archive (no roots, backslashes or dot segments).");

        string? platformValue = InputOrEnvironment(inputs.Platform, read, PlatformEnvironmentVariable);
        UpdatePlatform platform;
        if (platformValue is not null)
        {
            if (!UpdatePlatforms.TryParsePlatform(platformValue, out platform))
                throw new CommandLineException("platform must be one of: windows, linux, macos.");
        }
        else
        {
            platform = UpdatePlatforms.DetectCurrentPlatform() ?? throw new CommandLineException("this operating system is not supported for self-update; platform must be windows, linux or macos.");
        }
        if (platform == UpdatePlatform.Android)
            throw new CommandLineException("platform must be windows, linux or macos; Android payloads are not supported by the self-update core.");

        string? runtimeIdentifier = InputOrEnvironment(inputs.RuntimeIdentifier, read, RuntimeIdentifierEnvironmentVariable)
            ?? UpdatePlatforms.DetectRuntimeIdentifier(platform);
        if (string.IsNullOrWhiteSpace(runtimeIdentifier) || !RuntimeIdentifierPattern.IsMatch(runtimeIdentifier))
            throw new CommandLineException("runtime identifier (RID) is required and must look like linux-x64 or win-x64 (letters, digits, dot, dash, underscore; at most 64 characters).");

        string? assetKindValue = InputOrEnvironment(inputs.AssetKind, read, AssetKindEnvironmentVariable) ?? "cli";
        if (!UpdatePlatforms.TryParseAssetKind(assetKindValue, out UpdateAssetKind assetKind) ||
            assetKind is not (UpdateAssetKind.Cli or UpdateAssetKind.Desktop))
            throw new CommandLineException("asset kind must be cli or desktop.");

        string channel = InputOrEnvironment(inputs.Channel, read, ChannelEnvironmentVariable) ?? SelfUpdateOptions.DefaultChannel;
        if (!ChannelPattern.IsMatch(channel))
            throw new CommandLineException("channel must match [a-z0-9][a-z0-9-]{0,31}.");

        string? trialDurationValue = InputOrEnvironment(inputs.TrialDuration, read, TrialDurationEnvironmentVariable);
        TimeSpan trialDuration = trialDurationValue is null
            ? SelfUpdateOptions.DefaultTrialDuration
            : ParseTrialDuration(trialDurationValue);

        string installedVersion = InputOrEnvironment(inputs.InstalledVersion, read, InstalledVersionEnvironmentVariable)
            ?? installedVersionDefault
            ?? CliProductInfo.Version;
        if (string.IsNullOrWhiteSpace(installedVersion) || !UpdateSemanticVersion.TryParse(installedVersion, out _))
            throw new CommandLineException("installed version is required and must be a semantic version such as 1.2.3: pass --installed-version or set TSUBASA_SELF_UPDATE_INSTALLED_VERSION.");

        return new SelfUpdateHostConfig
        {
            Layout = layout,
            Channel = channel,
            Platform = platform,
            RuntimeIdentifier = runtimeIdentifier,
            AssetKind = assetKind,
            InstalledVersion = installedVersion.Trim(),
            PayloadEntryPath = payloadEntry,
            TrialDuration = trialDuration,
            AllowInsecureLoopbackForTests = inputs.AllowInsecureLoopbackForTests,
        };
    }

    internal static string? InputOrEnvironment(string? input, Func<string, string?> read, string environmentName)
    {
        if (input is not null) return input.Trim();
        string? environment = read(environmentName);
        return string.IsNullOrWhiteSpace(environment) ? null : environment.Trim();
    }

    internal static string ValidateFeedUrl(string value, bool allowInsecureLoopbackForTests)
    {
        if (!Uri.TryCreate(value, UriKind.Absolute, out Uri? uri) || string.IsNullOrEmpty(uri.Host))
            throw new CommandLineException("feed URL must be an absolute HTTPS URL.");
        if (uri.UserInfo.Length != 0)
            throw new CommandLineException("feed URL must not contain user information.");
        if (uri.Scheme == Uri.UriSchemeHttps) return uri.AbsoluteUri;
        if (uri.Scheme == Uri.UriSchemeHttp && allowInsecureLoopbackForTests && uri.IsLoopback) return uri.AbsoluteUri;
        throw new CommandLineException(allowInsecureLoopbackForTests
            ? "feed URL must use HTTPS (plain HTTP is accepted only for loopback test feeds)."
            : "feed URL must use HTTPS; plain HTTP is accepted only for loopback with the test-only --allow-insecure-loopback option.");
    }

    internal static TimeSpan ParseTrialDuration(string value)
    {
        string text = value.Trim();
        long multiplier;
        string digits;
        if (text.EndsWith("ms", StringComparison.Ordinal)) { multiplier = 1; digits = text[..^2]; }
        else if (text.EndsWith('s')) { multiplier = 1000; digits = text[..^1]; }
        else if (text.EndsWith('m')) { multiplier = 60_000; digits = text[..^1]; }
        else if (text.EndsWith('h')) { multiplier = 3_600_000; digits = text[..^1]; }
        else { multiplier = 1000; digits = text; }

        if (digits.Length is 0 or > 9 || digits.Any(c => c is < '0' or > '9') ||
            !long.TryParse(digits, NumberStyles.None, CultureInfo.InvariantCulture, out long amount))
            throw new CommandLineException("trial duration must be a whole number of milliseconds, seconds, minutes or hours (for example 60s, 2m, 1h).");
        long milliseconds = amount * multiplier;
        if (milliseconds < 1000 || milliseconds > 3_600_000)
            throw new CommandLineException("trial duration must be between 1s and 1h (the default is 60s).");
        return TimeSpan.FromMilliseconds(milliseconds);
    }

    private static string FullPath(string value, string what)
    {
        if (string.IsNullOrWhiteSpace(value)) throw new CommandLineException($"the self-update {what} must not be empty.");
        try
        {
            return Path.GetFullPath(value);
        }
        catch (Exception ex) when (ex is ArgumentException or NotSupportedException or PathTooLongException)
        {
            throw new CommandLineException($"the self-update {what} is not a valid path.");
        }
    }
}
