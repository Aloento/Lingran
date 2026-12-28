using System.Collections.ObjectModel;

namespace TsubasaSharp.V1.Entry.SystemProxy;

/// <summary>The operating-system setting family a plan targets.</summary>
public enum SystemProxyPlatform
{
    /// <summary>Per-user Windows Internet Settings registry values.</summary>
    Windows,

    /// <summary>Proxy environment variables for a Linux user session or child process.</summary>
    LinuxEnvironment,

    /// <summary>GNOME desktop proxy settings applied through gsettings.</summary>
    LinuxGnome,

    /// <summary>macOS network service proxy settings applied through networksetup.</summary>
    MacOs,
}

/// <summary>The registry value representation used by a Windows plan step.</summary>
public enum SystemProxyRegistryValueKind
{
    /// <summary>A REG_SZ string value.</summary>
    String,

    /// <summary>A REG_DWORD integer value.</summary>
    DWord,
}

/// <summary>One instruction in a <see cref="SystemProxyPlan"/>.</summary>
public abstract class SystemProxyPlanStep
{
}

/// <summary>
/// A single value under the current-user registry hive. The plan never opens the registry;
/// the host application decides whether and when to apply the returned steps.
/// </summary>
public sealed class SystemProxyRegistrySet : SystemProxyPlanStep
{
    /// <summary>The registry hive every Windows plan step belongs to.</summary>
    public const string CurrentUserHive = "HKEY_CURRENT_USER";

    private SystemProxyRegistrySet(string subKey, string name, SystemProxyRegistryValueKind kind, string? stringValue, int? dWordValue)
    {
        SubKey = subKey;
        Name = name;
        Kind = kind;
        StringValue = stringValue;
        DWordValue = dWordValue;
    }

    /// <summary>The hive name, always <see cref="CurrentUserHive"/>.</summary>
    public string Hive => CurrentUserHive;

    /// <summary>The registry path below the hive.</summary>
    public string SubKey { get; }

    /// <summary>The registry value name.</summary>
    public string Name { get; }

    /// <summary>Indicates which of the two value properties is populated.</summary>
    public SystemProxyRegistryValueKind Kind { get; }

    /// <summary>The string data when <see cref="Kind"/> is <see cref="SystemProxyRegistryValueKind.String"/>.</summary>
    public string? StringValue { get; }

    /// <summary>The integer data when <see cref="Kind"/> is <see cref="SystemProxyRegistryValueKind.DWord"/>.</summary>
    public int? DWordValue { get; }

    /// <summary>Creates a REG_SZ step.</summary>
    public static SystemProxyRegistrySet ForStringValue(string subKey, string name, string value)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(subKey);
        ArgumentNullException.ThrowIfNull(name);
        ArgumentNullException.ThrowIfNull(value);
        return new SystemProxyRegistrySet(subKey, name, SystemProxyRegistryValueKind.String, value, null);
    }

    /// <summary>Creates a REG_DWORD step.</summary>
    public static SystemProxyRegistrySet ForDWordValue(string subKey, string name, int value)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(subKey);
        ArgumentNullException.ThrowIfNull(name);
        return new SystemProxyRegistrySet(subKey, name, SystemProxyRegistryValueKind.DWord, null, value);
    }
}

/// <summary>An environment variable to set for processes launched with the planned environment.</summary>
public sealed class SystemProxyEnvironmentSet : SystemProxyPlanStep
{
    /// <summary>Creates an environment assignment step.</summary>
    public SystemProxyEnvironmentSet(string name, string value)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(name);
        if (name.Contains('=', StringComparison.Ordinal))
            throw new ArgumentException("An environment variable name cannot contain '='.", nameof(name));
        ArgumentNullException.ThrowIfNull(value);
        Name = name;
        Value = value;
    }

    /// <summary>The environment variable name.</summary>
    public string Name { get; }

    /// <summary>The value to assign.</summary>
    public string Value { get; }
}

/// <summary>A process invocation for the host application to run through its command executor.</summary>
public sealed class SystemProxyCommand : SystemProxyPlanStep
{
    /// <summary>Creates a command step. Arguments are kept verbatim for an application to execute without a shell.</summary>
    public SystemProxyCommand(string fileName, IReadOnlyList<string> arguments)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(fileName);
        ArgumentNullException.ThrowIfNull(arguments);
        string[] copy = new string[arguments.Count];
        for (int i = 0; i < copy.Length; i++)
        {
            string argument = arguments[i];
            ArgumentNullException.ThrowIfNull(argument);
            copy[i] = argument;
        }

        FileName = fileName;
        Arguments = Array.AsReadOnly(copy);
    }

    /// <summary>The executable name or absolute path.</summary>
    public string FileName { get; }

    /// <summary>The verbatim argument vector; never pass these through a shell by concatenating them.</summary>
    public IReadOnlyList<string> Arguments { get; }
}

/// <summary>
/// An inert, ordered system-proxy configuration plan. Building a plan changes nothing: the host
/// chooses an applier appropriate for the platform and shows or applies its steps.
/// </summary>
public sealed class SystemProxyPlan
{
    private readonly ReadOnlyCollection<SystemProxyCommand> _commands;

    /// <summary>Creates a plan from a platform, endpoint and ordered steps.</summary>
    public SystemProxyPlan(
        SystemProxyPlatform platform,
        SystemProxyEndpoint endpoint,
        IEnumerable<SystemProxyPlanStep> steps,
        IEnumerable<string>? notes = null)
    {
        ArgumentNullException.ThrowIfNull(endpoint);
        ArgumentNullException.ThrowIfNull(steps);
        if (!Enum.IsDefined(platform))
            throw new ArgumentOutOfRangeException(nameof(platform));

        SystemProxyPlanStep[] stepArray = steps.ToArray();
        if (stepArray.Length == 0 || stepArray.Any(step => step is null))
            throw new ArgumentException("A plan needs at least one non-null step.", nameof(steps));

        Platform = platform;
        Endpoint = endpoint;
        Steps = Array.AsReadOnly(stepArray);
        Notes = Array.AsReadOnly((notes ?? []).ToArray());
        _commands = Array.AsReadOnly(stepArray.OfType<SystemProxyCommand>().ToArray());
    }

    /// <summary>The setting family this plan is for.</summary>
    public SystemProxyPlatform Platform { get; }

    /// <summary>The local endpoint the plan points applications at.</summary>
    public SystemProxyEndpoint Endpoint { get; }

    /// <summary>The ordered steps to apply.</summary>
    public IReadOnlyList<SystemProxyPlanStep> Steps { get; }

    /// <summary>Steps that require running an external command; identified by type for custom appliers.</summary>
    public IReadOnlyList<SystemProxyCommand> Commands => _commands;

    /// <summary>Human-readable scope and limitation notes for the plan.</summary>
    public IReadOnlyList<string> Notes { get; }
}
