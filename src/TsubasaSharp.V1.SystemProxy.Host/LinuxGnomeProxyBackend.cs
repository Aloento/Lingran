using System.Globalization;
using TsubasaSharp.V1.Entry.SystemProxy;

namespace TsubasaSharp.V1.SystemProxy.Host;

/// <summary>
/// GNOME proxy backend that edits proxy configuration only through an injected gsettings
/// executor. It reads each field before writing and never shells out through a command line.
/// </summary>
public sealed class LinuxGnomeProxyBackend : ISystemProxyBackend
{
    private readonly ISystemProxyProcessExecutor _executor;

    /// <summary>Creates a GNOME backend over the supplied command executor.</summary>
    public LinuxGnomeProxyBackend(ISystemProxyProcessExecutor executor)
    {
        ArgumentNullException.ThrowIfNull(executor);
        _executor = executor;
    }

    /// <inheritdoc />
    public SystemProxyPlatform Platform => SystemProxyPlatform.LinuxGnome;

    /// <inheritdoc />
    public string BackendId => "linux-gnome.gsettings";

    /// <inheritdoc />
    public SystemProxyChangeSet CreateChangeSet(SystemProxyPlan plan)
    {
        ArgumentNullException.ThrowIfNull(plan);
        if (plan.Platform != Platform)
            throw new SystemProxyBackendException(SystemProxyBackendError.Unsupported, "The plan platform does not match this GNOME backend.");
        SystemProxyPlanValidation validation = SystemProxyPlanValidator.Validate(plan);
        if (!validation.IsValid) throw new SystemProxyPlanRejectedException(validation);
        var mutations = new List<SystemProxyFieldMutation>(GnomeSettings.Fields.Count);
        for (int i = 0; i < GnomeSettings.Fields.Count; i++)
        {
            GnomeField field = GnomeSettings.Fields[i];
            string canonical = GnomeSettings.DesiredCanonical(field, plan.Endpoint);
            mutations.Add(new(new SystemProxyFieldKey(field.Schema, field.Key), SystemProxySettingValue.FromString(canonical)));
        }
        return new SystemProxyChangeSet(Platform, BackendId, SystemProxyPlanIntent.Enable, plan.Endpoint, validation.Notes, mutations);
    }

    /// <inheritdoc />
    public async ValueTask<SystemProxySettingValue?> ReadAsync(SystemProxyFieldKey key, CancellationToken cancellationToken = default)
    {
        GnomeField field = GetField(key);
        var command = new SystemProxyCommand("gsettings", ["get", field.Schema, field.Key]);
        SystemProxyProcessResult result = await _executor.ExecuteAsync(command, cancellationToken).ConfigureAwait(false);
        if (result.ExitCode != 0)
            throw new SystemProxyBackendException(SystemProxyBackendError.CommandFailed,
                "gsettings get failed with exit code " + result.ExitCode.ToString(CultureInfo.InvariantCulture) + ".");
        if (!GnomeSettings.TryNormalize(field.Type, result.StandardOutput, out string? normalized) || normalized is null)
            throw new SystemProxyBackendException(SystemProxyBackendError.MalformedOutput, "gsettings get returned an unrecognized value shape.");
        return SystemProxySettingValue.FromString(normalized);
    }

    /// <inheritdoc />
    public async ValueTask WriteAsync(SystemProxyFieldKey key, SystemProxySettingValue? value, CancellationToken cancellationToken = default)
    {
        GnomeField field = GetField(key);
        if (value is null || value.Kind != SystemProxyValueKind.String || value.StringValue is null)
            throw new SystemProxyBackendException(SystemProxyBackendError.InvalidState, "A GNOME proxy field requires a string value.");
        if (!GnomeSettings.TryNormalize(field.Type, value.StringValue, out string? canonical) || canonical is null)
            throw new SystemProxyBackendException(SystemProxyBackendError.InvalidState, "The value is not a valid GNOME field literal.");
        foreach (char token in canonical)
        {
            if (char.IsControl(token))
                throw new SystemProxyBackendException(SystemProxyBackendError.InvalidState, "A GNOME argument contains a control character.");
        }
        var command = new SystemProxyCommand("gsettings", ["set", field.Schema, field.Key, canonical]);
        SystemProxyProcessResult result = await _executor.ExecuteAsync(command, cancellationToken).ConfigureAwait(false);
        if (result.ExitCode != 0)
            throw new SystemProxyBackendException(SystemProxyBackendError.CommandFailed,
                "gsettings set failed with exit code " + result.ExitCode.ToString(CultureInfo.InvariantCulture) + ".");
    }

    private static GnomeField GetField(SystemProxyFieldKey key)
    {
        if (!GnomeSettings.TryGetField(key.Area, key.Name, out GnomeField field))
            throw new SystemProxyBackendException(SystemProxyBackendError.InvalidState, "The field is not one of the nine GNOME proxy settings.");
        return field;
    }
}
