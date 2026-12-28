using System.Collections.ObjectModel;
using System.Diagnostics;
using TsubasaSharp.V1.Entry.SystemProxy;

namespace TsubasaSharp.V1.SystemProxy.Host;

/// <summary>
/// The Linux environment plan is a child-process environment overlay, not a system proxy.
/// This backend can describe the four variables as data, but it can never snapshot or mutate
/// its own parent process environment and refuses every apply/read/write operation with a typed
/// Unsupported error. Settings made by a parent shell remain unknown to this library.
/// </summary>
public sealed class LinuxEnvironmentProxyBackend : ISystemProxyBackend
{
    /// <inheritdoc />
    public SystemProxyPlatform Platform => SystemProxyPlatform.LinuxEnvironment;

    /// <inheritdoc />
    public string BackendId => "linux-environment.child-only";

    /// <inheritdoc />
    public SystemProxyChangeSet CreateChangeSet(SystemProxyPlan plan)
    {
        ArgumentNullException.ThrowIfNull(plan);
        if (plan.Platform != Platform)
            throw new SystemProxyBackendException(SystemProxyBackendError.Unsupported, "The plan platform does not match this Linux environment backend.");
        SystemProxyPlanValidation validation = SystemProxyPlanValidator.Validate(plan);
        if (!validation.IsValid) throw new SystemProxyPlanRejectedException(validation);
        var mutations = new List<SystemProxyFieldMutation>(plan.Steps.Count);
        foreach (SystemProxyPlanStep step in plan.Steps)
        {
            SystemProxyEnvironmentSet set = (SystemProxyEnvironmentSet)step;
            mutations.Add(new(new SystemProxyFieldKey("environment", set.Name), SystemProxySettingValue.FromString(set.Value)));
        }
        return new SystemProxyChangeSet(Platform, BackendId, SystemProxyPlanIntent.EnvironmentOnly, plan.Endpoint, validation.Notes, mutations);
    }

    /// <inheritdoc />
    public ValueTask<SystemProxySettingValue?> ReadAsync(SystemProxyFieldKey key, CancellationToken cancellationToken = default) =>
        throw new SystemProxyBackendException(SystemProxyBackendError.Unsupported,
            "Linux environment variables are a child-process overlay only; the parent environment cannot be snapshotted here.");

    /// <inheritdoc />
    public ValueTask WriteAsync(SystemProxyFieldKey key, SystemProxySettingValue? value, CancellationToken cancellationToken = default) =>
        throw new SystemProxyBackendException(SystemProxyBackendError.Unsupported,
            "Linux environment variables are a child-process overlay only; the parent environment cannot be mutated here.");
}

/// <summary>
/// Explicit child-process helper for the Linux environment plan. It validates the whole plan
/// and only produces a read-only dictionary or writes entries into a caller's ProcessStartInfo.
/// It never calls Environment.SetEnvironmentVariable and never starts a process.
/// </summary>
public static class LinuxEnvironmentProxyOverlay
{
    /// <summary>Validates the plan and returns exactly its four environment assignments.</summary>
    public static IReadOnlyDictionary<string, string> CreateChildEnvironment(SystemProxyPlan plan)
    {
        ArgumentNullException.ThrowIfNull(plan);
        SystemProxyPlanValidation validation = SystemProxyPlanValidator.Validate(plan);
        if (!validation.IsValid) throw new SystemProxyPlanRejectedException(validation);
        if (plan.Platform != SystemProxyPlatform.LinuxEnvironment)
            throw new ArgumentException("The plan is not a Linux environment plan.", nameof(plan));
        var environment = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (SystemProxyPlanStep step in plan.Steps)
        {
            SystemProxyEnvironmentSet set = (SystemProxyEnvironmentSet)step;
            environment.Add(set.Name, set.Value);
        }
        return new ReadOnlyDictionary<string, string>(environment);
    }

    /// <summary>
    /// Validates the plan and writes only the four proxy variables into the supplied child
    /// process start info. Existing unrelated start-info variables remain untouched and the
    /// current process environment is not modified.
    /// </summary>
    public static void ApplyToChildStartInfo(ProcessStartInfo startInfo, SystemProxyPlan plan)
    {
        ArgumentNullException.ThrowIfNull(startInfo);
        IReadOnlyDictionary<string, string> environment = CreateChildEnvironment(plan);
        foreach ((string name, string value) in environment)
        {
            startInfo.Environment[name] = value;
        }
    }
}
