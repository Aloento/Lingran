using Lingran.Config;
using Lingran.Privileges;
using Lingran.StreamCore.Client;
using Lingran.SystemDns.Host;

namespace Lingran.Desktop.Runtime;

/// <summary>Evaluates whether the currently loaded desktop configuration needs OS elevation before Connect.</summary>
internal static class DesktopRuntimePrivileges
{
    internal static async ValueTask<DesktopRuntimePrivilegeRequirement> EvaluateAsync(DesktopLoadedConfig loaded, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(loaded);
        var reasons = new List<string>();
        PrivilegeCapability capability = PrivilegeCapability.NetworkAdministrator;
        if (loaded.Config.Tun.Mode != TunMode.Disabled)
        {
            reasons.Add("tun");
            capability = PrivilegeCapability.Administrator;
        }
        if (loaded.Options.EnableSystemDns
            && SystemDnsPolicy.Validate(loaded.Config.Dns, loaded.Options.DnsTrustRootPath is not null).Count == 0)
        {
            reasons.Add("system-dns");
            capability = PrivilegeCapability.Administrator;
        }

        ClientQuicStreamConfig configured = loaded.Config.QuicStream ?? new ClientQuicStreamConfig();
        bool wantsThreeTier = configured.FastTcpFallbackEnabled;
        bool rawOnly = configured.FastTcpRawOnlyEnabled;
        if (configured.Profile == QuicStreamProfile.StreamCore
            && (wantsThreeTier || rawOnly)
            && (OperatingSystem.IsWindows() || OperatingSystem.IsLinux()))
        {
            Func<string, string?> environment = loaded.Options.SecretEnvironment is null
                ? static name => Environment.GetEnvironmentVariable(name)
                : name => loaded.Options.SecretEnvironment.TryGetValue(name, out string? value) ? value : null;
            FastTcpRawClientResolution resolution = await FastTcpRawClientDefaults.ResolveAsync(
                loaded.Plan, configured.EffectiveFastTcpRaw, rawOnly,
                environment: environment, cancellationToken: cancellationToken).ConfigureAwait(false);
            if (resolution.IsAvailable)
            {
                reasons.Add(rawOnly ? "fast-tcp-raw-only" : "fast-tcp-raw");
                if (reasons.Count == 1)
                    capability = PrivilegeCapability.NetworkAdministrator;
            }
        }

        if (reasons.Count == 0)
            return DesktopRuntimePrivilegeRequirement.NotRequired;
        bool satisfied = PrivilegeEnvironment.HasPrivilege(capability);
        return new DesktopRuntimePrivilegeRequirement
        {
            Required = true,
            Reasons = reasons.ToArray(),
            SatisfiedByCurrentProcess = satisfied,
            Message = satisfied
                ? "The current process already holds the required privilege."
                : "This configuration needs administrator/root privileges for: " + string.Join(", ", reasons) + ".",
        };
    }
}
