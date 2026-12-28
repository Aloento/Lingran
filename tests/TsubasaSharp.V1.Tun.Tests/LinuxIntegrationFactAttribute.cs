namespace TsubasaSharp.V1.Tun.Tests;

/// <summary>An opt-in fact that is always skipped outside Linux unless the integration environment variable is enabled.</summary>
[AttributeUsage(AttributeTargets.Method, AllowMultiple = false)]
public sealed class LinuxIntegrationFactAttribute : FactAttribute
{
    public LinuxIntegrationFactAttribute()
    {
        Skip = LinuxIntegrationGuard.GetSkipReason();
    }
}
