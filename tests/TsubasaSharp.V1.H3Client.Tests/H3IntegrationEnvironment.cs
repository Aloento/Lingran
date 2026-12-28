using Xunit;

namespace TsubasaSharp.V1.H3Client.Tests;

[AttributeUsage(AttributeTargets.Method, AllowMultiple = false, Inherited = false)]
public sealed class H3IntegrationFactAttribute : FactAttribute
{
    public H3IntegrationFactAttribute()
    {
        string? reason = H3IntegrationEnvironment.UnavailableReason;
        if (reason is not null)
        {
            Skip = reason;
        }
    }
}

internal static class H3IntegrationEnvironment
{
    public const string EnableVariable = "TSUBASA_H3_CLIENT_INTEGRATION";
    public const string HelperVariable = "TSUBASA_H3_CLIENT_HELPER";
    public const string EdgeVariable = "TSUBASA_H3_CLIENT_EDGE";
    public const string HostVariable = "TSUBASA_H3_CLIENT_HOST";
    public const string DotnetVariable = "TSUBASA_H3_CLIENT_DOTNET";

    public static string? UnavailableReason { get; } = Discover();

    private static string? Discover()
    {
        if (!string.Equals(Environment.GetEnvironmentVariable(EnableVariable), "1", StringComparison.Ordinal))
        {
            return "Set TSUBASA_H3_CLIENT_INTEGRATION=1 (or run the H3 client integration script) to run tests that launch the real Go helper, Go edge and .NET bridge host.";
        }

        foreach (string name in new[] { HelperVariable, EdgeVariable, HostVariable, DotnetVariable })
        {
            string? value = Environment.GetEnvironmentVariable(name);
            if (string.IsNullOrWhiteSpace(value) || !File.Exists(value))
            {
                return "Environment variable " + name + " must point to an existing built helper/edge/host/dotnet file.";
            }
        }

        return null;
    }

    public static string Required(string name)
    {
        if (UnavailableReason is not null)
        {
            throw new InvalidOperationException(UnavailableReason);
        }

        string value = Environment.GetEnvironmentVariable(name) ?? string.Empty;
        if (value.Length == 0 || !File.Exists(value))
        {
            throw new InvalidOperationException("Missing integration file for " + name + ".");
        }

        return value;
    }
}
