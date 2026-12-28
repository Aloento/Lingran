using System.Runtime.InteropServices;
using System.Security.Principal;

namespace TsubasaSharp.V1.Tun.Tests;

/// <summary>Gate for tests that create a real Wintun adapter. Ordinary tests never create, enable or configure adapters.</summary>
internal static class WindowsTunIntegrationGuard
{
    public const string EnableVariable = "TS_TUN_RUN_WINDOWS_INTEGRATION";
    public const string DllVariable = "TS_TUN_WINTUN_DLL";

    public static string? GetSkipReason()
    {
        if (!OperatingSystem.IsWindows())
        {
            return "Windows-only opt-in Wintun integration test; skipped on non-Windows operating systems. It is not run in ordinary test runs.";
        }

        if (!string.Equals(Environment.GetEnvironmentVariable(EnableVariable), "1", StringComparison.Ordinal))
        {
            return "Windows Wintun integration test skipped by default. " + GetRunInstructions();
        }

        if (!IsAdministrator())
        {
            return "The opt-in Windows Wintun integration test requires an elevated (administrator) test process; this process is not elevated, so the adapter was not opened or created.";
        }

        try
        {
            if (ResolveWintunDllPath() is null)
            {
                return $"The official wintun.dll was not found next to the test binary's repository tree. Set {DllVariable} to the absolute path of the verified official DLL.";
            }
        }
        catch (InvalidOperationException exception)
        {
            return exception.Message;
        }

        return null;
    }

    public static string GetRunInstructions()
    {
        return $"Run it only from an elevated terminal on Windows with the verified official wintun.dll: set {EnableVariable}=1 (optionally set {DllVariable} to its absolute path), then filter to WindowsWintunIntegrationTests. It creates a uniquely named Wintun adapter and disposes it afterward; it does not configure routes, addresses or DNS.";
    }

    public static bool IsAdministrator()
    {
        if (!OperatingSystem.IsWindows()) return false;
        using WindowsIdentity identity = WindowsIdentity.GetCurrent();
        return new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator);
    }

    /// <summary>Returns the explicit opt-in DLL or the provenance-preserved repository DLL for this process architecture.</summary>
    public static string? ResolveWintunDllPath()
    {
        string? configured = Environment.GetEnvironmentVariable(DllVariable);
        if (!string.IsNullOrEmpty(configured))
        {
            if (!Path.IsPathFullyQualified(configured) || configured.Contains('\0') || configured.Any(char.IsControl))
            {
                throw new InvalidOperationException($"{DllVariable} must be an absolute path without control characters.");
            }
            if (!File.Exists(configured))
            {
                throw new InvalidOperationException($"{DllVariable} names a file that does not exist.");
            }
            return configured;
        }

        string? rid = RuntimeInformation.ProcessArchitecture switch
        {
            Architecture.X64 => "win-x64",
            Architecture.Arm64 => "win-arm64",
            _ => null,
        };
        if (rid is null) return null;
        for (DirectoryInfo? directory = new(AppContext.BaseDirectory); directory is not null; directory = directory.Parent)
        {
            string candidate = Path.Combine(directory.FullName, "native", rid, "wintun", "wintun.dll");
            if (File.Exists(candidate)) return candidate;
        }
        return null;
    }
}

[AttributeUsage(AttributeTargets.Method, AllowMultiple = false)]
public sealed class WindowsWintunIntegrationFactAttribute : FactAttribute
{
    public WindowsWintunIntegrationFactAttribute()
    {
        Skip = WindowsTunIntegrationGuard.GetSkipReason();
    }
}

/// <summary>A Windows-only probe using the real DLL without creating or changing an adapter; skipped elsewhere.</summary>
[AttributeUsage(AttributeTargets.Method, AllowMultiple = false)]
public sealed class WindowsNativeFactAttribute : FactAttribute
{
    public WindowsNativeFactAttribute()
    {
        if (!OperatingSystem.IsWindows())
        {
            Skip = "Windows-only native Wintun probe; skipped on non-Windows operating systems.";
            return;
        }
        try
        {
            if (WindowsTunIntegrationGuard.ResolveWintunDllPath() is null)
            {
                Skip = "The official wintun.dll was not found; set TS_TUN_WINTUN_DLL to its absolute path to run the native probe.";
            }
        }
        catch (InvalidOperationException exception)
        {
            Skip = exception.Message;
        }
    }
}
