namespace TsubasaSharp.V1.Tun.Tests;

internal static class LinuxIntegrationGuard
{
    public const string EnableVariable = "TS_TUN_RUN_LINUX_INTEGRATION";
    public const string IpVariable = "TS_TUN_IP_PATH";
    private const string NamespaceCommand = "TS_TUN_RUN_LINUX_INTEGRATION=1 unshare --user --map-root-user --net -- dotnet test tests/TsubasaSharp.V1.Tun.Tests/TsubasaSharp.V1.Tun.Tests.csproj --filter FullyQualifiedName~LinuxTunIntegrationTests";

    public static string? GetSkipReason()
    {
        if (!OperatingSystem.IsLinux())
        {
            return "Linux-only opt-in TUN integration test; skipped on non-Linux operating systems including Windows. It is not run in ordinary test runs.";
        }
        if (!string.Equals(Environment.GetEnvironmentVariable(EnableVariable), "1", StringComparison.Ordinal))
        {
            return "Linux opt-in TUN integration test skipped. " + GetRunInstructions();
        }
        return null;
    }

    public static string GetRunInstructions()
    {
        return $"Run it only inside a disposable user and network namespace, for example: {NamespaceCommand}. The safety guard refuses to modify a host network namespace.";
    }

    /// <summary>Fail closed before this harness opens TUN, executes ip, or creates a socket.</summary>
    public static void EnsureIsolatedUserAndNetworkNamespace()
    {
        if (!OperatingSystem.IsLinux()) throw new PlatformNotSupportedException("The live TUN harness is Linux-only.");
        string selfNet, selfUser, pidOneNet, pidOneUser;
        try
        {
            selfNet = ReadNamespaceLink("/proc/self/ns/net");
            selfUser = ReadNamespaceLink("/proc/self/ns/user");
            pidOneNet = ReadNamespaceLink("/proc/1/ns/net");
            pidOneUser = ReadNamespaceLink("/proc/1/ns/user");
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
        {
            throw new InvalidOperationException("The opt-in TUN integration harness could not verify that it is isolated from the host network namespace. It refuses to continue. " + GetRunInstructions(), exception);
        }
        if (string.Equals(selfNet, pidOneNet, StringComparison.Ordinal) || string.Equals(selfUser, pidOneUser, StringComparison.Ordinal))
        {
            throw new InvalidOperationException("The opt-in TUN integration harness requires a separate network namespace and a separate user namespace from the process that launched the test host. It refuses to modify the host network namespace. " + GetRunInstructions());
        }
    }

    public static string ResolveIpExecutable()
    {
        string? configured = Environment.GetEnvironmentVariable(IpVariable);
        if (!string.IsNullOrEmpty(configured))
        {
            if (!configured.StartsWith('/', StringComparison.Ordinal) || configured.Any(char.IsControl) || !File.Exists(configured))
            {
                throw new InvalidOperationException($"{IpVariable} must name an existing absolute Linux iproute2 executable path without control characters; observed '{configured}'.");
            }
            return configured;
        }
        foreach (string candidate in new[] { "/usr/sbin/ip", "/sbin/ip", "/usr/bin/ip", "/bin/ip" })
        {
            if (File.Exists(candidate)) return candidate;
        }
        throw new InvalidOperationException($"No Linux iproute2 executable was found at the standard locations. Set {IpVariable} to its absolute path.");
    }

    private static string ReadNamespaceLink(string path)
    {
        FileInfo file = new(path);
        string? target = file.LinkTarget;
        if (string.IsNullOrEmpty(target)) throw new IOException($"Expected a namespace symlink at {path}.");
        return target;
    }
}
