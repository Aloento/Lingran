using System.Globalization;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using System.Text.Json.Nodes;

namespace Lingran.Cli.Tests;

internal sealed record CliHarnessResult(int ExitCode, string StandardOutput, string StandardError)
{
    internal string AllOutput => StandardOutput + StandardError;
}

internal static class CliHarness
{
    internal static async Task<CliHarnessResult> RunAsync(
        string[] args,
        CancellationToken cancellationToken = default,
        CliSystemProxyRuntime? systemProxyRuntime = null,
        CliRuleSetRuntime? ruleSetRuntime = null,
        ICliNetworkTuningRuntime? networkTuningRuntime = null,
        Action? onEntryEnvironmentPrepared = null,
        CliTunRuntime? tunRuntime = null,
        CliL3Runtime? l3Runtime = null,
        CliSystemDnsRuntime? systemDnsRuntime = null,
        CliPrivilegeGate? privilegeGate = null)
    {
        using var output = new StringWriter(CultureInfo.InvariantCulture);
        using var error = new StringWriter(CultureInfo.InvariantCulture);
        int exitCode = await CliCommandLine.RunAsync(args, output, error, cancellationToken, systemProxyRuntime, ruleSetRuntime, networkTuningRuntime, onEntryEnvironmentPrepared, tunRuntime, l3Runtime, systemDnsRuntime, privilegeGate).ConfigureAwait(false);
        return new CliHarnessResult(exitCode, output.ToString(), error.ToString());
    }
}

internal sealed class CliEnvironmentScope : IDisposable
{
    private readonly string _name;
    private readonly string? _original;

    internal CliEnvironmentScope(string name, string? value)
    {
        _name = name;
        _original = Environment.GetEnvironmentVariable(name);
        Environment.SetEnvironmentVariable(name, value);
    }

    public void Dispose() => Environment.SetEnvironmentVariable(_name, _original);
}

internal sealed class CliTempDirectory : IDisposable
{
    internal string Root { get; }

    internal CliTempDirectory()
    {
        Root = Path.Combine(Path.GetTempPath(), "lingran-v1-cli-tests-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(Root);
    }

    internal string WriteText(string name, string content)
    {
        string path = Path.Combine(Root, name);
        File.WriteAllText(path, content, new UTF8Encoding(encoderShouldEmitUTF8Identifier: false));
        RestrictToOwner(path);
        return path;
    }

    internal string WriteBytes(string name, byte[] content)
    {
        string path = Path.Combine(Root, name);
        File.WriteAllBytes(path, content);
        RestrictToOwner(path);
        return path;
    }

    internal string WriteConfig(JsonObject document) => WriteText("client.json", document.ToJsonString());

    internal string FilePath(string name) => Path.Combine(Root, name);

    private static void RestrictToOwner(string path)
    {
        if (OperatingSystem.IsWindows())
            return;
        File.SetUnixFileMode(path, UnixFileMode.UserRead | UnixFileMode.UserWrite);
    }

    public void Dispose()
    {
        try
        {
            if (Directory.Exists(Root))
                Directory.Delete(Root, recursive: true);
        }
        catch (IOException)
        {
        }
        catch (UnauthorizedAccessException)
        {
        }
    }
}

internal static class CliTestPermissions
{
    internal static void MakeWorldReadable(string path)
    {
        if (OperatingSystem.IsWindows())
        {
            var info = new FileInfo(path);
            FileSecurity security = info.GetAccessControl(AccessControlSections.Access);
            security.AddAccessRule(new FileSystemAccessRule(
                new SecurityIdentifier(WellKnownSidType.WorldSid, null),
                FileSystemRights.Read,
                AccessControlType.Allow));
            info.SetAccessControl(security);
            return;
        }
        File.SetUnixFileMode(path, UnixFileMode.UserRead | UnixFileMode.UserWrite
            | UnixFileMode.GroupRead | UnixFileMode.OtherRead);
    }
}
