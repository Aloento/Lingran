using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;

namespace TsubasaSharp.Protocol.Tests;

public sealed partial class CliServerProductTests
{
    private static readonly TimeSpan CliTimeout = TimeSpan.FromSeconds(45);
    private static readonly TimeSpan StartupTimeout = TimeSpan.FromSeconds(15);

    private static string CliPath => Path.Combine(AppContext.BaseDirectory, OperatingSystem.IsWindows() ? "TsubasaSharp.Cli.exe" : "TsubasaSharp.Cli");

    private static async Task<JsonElement> WaitForStateFileAsync(string path, string expectedState,
        RunningCli? child = null, Task<int>? serveTask = null)
    {
        DateTime deadline = DateTime.UtcNow + StartupTimeout;
        while (DateTime.UtcNow < deadline)
        {
            if (child is not null && child.HasExited)
            {
                string childError = await child.Stderr;
                throw new Xunit.Sdk.XunitException($"serve exited before state became {expectedState}; exit={child.ExitCode}; stderr={childError}");
            }
            if (serveTask is not null && serveTask.IsCompleted)
            {
                try
                {
                    int exitCode = await serveTask;
                    throw new Xunit.Sdk.XunitException($"ServeCommand exited with {exitCode} before state became {expectedState}");
                }
                catch (Xunit.Sdk.XunitException)
                {
                    throw;
                }
            }
            try
            {
                if (File.Exists(path))
                {
                    using JsonDocument document = JsonDocument.Parse(await File.ReadAllTextAsync(path));
                    JsonElement root = document.RootElement.Clone();
                    if (root.GetProperty("state").GetString() == expectedState) return root;
                }
            }
            catch (Exception ex) when (ex is IOException or JsonException or KeyNotFoundException or InvalidOperationException)
            {
            }
            await Task.Delay(50);
        }
        throw new Xunit.Sdk.XunitException($"timed out waiting for state file '{path}' to report {expectedState}");
    }

    private static ProcessStartInfo CreateStartInfo(string[] args)
    {
        if (!File.Exists(CliPath)) throw new InvalidOperationException($"CLI host not found next to the test assembly: {CliPath}");
        var info = new ProcessStartInfo(CliPath)
        {
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            StandardOutputEncoding = new UTF8Encoding(encoderShouldEmitUTF8Identifier: false),
            StandardErrorEncoding = new UTF8Encoding(encoderShouldEmitUTF8Identifier: false),
        };
        foreach (string arg in args) info.ArgumentList.Add(arg);
        info.Environment.Remove("TSUBASA_PASSWORD");
        if (!info.Environment.TryGetValue("DOTNET_ROOT", out string? dotnetRoot) || string.IsNullOrEmpty(dotnetRoot))
        {
            string? discovered = FindDotnetRoot();
            if (discovered is not null) info.Environment["DOTNET_ROOT"] = discovered;
        }
        return info;
    }

    private static string? FindDotnetRoot()
    {
        string hostName = OperatingSystem.IsWindows() ? "dotnet.exe" : "dotnet";
        string? hostPath = Environment.GetEnvironmentVariable("DOTNET_HOST_PATH");
        string? hostDirectory = string.IsNullOrEmpty(hostPath) ? null : Path.GetDirectoryName(hostPath);
        if (hostDirectory is not null && File.Exists(Path.Combine(hostDirectory, hostName))) return hostDirectory;

        string? processDirectory = Path.GetDirectoryName(Environment.ProcessPath);
        if (processDirectory is not null && File.Exists(Path.Combine(processDirectory, hostName))) return processDirectory;

        string userDirectory = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), ".dotnet");
        return File.Exists(Path.Combine(userDirectory, hostName)) ? userDirectory : null;
    }

    private static async Task<CliResult> RunCliAsync(string[] args)
    {
        using Process process = Process.Start(CreateStartInfo(args)) ?? throw new InvalidOperationException("failed to spawn CLI");
        Task<string> stdoutTask = process.StandardOutput.ReadToEndAsync();
        Task<string> stderrTask = process.StandardError.ReadToEndAsync();
        try
        {
            await process.WaitForExitAsync().WaitAsync(CliTimeout);
        }
        catch (TimeoutException)
        {
            try { process.Kill(entireProcessTree: true); } catch (Exception) { }
            throw new TimeoutException($"CLI did not exit within {CliTimeout}: {string.Join(" ", args)}");
        }
        return new CliResult(process.ExitCode, await stdoutTask, await stderrTask);
    }

    private static JsonElement ParseJson(string text)
    {
        try
        {
            using JsonDocument document = JsonDocument.Parse(text);
            return document.RootElement.Clone();
        }
        catch (JsonException ex)
        {
            throw new Xunit.Sdk.XunitException($"expected one JSON document: {ex.Message}\n{text}");
        }
    }

    private static JsonElement FindEvidence(JsonElement root, string source)
    {
        foreach (JsonElement item in root.GetProperty("evidence").EnumerateArray())
            if (item.GetProperty("source").GetString() == source) return item;
        throw new Xunit.Sdk.XunitException($"status evidence source '{source}' not found");
    }

    private static void AssertJsonPropertyNames(JsonElement element, params string[] expected)
    {
        string[] actual = element.EnumerateObject().Select(property => property.Name).OrderBy(name => name, StringComparer.Ordinal).ToArray();
        string[] wanted = expected.OrderBy(name => name, StringComparer.Ordinal).ToArray();
        Assert.Equal(wanted, actual);
    }

    private static void AssertOwnerOnly(string path)
    {
        if (OperatingSystem.IsWindows()) return;
        Assert.Equal(UnixFileMode.UserRead | UnixFileMode.UserWrite, File.GetUnixFileMode(path));
    }

    private static void AssertWindowsServiceAcl(string path, bool allowBuiltinUsersRead)
    {
        if (!OperatingSystem.IsWindows()) return;
        System.Security.AccessControl.FileSecurity security = new FileInfo(path).GetAccessControl();
        Assert.True(security.AreAccessRulesProtected);
        var localSystem = new System.Security.Principal.SecurityIdentifier(
            System.Security.Principal.WellKnownSidType.LocalSystemSid, null);
        var administrators = new System.Security.Principal.SecurityIdentifier(
            System.Security.Principal.WellKnownSidType.BuiltinAdministratorsSid, null);
        var users = new System.Security.Principal.SecurityIdentifier(
            System.Security.Principal.WellKnownSidType.BuiltinUsersSid, null);
        bool systemFull = false, administratorsFull = false, usersRead = false;
        foreach (System.Security.AccessControl.FileSystemAccessRule rule in
                 security.GetAccessRules(includeExplicit: true, includeInherited: true,
                     targetType: typeof(System.Security.Principal.SecurityIdentifier)))
        {
            if (rule.AccessControlType != System.Security.AccessControl.AccessControlType.Allow) continue;
            bool full = (rule.FileSystemRights & System.Security.AccessControl.FileSystemRights.FullControl) ==
                        System.Security.AccessControl.FileSystemRights.FullControl;
            if (rule.IdentityReference.Equals(localSystem) && full) systemFull = true;
            if (rule.IdentityReference.Equals(administrators) && full) administratorsFull = true;
            if (rule.IdentityReference.Equals(users) &&
                (rule.FileSystemRights & System.Security.AccessControl.FileSystemRights.ReadData) != 0) usersRead = true;
        }
        Assert.True(systemFull);
        Assert.True(administratorsFull);
        Assert.Equal(allowBuiltinUsersRead, usersRead);
    }

    private sealed record CliResult(int ExitCode, string Stdout, string Stderr);

    private sealed class RunningCli : IAsyncDisposable
    {
        private readonly Process _process;

        public RunningCli(string[] args)
        {
            _process = Process.Start(CreateStartInfo(args)) ?? throw new InvalidOperationException("failed to spawn CLI");
            Stdout = _process.StandardOutput.ReadToEndAsync();
            Stderr = _process.StandardError.ReadToEndAsync();
        }

        public int Id => _process.Id;
        public bool HasExited => _process.HasExited;
        public int ExitCode => _process.ExitCode;
        public Task<string> Stdout { get; }
        public Task<string> Stderr { get; }

        public async Task StopHardAsync()
        {
            if (!_process.HasExited)
            {
                _process.Kill(entireProcessTree: true);
            }
            await _process.WaitForExitAsync().WaitAsync(TimeSpan.FromSeconds(15));
        }

        public async ValueTask DisposeAsync()
        {
            try
            {
                if (!_process.HasExited)
                {
                    _process.Kill(entireProcessTree: true);
                    await _process.WaitForExitAsync().WaitAsync(TimeSpan.FromSeconds(10));
                }
            }
            catch (Exception)
            {
            }
            finally
            {
                _process.Dispose();
            }
        }
    }

    private sealed class TempDir : IDisposable
    {
        public TempDir()
        {
            Path = Directory.CreateTempSubdirectory("tsubasa-cli-product-").FullName;
        }

        public string Path { get; }

        public void Dispose()
        {
            try { Directory.Delete(Path, recursive: true); }
            catch (IOException) { }
            catch (UnauthorizedAccessException) { }
        }
    }
}
