using System.Globalization;
using System.Text;
using System.Xml.Linq;
using TsubasaSharp.L3.Hosts;

namespace TsubasaSharp.ServerHost.Tests;

public sealed class ServerServiceManagerTests
{
    private const string ServiceName = "tsubasa-sharp-test";

    private sealed class FakeFileSystem : IServerServiceFileSystem
    {
        private readonly Dictionary<string, byte[]> _files = new(StringComparer.Ordinal);
        private readonly HashSet<string> _directories = new(StringComparer.Ordinal);
        private readonly HashSet<string> _executables = new(StringComparer.Ordinal);

        public void AddFile(string path, string content = "", bool executable = false)
        {
            _files[path] = Encoding.UTF8.GetBytes(content);
            if (executable) _executables.Add(path);
        }

        public void AddDirectory(string path) => _directories.Add(path);
        public bool FileExists(string path) => _files.ContainsKey(path);
        public bool DirectoryExists(string path) => _directories.Contains(path);
        public bool IsExecutableFile(string path) => _files.ContainsKey(path) && _executables.Contains(path);
        public byte[] ReadAllBytes(string path) => _files.TryGetValue(path, out byte[]? content) ? content.ToArray() : throw new FileNotFoundException("missing", path);

        public void WriteAtomic(string path, ReadOnlyMemory<byte> content, UnixFileMode mode)
        {
            _files[path] = content.ToArray();
            if (!_executables.Contains(path)) _executables.Remove(path);
        }

        public void DeleteFile(string path)
        {
            _files.Remove(path);
            _executables.Remove(path);
        }

        public void EnsureDirectory(string path) => _directories.Add(path);
        public byte[]? GetBytes(string path) => _files.TryGetValue(path, out byte[]? content) ? content : null;
        public string? GetText(string path) => _files.TryGetValue(path, out byte[]? content) ? Encoding.UTF8.GetString(content) : null;
        public void RemoveFile(string path) => _files.Remove(path);
        public void RemoveExecutable(string path) => _executables.Remove(path);
    }

    private sealed record Call(string Executable, string[] Arguments)
    {
        public string Joined => string.Join(" ", Arguments);
    }

    private sealed class ScriptedRunner : IL3CommandRunner
    {
        private readonly Func<string, IReadOnlyList<string>, L3CommandResult> _handler;
        public ScriptedRunner(Func<string, IReadOnlyList<string>, L3CommandResult> handler) => _handler = handler;
        public List<Call> Calls { get; } = [];
        public ValueTask<L3CommandResult> RunAsync(string executable, IReadOnlyList<string> arguments, CancellationToken cancellationToken = default)
        {
            Calls.Add(new Call(executable, arguments.ToArray()));
            return ValueTask.FromResult(_handler(executable, arguments));
        }
    }

    private static L3CommandResult Ok(string output = "") => new(0, output, string.Empty);
    private static L3CommandResult Fail(int exitCode, string output = "", string error = "") => new(exitCode, output, error);

    private static LinuxSystemdLayout MakeLinuxLayout() => new()
    {
        UnitDirectory = "/opt/tsubasa-test/systemd",
        RunDirectory = "/run/systemd/system",
        SystemctlPath = "/usr/bin/systemctl",
        AlternateSystemctlPath = null,
    };

    private const string LinuxUnitPath = "/opt/tsubasa-test/systemd/" + ServiceName + ".service";

    private static FakeFileSystem MakeLinuxFiles()
    {
        var files = new FakeFileSystem();
        files.AddDirectory("/run/systemd/system");
        files.AddDirectory("/opt/tsubasa-test/systemd");
        files.AddFile("/opt/tsubasa-test/bundle/server/TsubasaSharp.ServerHost", "", executable: true);
        files.AddFile("/etc/tsubasa-sharp/server.json", "{}");
        files.AddFile("/usr/bin/systemctl", "", executable: true);
        return files;
    }

    private static ServerServiceDefinition MakeLinuxDefinition() => new()
    {
        Platform = ServerServicePlatform.Linux,
        ServiceName = ServiceName,
        ServerExecutablePath = "/opt/tsubasa-test/bundle/server/TsubasaSharp.ServerHost",
        ConfigPath = "/etc/tsubasa-sharp/server.json",
        WorkingDirectory = "/opt/tsubasa-test/bundle",
        UserName = "root",
        GroupName = "root",
    };

    private static MacOsLaunchdLayout MakeMacLayout() => new()
    {
        LaunchDaemonDirectory = "/opt/tsubasa-test/launchd",
        LaunchctlPath = "/bin/launchctl",
        PlutilPath = "/usr/bin/plutil",
        ChownPath = "/usr/sbin/chown",
    };

    private const string MacPlistPath = "/opt/tsubasa-test/launchd/" + ServiceName + ".plist";

    private static FakeFileSystem MakeMacFiles()
    {
        var files = new FakeFileSystem();
        files.AddDirectory("/opt/tsubasa-test/launchd");
        files.AddFile("/opt/tsubasa-test/bundle/server/TsubasaSharp.ServerHost", "", executable: true);
        files.AddFile("/etc/tsubasa-sharp/server.json", "{}");
        files.AddFile("/bin/launchctl", "", executable: true);
        files.AddFile("/usr/bin/plutil", "", executable: true);
        files.AddFile("/usr/sbin/chown", "", executable: true);
        return files;
    }

    private static ServerServiceDefinition MakeMacDefinition() => new()
    {
        Platform = ServerServicePlatform.MacOs,
        ServiceName = ServiceName,
        ServerExecutablePath = "/opt/tsubasa-test/bundle/server/TsubasaSharp.ServerHost",
        ConfigPath = "/etc/tsubasa-sharp/server.json",
        WorkingDirectory = "/opt/tsubasa-test/bundle",
        UserName = "root",
    };

    private static L3CommandResult LaunchdNotLoaded() => Fail(113, "Could not find service \"" + ServiceName + "\" in domain for system", string.Empty);

    private static L3CommandResult ScQuery(int state)
    {
        string label = state switch { 1 => "STOPPED", 2 => "START_PENDING", 3 => "STOP_PENDING", 4 => "RUNNING", _ => "UNKNOWN" };
        return Ok("SERVICE_NAME: " + ServiceName + "\n        TYPE               : 10  WIN32_OWN_PROCESS\n        STATE              : " +
            state.ToString(CultureInfo.InvariantCulture) + "  " + label + "\n        WIN32_EXIT_CODE    : 0  (0x0)\n");
    }

    private static L3CommandResult ServiceAbsent() => Fail(1060, string.Empty, "[SC] EnumQueryServicesStatus:OpenService FAILED 1060:\n\nThe specified service does not exist as an installed service.\n");

    private static ServerServiceDefinition MakeWindowsDefinition() => new()
    {
        Platform = ServerServicePlatform.Windows,
        ServiceName = ServiceName,
        ServerExecutablePath = @"C:\Program Files\TsubasaSharp Test\server\TsubasaSharp.ServerHost.exe",
        ConfigPath = @"C:\ProgramData\TsubasaSharp\server.json",
        WindowsLogPath = @"C:\ProgramData\TsubasaSharp\logs\server-service.log",
    };

    private static WindowsScmLayout MakeWindowsLayout() => new() { ScExePath = @"C:\Windows\System32\sc.exe" };

    private static FakeFileSystem MakeWindowsFiles()
    {
        var files = new FakeFileSystem();
        files.AddFile(@"C:\Windows\System32\sc.exe", "", executable: true);
        files.AddFile(@"C:\Program Files\TsubasaSharp Test\server\TsubasaSharp.ServerHost.exe", "", executable: true);
        files.AddFile(@"C:\ProgramData\TsubasaSharp\server.json", "{}");
        return files;
    }

    private static WindowsScmServiceInstaller MakeWindowsInstaller(
        ScriptedRunner runner, FakeFileSystem files, int maxPollAttempts = 3, Func<TimeSpan, CancellationToken, Task>? delay = null)
        => new(runner, files, MakeWindowsLayout(), enforceHost: false, isAdministrator: () => true,
            delay: delay ?? ((_, _) => Task.CompletedTask), maxPollAttempts: maxPollAttempts, pollInterval: TimeSpan.Zero);

    private static LinuxSystemdServiceInstaller MakeLinuxInstaller(ScriptedRunner runner, FakeFileSystem files)
        => new(runner, files, MakeLinuxLayout(), enforceHost: false);

    private static MacOsLaunchdServiceInstaller MakeMacInstaller(ScriptedRunner runner, FakeFileSystem files)
        => new(runner, files, MakeMacLayout(), enforceHost: false);

    [Fact]
    public async Task Linux_Install_InactiveUnitEnablesStartsAndVerifiesActive()
    {
        var files = MakeLinuxFiles();
        int activeChecks = 0;
        var runner = new ScriptedRunner((_, arguments) =>
        {
            if (arguments[0] == "is-active")
            {
                activeChecks++;
                return activeChecks == 1 ? Fail(3, "inactive\n") : Ok("active\n");
            }
            return arguments[0] == "daemon-reload" ? Ok() : arguments[0] == "enable" ? Ok() : Fail(99, error: "unexpected");
        });
        ServerServiceInstallOutcome outcome = await MakeLinuxInstaller(runner, files).InstallAsync(MakeLinuxDefinition());
        Assert.Equal(ServerServiceInstallOutcome.Started, outcome);
        Assert.Equal(
            [
                "is-active " + ServiceName + ".service",
                "daemon-reload",
                "enable --now " + ServiceName + ".service",
                "is-active " + ServiceName + ".service",
            ],
            runner.Calls.Select(call => call.Joined).ToArray());
        Assert.Equal(MakeLinuxDefinition().RenderSystemdUnit(), files.GetText(LinuxUnitPath));
        Assert.All(runner.Calls, call => Assert.Equal("/usr/bin/systemctl", call.Executable));
    }

    [Fact]
    public async Task Linux_Install_ActiveUnitRestartsAndVerifiesActive()
    {
        var files = MakeLinuxFiles();
        var runner = new ScriptedRunner((_, arguments) => arguments[0] == "is-active" ? Ok("active\n") : arguments[0] is "daemon-reload" or "restart" ? Ok() : Fail(99, error: "unexpected"));
        ServerServiceInstallOutcome outcome = await MakeLinuxInstaller(runner, files).InstallAsync(MakeLinuxDefinition());
        Assert.Equal(ServerServiceInstallOutcome.Restarted, outcome);
        Assert.Equal(
            [
                "is-active " + ServiceName + ".service",
                "daemon-reload",
                "restart " + ServiceName + ".service",
                "is-active " + ServiceName + ".service",
            ],
            runner.Calls.Select(call => call.Joined).ToArray());
        Assert.DoesNotContain(runner.Calls, call => call.Joined.StartsWith("enable", StringComparison.Ordinal));
        Assert.Equal(MakeLinuxDefinition().RenderSystemdUnit(), files.GetText(LinuxUnitPath));
    }

    [Fact]
    public async Task Linux_Install_ActiveUnitRestartFailureIsReportedAndNotSwallowed()
    {
        var files = MakeLinuxFiles();
        var runner = new ScriptedRunner((_, arguments) => arguments[0] switch
        {
            "is-active" => Ok("active\n"),
            "daemon-reload" => Ok(),
            "restart" => Fail(1, error: "restart failed"),
            _ => Fail(99, error: "unexpected"),
        });
        ServerServiceException error = await Assert.ThrowsAsync<ServerServiceException>(() => MakeLinuxInstaller(runner, files).InstallAsync(MakeLinuxDefinition()));
        Assert.Equal(ServerServiceErrorCodes.CommandFailed, error.Code);
        Assert.Contains("failed to restart active systemd unit " + ServiceName + ".service", error.Message, StringComparison.Ordinal);
        Assert.Contains("was updated but the running service may still use the previous definition", error.Message, StringComparison.Ordinal);
        Assert.True(files.FileExists(LinuxUnitPath));
        Assert.DoesNotContain(runner.Calls, call => call.Joined.StartsWith("enable", StringComparison.Ordinal));
    }

    [Fact]
    public async Task Linux_Install_ReadbackAfterEnableFailureIsReported()
    {
        var files = MakeLinuxFiles();
        int activeChecks = 0;
        var runner = new ScriptedRunner((_, arguments) =>
        {
            if (arguments[0] == "is-active") { activeChecks++; return activeChecks == 1 ? Fail(3, "inactive\n") : Fail(1, "inactive\n"); }
            return arguments[0] is "daemon-reload" or "enable" ? Ok() : Fail(99);
        });
        ServerServiceException error = await Assert.ThrowsAsync<ServerServiceException>(() => MakeLinuxInstaller(runner, files).InstallAsync(MakeLinuxDefinition()));
        Assert.Equal(ServerServiceErrorCodes.ReadbackFailed, error.Code);
        Assert.Contains("did not report systemd unit " + ServiceName + ".service active after install", error.Message, StringComparison.Ordinal);
        Assert.Contains(runner.Calls, call => call.Joined == "enable --now " + ServiceName + ".service");
    }

    [Fact]
    public async Task Linux_Install_EnableFailureIsCommandFailed()
    {
        var files = MakeLinuxFiles();
        var runner = new ScriptedRunner((_, arguments) => arguments[0] switch
        {
            "is-active" => Fail(3, "inactive\n"),
            "daemon-reload" => Ok(),
            "enable" => Fail(1, error: "enable failed"),
            _ => Fail(99),
        });
        ServerServiceException error = await Assert.ThrowsAsync<ServerServiceException>(() => MakeLinuxInstaller(runner, files).InstallAsync(MakeLinuxDefinition()));
        Assert.Equal(ServerServiceErrorCodes.CommandFailed, error.Code);
        Assert.Contains("failed to enable and start systemd unit " + ServiceName + ".service", error.Message, StringComparison.Ordinal);
        Assert.True(files.FileExists(LinuxUnitPath));
    }

    [Fact]
    public async Task Linux_Install_IsActiveErrorDoesNotTreatUnitAsInactive()
    {
        var files = MakeLinuxFiles();
        var runner = new ScriptedRunner((_, arguments) => arguments[0] == "is-active" ? Fail(1, "Failed to connect to bus\n", "error") : Fail(99));
        ServerServiceException error = await Assert.ThrowsAsync<ServerServiceException>(() => MakeLinuxInstaller(runner, files).InstallAsync(MakeLinuxDefinition()));
        Assert.Equal(ServerServiceErrorCodes.CommandFailed, error.Code);
        Assert.Contains("failed to report a stable state", error.Message, StringComparison.Ordinal);
        Assert.Contains("unit file was not changed", error.Message, StringComparison.Ordinal);
        Assert.False(files.FileExists(LinuxUnitPath));
        Assert.Single(runner.Calls);
        Assert.Equal("is-active " + ServiceName + ".service", runner.Calls[0].Joined);
    }

    [Fact]
    public async Task Linux_Uninstall_IsActiveErrorKeepsUnitAndFails()
    {
        var files = MakeLinuxFiles();
        files.AddFile(LinuxUnitPath, "existing unit\n");
        var runner = new ScriptedRunner((_, arguments) => arguments[0] == "disable" ? Ok() : arguments[0] == "is-active" ? Fail(1, "Failed to connect to bus\n", "error") : Fail(99));
        ServerServiceException error = await Assert.ThrowsAsync<ServerServiceException>(() => MakeLinuxInstaller(runner, files).UninstallAsync(ServiceName));
        Assert.Equal(ServerServiceErrorCodes.CommandFailed, error.Code);
        Assert.Contains("could not verify that systemd unit " + ServiceName + ".service is inactive after disable --now", error.Message, StringComparison.Ordinal);
        Assert.Contains("unit file was kept", error.Message, StringComparison.Ordinal);
        Assert.Equal("existing unit\n", files.GetText(LinuxUnitPath));
        Assert.DoesNotContain(runner.Calls, call => call.Joined == "daemon-reload");
    }

    [Fact]
    public async Task Linux_Install_MissingSystemctlIsRefused()
    {
        var files = MakeLinuxFiles();
        files.RemoveFile("/usr/bin/systemctl");
        var runner = new ScriptedRunner((_, _) => Ok());
        ServerServiceException error = await Assert.ThrowsAsync<ServerServiceException>(() => MakeLinuxInstaller(runner, files).InstallAsync(MakeLinuxDefinition()));
        Assert.Equal(ServerServiceErrorCodes.MissingTool, error.Code);
        Assert.Empty(runner.Calls);
        Assert.False(files.FileExists(LinuxUnitPath));
    }

    [Fact]
    public async Task Linux_Install_InactiveSystemdIsRefused()
    {
        var files = MakeLinuxFiles();
        files = new FakeFileSystem();
        files.AddFile("/usr/bin/systemctl", "", executable: true);
        var runner = new ScriptedRunner((_, _) => Ok());
        ServerServiceException error = await Assert.ThrowsAsync<ServerServiceException>(() => MakeLinuxInstaller(runner, files).InstallAsync(MakeLinuxDefinition()));
        Assert.Equal(ServerServiceErrorCodes.ServiceManagerUnavailable, error.Code);
        Assert.Empty(runner.Calls);
    }

    [Fact]
    public async Task Linux_Uninstall_DisableFailureKeepsUnitAndFails()
    {
        var files = MakeLinuxFiles();
        files.AddFile(LinuxUnitPath, "existing unit\n");
        var runner = new ScriptedRunner((_, arguments) => arguments[0] == "disable" ? Fail(1, error: "disable failed") : Ok());
        ServerServiceException error = await Assert.ThrowsAsync<ServerServiceException>(() => MakeLinuxInstaller(runner, files).UninstallAsync(ServiceName));
        Assert.Equal(ServerServiceErrorCodes.CommandFailed, error.Code);
        Assert.Contains("failed to stop and disable systemd unit " + ServiceName + ".service", error.Message, StringComparison.Ordinal);
        Assert.Contains("unit file was kept", error.Message, StringComparison.Ordinal);
        Assert.Equal("existing unit\n", files.GetText(LinuxUnitPath));
        Assert.DoesNotContain(runner.Calls, call => call.Joined == "daemon-reload");
    }

    [Fact]
    public async Task Linux_Uninstall_StillActiveAfterDisableKeepsUnitAndFails()
    {
        var files = MakeLinuxFiles();
        files.AddFile(LinuxUnitPath, "existing unit\n");
        var runner = new ScriptedRunner((_, arguments) => arguments[0] == "disable" ? Ok() : arguments[0] == "is-active" ? Ok("active\n") : Fail(99));
        ServerServiceException error = await Assert.ThrowsAsync<ServerServiceException>(() => MakeLinuxInstaller(runner, files).UninstallAsync(ServiceName));
        Assert.Equal(ServerServiceErrorCodes.ReadbackFailed, error.Code);
        Assert.Contains("is still active after disable --now; unit file was kept", error.Message, StringComparison.Ordinal);
        Assert.Equal("existing unit\n", files.GetText(LinuxUnitPath));
        Assert.DoesNotContain(runner.Calls, call => call.Joined == "daemon-reload");
    }

    [Fact]
    public async Task Linux_Uninstall_SuccessRemovesUnitAndReloads()
    {
        var files = MakeLinuxFiles();
        files.AddFile(LinuxUnitPath, "existing unit\n");
        var runner = new ScriptedRunner((_, arguments) => arguments[0] switch
        {
            "disable" => Ok(),
            "is-active" => Fail(3, "inactive\n"),
            "daemon-reload" => Ok(),
            _ => Fail(99),
        });
        ServerServiceUninstallOutcome outcome = await MakeLinuxInstaller(runner, files).UninstallAsync(ServiceName);
        Assert.Equal(ServerServiceUninstallOutcome.Uninstalled, outcome);
        Assert.False(files.FileExists(LinuxUnitPath));
        Assert.Equal(
            [
                "disable --now " + ServiceName + ".service",
                "is-active " + ServiceName + ".service",
                "daemon-reload",
            ],
            runner.Calls.Select(call => call.Joined).ToArray());
    }

    [Fact]
    public async Task Linux_Uninstall_AbsentUnitReturnsNotInstalledWithoutCalls()
    {
        var files = MakeLinuxFiles();
        var runner = new ScriptedRunner((_, _) => Ok());
        ServerServiceUninstallOutcome outcome = await MakeLinuxInstaller(runner, files).UninstallAsync(ServiceName);
        Assert.Equal(ServerServiceUninstallOutcome.NotInstalled, outcome);
        Assert.Empty(runner.Calls);
    }

    [Fact]
    public async Task Linux_Status_UsesSystemctlStatusAndPropagatesExit()
    {
        var files = MakeLinuxFiles();
        var runner = new ScriptedRunner((_, _) => Fail(3, "inactive\n"));
        L3CommandResult result = await MakeLinuxInstaller(runner, files).StatusAsync(ServiceName);
        Assert.Equal(3, result.ExitCode);
        Assert.Equal("inactive\n", result.StandardOutput);
        Assert.Equal("--no-pager --full status " + ServiceName + ".service", runner.Calls[0].Joined);
    }

    [Fact]
    public async Task MacOs_Install_FreshWritesValidatesBootstrapsEnablesAndReadsBack()
    {
        var files = MakeMacFiles();
        int printCount = 0;
        bool loaded = false;
        var runner = new ScriptedRunner((executable, arguments) =>
        {
            if (executable == "/bin/launchctl")
            {
                if (arguments[0] == "print") { printCount++; return loaded ? Ok("job state = running\n") : LaunchdNotLoaded(); }
                if (arguments[0] == "bootout") { loaded = false; return Ok(); }
                if (arguments[0] == "bootstrap") { loaded = true; return Ok(); }
                return arguments[0] == "enable" ? Ok() : Fail(99);
            }
            return executable is "/usr/bin/plutil" or "/usr/sbin/chown" ? Ok() : Fail(99);
        });
        ServerServiceInstallOutcome outcome = await MakeMacInstaller(runner, files).InstallAsync(MakeMacDefinition());
        Assert.Equal(ServerServiceInstallOutcome.Started, outcome);
        Assert.Equal(2, printCount);
        Assert.Equal(
            [
                "/bin/launchctl print system/" + ServiceName,
                "/usr/sbin/chown root:wheel " + MacPlistPath,
                "/usr/bin/plutil -lint " + MacPlistPath,
                "/bin/launchctl bootstrap system " + MacPlistPath,
                "/bin/launchctl enable system/" + ServiceName,
                "/bin/launchctl print system/" + ServiceName,
            ],
            runner.Calls.Select(call => call.Executable + " " + call.Joined).ToArray());
        byte[] expected = MakeMacDefinition().RenderLaunchdPlistBytes();
        Assert.Equal(expected, files.GetBytes(MacPlistPath));
        XDocument document = XDocument.Parse(files.GetText(MacPlistPath)!);
        Assert.Equal(ServiceName, document.Descendants("string").First().Value);
        Assert.DoesNotContain(document.Descendants("key"), element => element.Value == "GroupName");
        Assert.Contains(document.Descendants("key"), element => element.Value == "KeepAlive");
        Assert.Contains(document.Descendants("key"), element => element.Value == "UserName");
        Assert.Equal("root", document.Descendants("key").First(element => element.Value == "UserName").ElementsAfterSelf("string").First().Value);
        Assert.Equal("/var/log/" + ServiceName + ".out.log", document.Descendants("key").First(element => element.Value == "StandardOutPath").ElementsAfterSelf("string").First().Value);
        Assert.Contains("--allow-external-certificate-files", document.Descendants("string").Select(element => element.Value).ToArray());
    }

    [Fact]
    public async Task MacOs_Install_LoadedJobUnloadsVerifiesWritesAndReloads()
    {
        var files = MakeMacFiles();
        files.AddFile(MacPlistPath, "old plist\n");
        bool loaded = true;
        var runner = new ScriptedRunner((executable, arguments) =>
        {
            if (executable == "/bin/launchctl")
            {
                if (arguments[0] == "print") return loaded ? Ok("job state = running\n") : LaunchdNotLoaded();
                if (arguments[0] == "bootout") { loaded = false; return Ok(); }
                if (arguments[0] == "bootstrap") { loaded = true; return Ok(); }
                return arguments[0] == "enable" ? Ok() : Fail(99);
            }
            return executable is "/usr/bin/plutil" or "/usr/sbin/chown" ? Ok() : Fail(99);
        });
        ServerServiceInstallOutcome outcome = await MakeMacInstaller(runner, files).InstallAsync(MakeMacDefinition());
        Assert.Equal(ServerServiceInstallOutcome.Restarted, outcome);
        Assert.Equal(
            [
                "/bin/launchctl print system/" + ServiceName,
                "/bin/launchctl bootout system/" + ServiceName,
                "/bin/launchctl print system/" + ServiceName,
                "/usr/sbin/chown root:wheel " + MacPlistPath,
                "/usr/bin/plutil -lint " + MacPlistPath,
                "/bin/launchctl bootstrap system " + MacPlistPath,
                "/bin/launchctl enable system/" + ServiceName,
                "/bin/launchctl print system/" + ServiceName,
            ],
            runner.Calls.Select(call => call.Executable + " " + call.Joined).ToArray());
        Assert.Equal(MakeMacDefinition().RenderLaunchdPlistBytes(), files.GetBytes(MacPlistPath));
    }

    [Fact]
    public async Task MacOs_Install_BootoutFailureLeavesExistingPlistUnchanged()
    {
        var files = MakeMacFiles();
        files.AddFile(MacPlistPath, "old plist\n");
        var runner = new ScriptedRunner((executable, arguments) => executable == "/bin/launchctl"
            ? arguments[0] == "print" ? Ok("job state = running\n") : arguments[0] == "bootout" ? Fail(1, error: "bootout failed") : Ok()
            : Ok());
        ServerServiceException error = await Assert.ThrowsAsync<ServerServiceException>(() => MakeMacInstaller(runner, files).InstallAsync(MakeMacDefinition()));
        Assert.Equal(ServerServiceErrorCodes.CommandFailed, error.Code);
        Assert.Contains("failed to unload existing launchd job " + ServiceName, error.Message, StringComparison.Ordinal);
        Assert.Contains("plist was left unchanged", error.Message, StringComparison.Ordinal);
        Assert.Equal("old plist\n", files.GetText(MacPlistPath));
        Assert.DoesNotContain(runner.Calls, call => call.Executable == "/usr/sbin/chown" || call.Joined.StartsWith("bootstrap", StringComparison.Ordinal));
    }

    [Fact]
    public async Task MacOs_Install_StillLoadedAfterBootoutFailsClosedBeforeWriting()
    {
        var files = MakeMacFiles();
        files.AddFile(MacPlistPath, "old plist\n");
        var runner = new ScriptedRunner((executable, arguments) => executable == "/bin/launchctl"
            ? arguments[0] == "print" ? Ok("job state = running\n") : Ok()
            : Ok());
        ServerServiceException error = await Assert.ThrowsAsync<ServerServiceException>(() => MakeMacInstaller(runner, files).InstallAsync(MakeMacDefinition()));
        Assert.Equal(ServerServiceErrorCodes.ReadbackFailed, error.Code);
        Assert.Contains("still reports job " + ServiceName + " loaded after bootout; plist was left unchanged", error.Message, StringComparison.Ordinal);
        Assert.Equal("old plist\n", files.GetText(MacPlistPath));
        Assert.DoesNotContain(runner.Calls, call => call.Joined.StartsWith("bootstrap", StringComparison.Ordinal));
    }

    [Fact]
    public async Task MacOs_Install_BootstrapFailureIsCommandFailed()
    {
        var files = MakeMacFiles();
        bool loaded = false;
        var runner = new ScriptedRunner((executable, arguments) =>
        {
            if (executable == "/bin/launchctl")
            {
                if (arguments[0] == "print") return loaded ? Ok("job state = running\n") : LaunchdNotLoaded();
                return arguments[0] == "bootstrap" ? Fail(1, error: "bootstrap failed") : Ok();
            }
            return Ok();
        });
        ServerServiceException error = await Assert.ThrowsAsync<ServerServiceException>(() => MakeMacInstaller(runner, files).InstallAsync(MakeMacDefinition()));
        Assert.Equal(ServerServiceErrorCodes.CommandFailed, error.Code);
        Assert.Contains("launchctl bootstrap failed for " + MacPlistPath, error.Message, StringComparison.Ordinal);
        Assert.True(files.FileExists(MacPlistPath));
        Assert.DoesNotContain(runner.Calls, call => call.Joined.StartsWith("enable", StringComparison.Ordinal));
    }

    [Fact]
    public async Task MacOs_Install_PlutilFailurePreventsBootstrap()
    {
        var files = MakeMacFiles();
        var runner = new ScriptedRunner((executable, arguments) => executable == "/usr/bin/plutil" ? Fail(1, error: "invalid plist") : executable == "/bin/launchctl" ? LaunchdNotLoaded() : Ok());
        ServerServiceException error = await Assert.ThrowsAsync<ServerServiceException>(() => MakeMacInstaller(runner, files).InstallAsync(MakeMacDefinition()));
        Assert.Equal(ServerServiceErrorCodes.CommandFailed, error.Code);
        Assert.Contains("plutil -lint rejected launchd plist " + MacPlistPath, error.Message, StringComparison.Ordinal);
        Assert.DoesNotContain(runner.Calls, call => call.Joined.StartsWith("bootstrap", StringComparison.Ordinal));
    }

    [Fact]
    public async Task MacOs_Install_MissingPlutilIsRefused()
    {
        var files = MakeMacFiles();
        files.RemoveFile("/usr/bin/plutil");
        var runner = new ScriptedRunner((_, _) => Ok());
        ServerServiceException error = await Assert.ThrowsAsync<ServerServiceException>(() => MakeMacInstaller(runner, files).InstallAsync(MakeMacDefinition()));
        Assert.Equal(ServerServiceErrorCodes.MissingTool, error.Code);
        Assert.Empty(runner.Calls);
    }

    [Fact]
    public async Task MacOs_Uninstall_LoadedBootoutFailureKeepsPlist()
    {
        var files = MakeMacFiles();
        files.AddFile(MacPlistPath, "existing plist\n");
        var runner = new ScriptedRunner((_, arguments) => arguments[0] == "print" ? Ok("job state = running\n") : arguments[0] == "bootout" ? Fail(1, error: "bootout failed") : Ok());
        ServerServiceException error = await Assert.ThrowsAsync<ServerServiceException>(() => MakeMacInstaller(runner, files).UninstallAsync(ServiceName));
        Assert.Equal(ServerServiceErrorCodes.CommandFailed, error.Code);
        Assert.Contains("failed to unload launchd job " + ServiceName, error.Message, StringComparison.Ordinal);
        Assert.Contains("plist was kept", error.Message, StringComparison.Ordinal);
        Assert.Equal("existing plist\n", files.GetText(MacPlistPath));
    }

    [Fact]
    public async Task MacOs_Uninstall_StillLoadedAfterBootoutKeepsPlist()
    {
        var files = MakeMacFiles();
        files.AddFile(MacPlistPath, "existing plist\n");
        var runner = new ScriptedRunner((_, arguments) => arguments[0] is "print" or "bootout" ? Ok("job state = running\n") : Ok());
        ServerServiceException error = await Assert.ThrowsAsync<ServerServiceException>(() => MakeMacInstaller(runner, files).UninstallAsync(ServiceName));
        Assert.Equal(ServerServiceErrorCodes.ReadbackFailed, error.Code);
        Assert.Contains("still reports job " + ServiceName + " loaded after bootout; plist was kept", error.Message, StringComparison.Ordinal);
        Assert.Equal("existing plist\n", files.GetText(MacPlistPath));
    }

    [Fact]
    public async Task MacOs_Uninstall_LoadedSuccessUnloadsAndRemovesPlist()
    {
        var files = MakeMacFiles();
        files.AddFile(MacPlistPath, "existing plist\n");
        bool loaded = true;
        var runner = new ScriptedRunner((_, arguments) =>
        {
            if (arguments[0] == "print") return loaded ? Ok("job state = running\n") : LaunchdNotLoaded();
            if (arguments[0] == "bootout") { loaded = false; return Ok(); }
            return Fail(99);
        });
        ServerServiceUninstallOutcome outcome = await MakeMacInstaller(runner, files).UninstallAsync(ServiceName);
        Assert.Equal(ServerServiceUninstallOutcome.Uninstalled, outcome);
        Assert.False(files.FileExists(MacPlistPath));
        Assert.Equal(
            [
                "print system/" + ServiceName,
                "bootout system/" + ServiceName,
                "print system/" + ServiceName,
            ],
            runner.Calls.Select(call => call.Joined).ToArray());
    }

    [Fact]
    public async Task MacOs_Uninstall_NotLoadedRemovesPlistWithoutBootout()
    {
        var files = MakeMacFiles();
        files.AddFile(MacPlistPath, "stale plist\n");
        var runner = new ScriptedRunner((_, arguments) => arguments[0] == "print" ? LaunchdNotLoaded() : Fail(99));
        ServerServiceUninstallOutcome outcome = await MakeMacInstaller(runner, files).UninstallAsync(ServiceName);
        Assert.Equal(ServerServiceUninstallOutcome.Uninstalled, outcome);
        Assert.False(files.FileExists(MacPlistPath));
        Assert.Equal(["print system/" + ServiceName], runner.Calls.Select(call => call.Joined).ToArray());
    }

    [Fact]
    public async Task MacOs_Uninstall_AbsentAndNotLoadedReturnsNotInstalled()
    {
        var files = MakeMacFiles();
        var runner = new ScriptedRunner((_, arguments) => arguments[0] == "print" ? LaunchdNotLoaded() : Fail(99));
        ServerServiceUninstallOutcome outcome = await MakeMacInstaller(runner, files).UninstallAsync(ServiceName);
        Assert.Equal(ServerServiceUninstallOutcome.NotInstalled, outcome);
        Assert.Equal(["print system/" + ServiceName], runner.Calls.Select(call => call.Joined).ToArray());
    }

    [Fact]
    public async Task MacOs_Uninstall_AbsentPlistButLoadedJobBootsOut()
    {
        var files = MakeMacFiles();
        bool loaded = true;
        var runner = new ScriptedRunner((_, arguments) =>
        {
            if (arguments[0] == "print") return loaded ? Ok("job state = running\n") : LaunchdNotLoaded();
            if (arguments[0] == "bootout") { loaded = false; return Ok(); }
            return Fail(99);
        });
        ServerServiceUninstallOutcome outcome = await MakeMacInstaller(runner, files).UninstallAsync(ServiceName);
        Assert.Equal(ServerServiceUninstallOutcome.Uninstalled, outcome);
        Assert.False(files.FileExists(MacPlistPath));
        Assert.Equal(
            [
                "print system/" + ServiceName,
                "bootout system/" + ServiceName,
                "print system/" + ServiceName,
            ],
            runner.Calls.Select(call => call.Joined).ToArray());
    }

    [Fact]
    public async Task MacOs_Status_UsesLaunchctlPrintAndPropagatesExit()
    {
        var files = MakeMacFiles();
        var runner = new ScriptedRunner((_, _) => LaunchdNotLoaded());
        L3CommandResult result = await MakeMacInstaller(runner, files).StatusAsync(ServiceName);
        Assert.Equal(113, result.ExitCode);
        Assert.Equal("print system/" + ServiceName, runner.Calls[0].Joined);
    }

    [Fact]
    public async Task Windows_Install_StartsAndVerifiesRunning()
    {
        var files = MakeWindowsFiles();
        int queries = 0;
        var runner = new ScriptedRunner((_, arguments) =>
        {
            if (arguments[0] == "query") { queries++; return queries == 1 ? ServiceAbsent() : ScQuery(4); }
            return arguments[0] is "create" or "failure" or "start" ? Ok() : Fail(99, error: "unexpected");
        });
        ServerServiceInstallOutcome outcome = await MakeWindowsInstaller(runner, files).InstallAsync(MakeWindowsDefinition());
        Assert.Equal(ServerServiceInstallOutcome.Started, outcome);
        Assert.Equal(2, queries);
        ServerServiceDefinition definition = MakeWindowsDefinition();
        Assert.Equal(
            [
                "query " + ServiceName,
                string.Join(" ", definition.BuildScCreateArguments()),
                string.Join(" ", definition.BuildScFailureArguments()),
                "start " + ServiceName,
                "query " + ServiceName,
            ],
            runner.Calls.Select(call => call.Joined).ToArray());
        Assert.All(runner.Calls, call => Assert.Equal(@"C:\Windows\System32\sc.exe", call.Executable));
        Assert.True(files.DirectoryExists(@"C:\ProgramData\TsubasaSharp\logs"));
        Assert.Contains(runner.Calls, call => call.Joined.Contains("--windows-service " + ServiceName, StringComparison.Ordinal));
        Assert.Contains(runner.Calls, call => call.Joined.Contains("actions= restart/5000/restart/10000/restart/30000", StringComparison.Ordinal));
    }

    [Fact]
    public async Task Windows_Install_NoStartSkipsStartAndConfirmsExistence()
    {
        var files = MakeWindowsFiles();
        int queries = 0;
        var runner = new ScriptedRunner((_, arguments) =>
        {
            if (arguments[0] == "query") { queries++; return queries == 1 ? ServiceAbsent() : ScQuery(1); }
            return arguments[0] is "create" or "failure" ? Ok() : Fail(99);
        });
        ServerServiceInstallOutcome outcome = await MakeWindowsInstaller(runner, files).InstallAsync(MakeWindowsDefinition(), startService: false);
        Assert.Equal(ServerServiceInstallOutcome.InstalledNotStarted, outcome);
        Assert.Equal(2, queries);
        Assert.DoesNotContain(runner.Calls, call => call.Joined.StartsWith("start ", StringComparison.Ordinal));
    }

    [Fact]
    public async Task Windows_Install_ExistingServiceIsRefused()
    {
        var files = MakeWindowsFiles();
        var runner = new ScriptedRunner((_, arguments) => arguments[0] == "query" ? ScQuery(4) : Fail(99));
        ServerServiceException error = await Assert.ThrowsAsync<ServerServiceException>(() => MakeWindowsInstaller(runner, files).InstallAsync(MakeWindowsDefinition()));
        Assert.Equal(ServerServiceErrorCodes.AlreadyInstalled, error.Code);
        Assert.Contains("already exists", error.Message, StringComparison.Ordinal);
        Assert.Equal(["query " + ServiceName], runner.Calls.Select(call => call.Joined).ToArray());
    }

    [Fact]
    public async Task Windows_Install_CreateFailureDoesNotStartOrConfigureRecovery()
    {
        var files = MakeWindowsFiles();
        var runner = new ScriptedRunner((_, arguments) => arguments[0] == "query" ? ServiceAbsent() : arguments[0] == "create" ? Fail(5, error: "access denied") : Ok());
        ServerServiceException error = await Assert.ThrowsAsync<ServerServiceException>(() => MakeWindowsInstaller(runner, files).InstallAsync(MakeWindowsDefinition()));
        Assert.Equal(ServerServiceErrorCodes.CommandFailed, error.Code);
        Assert.Contains("sc.exe create failed", error.Message, StringComparison.Ordinal);
        Assert.DoesNotContain(runner.Calls, call => call.Joined.StartsWith("failure ", StringComparison.Ordinal) || call.Joined.StartsWith("start ", StringComparison.Ordinal));
    }

    [Fact]
    public async Task Windows_Install_FailureRecoveryFailureReportsCreatedService()
    {
        var files = MakeWindowsFiles();
        var runner = new ScriptedRunner((_, arguments) => arguments[0] switch
        {
            "query" => ServiceAbsent(),
            "create" => Ok(),
            "failure" => Fail(1, error: "failure config failed"),
            _ => Fail(99),
        });
        ServerServiceException error = await Assert.ThrowsAsync<ServerServiceException>(() => MakeWindowsInstaller(runner, files).InstallAsync(MakeWindowsDefinition()));
        Assert.Equal(ServerServiceErrorCodes.CommandFailed, error.Code);
        Assert.Contains("service '" + ServiceName + "' was created but failure recovery was not configured", error.Message, StringComparison.Ordinal);
        Assert.DoesNotContain(runner.Calls, call => call.Joined.StartsWith("start ", StringComparison.Ordinal));
    }

    [Fact]
    public async Task Windows_Install_StartFailureReportsCreatedServiceAndLogPath()
    {
        var files = MakeWindowsFiles();
        var runner = new ScriptedRunner((_, arguments) => arguments[0] switch
        {
            "query" => ServiceAbsent(),
            "create" or "failure" => Ok(),
            "start" => Fail(1053, error: "did not respond"),
            _ => Fail(99),
        });
        ServerServiceException error = await Assert.ThrowsAsync<ServerServiceException>(() => MakeWindowsInstaller(runner, files).InstallAsync(MakeWindowsDefinition()));
        Assert.Equal(ServerServiceErrorCodes.CommandFailed, error.Code);
        Assert.Contains("did not start", error.Message, StringComparison.Ordinal);
        Assert.Contains(@"C:\ProgramData\TsubasaSharp\logs\server-service.log", error.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Windows_Install_StoppedReadbackFailsImmediately()
    {
        var files = MakeWindowsFiles();
        int queries = 0;
        var runner = new ScriptedRunner((_, arguments) =>
        {
            if (arguments[0] == "query") { queries++; return queries == 1 ? ServiceAbsent() : ScQuery(1); }
            return arguments[0] is "create" or "failure" or "start" ? Ok() : Fail(99);
        });
        ServerServiceException error = await Assert.ThrowsAsync<ServerServiceException>(() => MakeWindowsInstaller(runner, files).InstallAsync(MakeWindowsDefinition()));
        Assert.Equal(ServerServiceErrorCodes.ReadbackFailed, error.Code);
        Assert.Contains("did not report Windows service '" + ServiceName + "' RUNNING after start", error.Message, StringComparison.Ordinal);
        Assert.Equal(2, queries);
    }

    [Fact]
    public async Task Windows_Install_StartPendingPollsUntilRunning()
    {
        var files = MakeWindowsFiles();
        int queries = 0;
        int delays = 0;
        var runner = new ScriptedRunner((_, arguments) =>
        {
            if (arguments[0] == "query")
            {
                queries++;
                return queries == 1 ? ServiceAbsent() : queries == 2 ? ScQuery(2) : ScQuery(4);
            }
            return arguments[0] is "create" or "failure" or "start" ? Ok() : Fail(99);
        });
        ServerServiceInstallOutcome outcome = await MakeWindowsInstaller(runner, files,
            delay: (_, _) => { delays++; return Task.CompletedTask; }).InstallAsync(MakeWindowsDefinition());
        Assert.Equal(ServerServiceInstallOutcome.Started, outcome);
        Assert.Equal(3, queries);
        Assert.Equal(1, delays);
    }

    [Fact]
    public async Task Windows_Install_QueryOutputWithoutStateFailsReadback()
    {
        var files = MakeWindowsFiles();
        int queries = 0;
        var runner = new ScriptedRunner((_, arguments) =>
        {
            if (arguments[0] == "query") { queries++; return queries == 1 ? ServiceAbsent() : Ok("SERVICE_NAME: " + ServiceName + "\nno state here\n"); }
            return arguments[0] is "create" or "failure" or "start" ? Ok() : Fail(99);
        });
        ServerServiceException error = await Assert.ThrowsAsync<ServerServiceException>(() => MakeWindowsInstaller(runner, files).InstallAsync(MakeWindowsDefinition()));
        Assert.Equal(ServerServiceErrorCodes.ReadbackFailed, error.Code);
        Assert.Contains("did not report a Windows service state", error.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Windows_Uninstall_AbsentReturnsNotInstalled()
    {
        var files = MakeWindowsFiles();
        var runner = new ScriptedRunner((_, _) => ServiceAbsent());
        ServerServiceUninstallOutcome outcome = await MakeWindowsInstaller(runner, files).UninstallAsync(ServiceName);
        Assert.Equal(ServerServiceUninstallOutcome.NotInstalled, outcome);
        Assert.Equal(["query " + ServiceName], runner.Calls.Select(call => call.Joined).ToArray());
    }

    [Fact]
    public async Task Windows_Uninstall_StopFailureKeepsService()
    {
        var files = MakeWindowsFiles();
        var runner = new ScriptedRunner((_, arguments) => arguments[0] == "query" ? ScQuery(4) : Fail(1, error: "stop failed"));
        ServerServiceException error = await Assert.ThrowsAsync<ServerServiceException>(() => MakeWindowsInstaller(runner, files).UninstallAsync(ServiceName));
        Assert.Equal(ServerServiceErrorCodes.CommandFailed, error.Code);
        Assert.Contains("sc.exe stop failed; Windows service '" + ServiceName + "' was not removed", error.Message, StringComparison.Ordinal);
        Assert.DoesNotContain(runner.Calls, call => call.Joined.StartsWith("delete ", StringComparison.Ordinal));
    }

    [Fact]
    public async Task Windows_Uninstall_StopNeverReachesStoppedAndKeepsService()
    {
        var files = MakeWindowsFiles();
        bool firstQuery = true;
        var runner = new ScriptedRunner((_, arguments) =>
        {
            if (arguments[0] == "query")
            {
                if (firstQuery) { firstQuery = false; return ScQuery(4); }
                return ScQuery(3);
            }
            return arguments[0] == "stop" ? Ok() : Fail(99);
        });
        ServerServiceException error = await Assert.ThrowsAsync<ServerServiceException>(() => MakeWindowsInstaller(runner, files, maxPollAttempts: 2).UninstallAsync(ServiceName));
        Assert.Equal(ServerServiceErrorCodes.ReadbackFailed, error.Code);
        Assert.Contains("did not report STOPPED after stop; service was not removed", error.Message, StringComparison.Ordinal);
        Assert.DoesNotContain(runner.Calls, call => call.Joined.StartsWith("delete ", StringComparison.Ordinal));
    }

    [Fact]
    public async Task Windows_Uninstall_DeleteFailureReportsFailure()
    {
        var files = MakeWindowsFiles();
        var runner = new ScriptedRunner((_, arguments) => arguments[0] == "query" ? ScQuery(1) : arguments[0] == "delete" ? Fail(5, error: "delete failed") : Fail(99));
        ServerServiceException error = await Assert.ThrowsAsync<ServerServiceException>(() => MakeWindowsInstaller(runner, files).UninstallAsync(ServiceName));
        Assert.Equal(ServerServiceErrorCodes.CommandFailed, error.Code);
        Assert.Contains("sc.exe delete failed for Windows service '" + ServiceName + "'", error.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Windows_Uninstall_StillExistsAfterDeleteFailsReadback()
    {
        var files = MakeWindowsFiles();
        var runner = new ScriptedRunner((_, arguments) => arguments[0] is "query" or "delete" ? (arguments[0] == "query" ? ScQuery(1) : Ok()) : Fail(99));
        ServerServiceException error = await Assert.ThrowsAsync<ServerServiceException>(() => MakeWindowsInstaller(runner, files, maxPollAttempts: 2).UninstallAsync(ServiceName));
        Assert.Equal(ServerServiceErrorCodes.ReadbackFailed, error.Code);
        Assert.Contains("still exists after sc.exe delete", error.Message, StringComparison.Ordinal);
        Assert.Equal(4, runner.Calls.Count);
    }

    [Fact]
    public async Task Windows_Uninstall_RunningStopsDeletesAndVerifiesAbsent()
    {
        var files = MakeWindowsFiles();
        bool stopped = false;
        bool deleted = false;
        var runner = new ScriptedRunner((_, arguments) => arguments[0] switch
        {
            "query" => deleted ? ServiceAbsent() : ScQuery(stopped ? 1 : 4),
            "stop" => SetAndOk(() => stopped = true),
            "delete" => SetAndDelete(),
            _ => Fail(99),
        });
        L3CommandResult SetAndOk(Action action) { action(); return Ok(); }
        L3CommandResult SetAndDelete() { deleted = true; return Ok(); }
        ServerServiceUninstallOutcome outcome = await MakeWindowsInstaller(runner, files).UninstallAsync(ServiceName);
        Assert.Equal(ServerServiceUninstallOutcome.Uninstalled, outcome);
        Assert.Equal(
            [
                "query " + ServiceName,
                "stop " + ServiceName,
                "query " + ServiceName,
                "delete " + ServiceName,
                "query " + ServiceName,
            ],
            runner.Calls.Select(call => call.Joined).ToArray());
    }

    [Fact]
    public async Task Windows_Uninstall_StoppedSkipsStopAndDeletes()
    {
        var files = MakeWindowsFiles();
        bool deleted = false;
        var runner = new ScriptedRunner((_, arguments) => arguments[0] == "query" ? (deleted ? ServiceAbsent() : ScQuery(1)) : arguments[0] == "delete" ? SetDeleted() : Fail(99));
        L3CommandResult SetDeleted() { deleted = true; return Ok(); }
        ServerServiceUninstallOutcome outcome = await MakeWindowsInstaller(runner, files).UninstallAsync(ServiceName);
        Assert.Equal(ServerServiceUninstallOutcome.Uninstalled, outcome);
        Assert.Equal(["query " + ServiceName, "delete " + ServiceName, "query " + ServiceName], runner.Calls.Select(call => call.Joined).ToArray());
        Assert.DoesNotContain(runner.Calls, call => call.Joined.StartsWith("stop ", StringComparison.Ordinal));
    }

    [Fact]
    public async Task Windows_Uninstall_MalformedQueryOutputKeepsService()
    {
        var files = MakeWindowsFiles();
        var runner = new ScriptedRunner((_, _) => Ok("SERVICE_NAME: " + ServiceName + "\nno state here\n"));
        ServerServiceException error = await Assert.ThrowsAsync<ServerServiceException>(() => MakeWindowsInstaller(runner, files).UninstallAsync(ServiceName));
        Assert.Equal(ServerServiceErrorCodes.ReadbackFailed, error.Code);
        Assert.Contains("service was not removed", error.Message, StringComparison.Ordinal);
        Assert.Equal(["query " + ServiceName], runner.Calls.Select(call => call.Joined).ToArray());
    }

    [Fact]
    public async Task Windows_Status_PropagatesExitAndOutput()
    {
        var files = MakeWindowsFiles();
        var runner = new ScriptedRunner((_, _) => Fail(1060, "SC output\n", "SC error\n"));
        L3CommandResult result = await MakeWindowsInstaller(runner, files).StatusAsync(ServiceName);
        Assert.Equal(1060, result.ExitCode);
        Assert.Equal("SC output\n", result.StandardOutput);
        Assert.Equal("SC error\n", result.StandardError);
        Assert.Equal("query " + ServiceName, runner.Calls[0].Joined);
    }

    [Fact]
    public async Task Windows_Install_MissingScExeIsRefused()
    {
        var files = MakeWindowsFiles();
        files.RemoveFile(@"C:\Windows\System32\sc.exe");
        var runner = new ScriptedRunner((_, _) => Ok());
        ServerServiceException error = await Assert.ThrowsAsync<ServerServiceException>(() => MakeWindowsInstaller(runner, files).InstallAsync(MakeWindowsDefinition()));
        Assert.Equal(ServerServiceErrorCodes.MissingTool, error.Code);
        Assert.Empty(runner.Calls);
    }

    [Fact]
    public void CommandRunner_DefaultTimeoutIs15SecondsAndServiceCommandsUse45Seconds()
    {
        Assert.Equal(TimeSpan.FromSeconds(15), L3ProcessCommandRunner.DefaultTimeout);
        Assert.Equal(TimeSpan.FromSeconds(15), new L3ProcessCommandRunner().Timeout);
        Assert.Equal(TimeSpan.FromSeconds(45), new L3ProcessCommandRunner(TimeSpan.FromSeconds(45)).Timeout);
        Assert.Equal(45, ServerServiceCommandLine.ServiceCommandTimeoutSeconds);
    }

    [Fact]
    public async Task Installers_RefuseWrongHostPlatform()
    {
        var files = new FakeFileSystem();
        var runner = new ScriptedRunner((_, _) => Ok());
        if (!OperatingSystem.IsLinux())
        {
            var installer = new LinuxSystemdServiceInstaller(runner, files, MakeLinuxLayout(), enforceHost: true);
            ServerServiceException error = await Assert.ThrowsAsync<ServerServiceException>(() => installer.InstallAsync(MakeLinuxDefinition()));
            Assert.Equal(ServerServiceErrorCodes.UnsupportedPlatform, error.Code);
        }
        if (!OperatingSystem.IsMacOS())
        {
            var installer = new MacOsLaunchdServiceInstaller(runner, files, MakeMacLayout(), enforceHost: true);
            ServerServiceException error = await Assert.ThrowsAsync<ServerServiceException>(() => installer.InstallAsync(MakeMacDefinition()));
            Assert.Equal(ServerServiceErrorCodes.UnsupportedPlatform, error.Code);
        }
        if (!OperatingSystem.IsWindows())
        {
            var installer = new WindowsScmServiceInstaller(runner, files, MakeWindowsLayout(), enforceHost: true, isAdministrator: () => true);
            ServerServiceException error = await Assert.ThrowsAsync<ServerServiceException>(() => installer.InstallAsync(MakeWindowsDefinition()));
            Assert.Equal(ServerServiceErrorCodes.UnsupportedPlatform, error.Code);
        }
    }

    [Fact]
    public void Definition_Linux_RendersExpectedSystemdUnit()
    {
        string unit = MakeLinuxDefinition().RenderSystemdUnit();
        Assert.Contains("[Unit]\n", unit, StringComparison.Ordinal);
        Assert.Contains("Description=Tsubasa-Sharp ServerHost (" + ServiceName + ")\n", unit, StringComparison.Ordinal);
        Assert.Contains("User=root\nGroup=root\n", unit, StringComparison.Ordinal);
        Assert.Contains("WorkingDirectory=/opt/tsubasa-test/bundle\n", unit, StringComparison.Ordinal);
        Assert.Contains("ExecStart=\"/opt/tsubasa-test/bundle/server/TsubasaSharp.ServerHost\" serve --config \"/etc/tsubasa-sharp/server.json\" --allow-external-certificate-files\n", unit, StringComparison.Ordinal);
        Assert.Contains("Restart=on-failure\n", unit, StringComparison.Ordinal);
        Assert.Contains("KillSignal=SIGINT\n", unit, StringComparison.Ordinal);
        Assert.Contains("NoNewPrivileges=true\n", unit, StringComparison.Ordinal);
        Assert.Contains("WantedBy=multi-user.target\n", unit, StringComparison.Ordinal);
        Assert.DoesNotContain("@", unit, StringComparison.Ordinal);
        ServerServiceDefinition withoutExternal = MakeLinuxDefinition() with { AllowExternalCertificateFiles = false };
        Assert.DoesNotContain("--allow-external-certificate-files", withoutExternal.RenderSystemdUnit(), StringComparison.Ordinal);
    }

    [Fact]
    public void Definition_MacOs_RendersExpectedLaunchdPlist()
    {
        ServerServiceDefinition definition = MakeMacDefinition() with { GroupName = "wheel" };
        byte[] bytes = definition.RenderLaunchdPlistBytes();
        Assert.False(bytes.Length >= 3 && bytes[0] == 0xEF && bytes[1] == 0xBB && bytes[2] == 0xBF);
        string xml = Encoding.UTF8.GetString(bytes);
        Assert.EndsWith("\n", xml, StringComparison.Ordinal);
        Assert.DoesNotContain("\r", xml, StringComparison.Ordinal);
        XDocument document = XDocument.Parse(xml);
        List<string> keys = document.Descendants("key").Select(element => element.Value).ToList();
        foreach (string expectedKey in new[] { "Label", "ProgramArguments", "WorkingDirectory", "UserName", "GroupName", "RunAtLoad", "KeepAlive", "SuccessfulExit", "StandardOutPath", "StandardErrorPath" })
            Assert.Contains(expectedKey, keys);
        string[] arguments = document.Descendants("array").Single().Elements("string").Select(element => element.Value).ToArray();
        Assert.Equal([
            "/opt/tsubasa-test/bundle/server/TsubasaSharp.ServerHost",
            "serve",
            "--config",
            "/etc/tsubasa-sharp/server.json",
            "--allow-external-certificate-files",
        ], arguments);
        Assert.Contains("<string>" + ServiceName + "</string>", xml, StringComparison.Ordinal);
        Assert.Contains("<string>wheel</string>", xml, StringComparison.Ordinal);
        Assert.Contains("<string>/var/log/" + ServiceName + ".out.log</string>", xml, StringComparison.Ordinal);
        Assert.Contains("<string>/var/log/" + ServiceName + ".err.log</string>", xml, StringComparison.Ordinal);
        Assert.Single(document.Descendants("false"));
        Assert.DoesNotContain("@", xml, StringComparison.Ordinal);

        string withoutGroup = MakeMacDefinition().RenderLaunchdPlist();
        Assert.DoesNotContain("GroupName", withoutGroup, StringComparison.Ordinal);
        Assert.Contains("--allow-external-certificate-files", withoutGroup, StringComparison.Ordinal);
        Assert.DoesNotContain("--allow-external-certificate-files",
            (MakeMacDefinition() with { AllowExternalCertificateFiles = false }).RenderLaunchdPlist(), StringComparison.Ordinal);
        ServerServiceException wrongPlatform = Assert.Throws<ServerServiceException>(() => MakeLinuxDefinition().RenderLaunchdPlist());
        Assert.Equal(ServerServiceErrorCodes.InvalidArgument, wrongPlatform.Code);
    }

    [Fact]
    public void Definition_Windows_RendersCommandLineScArgumentsAndPreview()
    {
        ServerServiceDefinition definition = MakeWindowsDefinition();
        Assert.Equal(
            "\"C:\\Program Files\\TsubasaSharp Test\\server\\TsubasaSharp.ServerHost.exe\" --windows-service " + ServiceName +
            " --windows-service-log \"C:\\ProgramData\\TsubasaSharp\\logs\\server-service.log\" serve --config \"C:\\ProgramData\\TsubasaSharp\\server.json\" --allow-external-certificate-files",
            definition.RenderWindowsServiceCommandLine());
        Assert.Equal(
            [
                "create",
                ServiceName,
                "binPath=",
                definition.RenderWindowsServiceCommandLine(),
                "start=",
                "auto",
                "DisplayName=",
                "Tsubasa-Sharp ServerHost (" + ServiceName + ")",
            ],
            definition.BuildScCreateArguments().ToArray());
        Assert.Equal(
            ["failure", ServiceName, "reset=", "86400", "actions=", "restart/5000/restart/10000/restart/30000"],
            definition.BuildScFailureArguments().ToArray());
        string startPreview = definition.RenderWindowsInstallPreview(startService: true);
        Assert.Contains("Windows service command line: \"C:\\Program Files\\TsubasaSharp Test\\server\\TsubasaSharp.ServerHost.exe\" --windows-service " + ServiceName, startPreview, StringComparison.Ordinal);
        Assert.Contains("sc.exe \"failure\" \"" + ServiceName + "\" \"reset=\" \"86400\" \"actions=\" \"restart/5000/restart/10000/restart/30000\"\n", startPreview, StringComparison.Ordinal);
        Assert.Contains("sc.exe \"start\" \"" + ServiceName + "\"\n", startPreview, StringComparison.Ordinal);
        string noStartPreview = definition.RenderWindowsInstallPreview(startService: false);
        Assert.Contains("# --no-start: the installed service will not be started.\n", noStartPreview, StringComparison.Ordinal);
        Assert.DoesNotContain("sc.exe \"start\"", noStartPreview, StringComparison.Ordinal);
        string withoutExternal = (definition with { AllowExternalCertificateFiles = false }).RenderWindowsServiceCommandLine();
        Assert.DoesNotContain("--allow-external-certificate-files", withoutExternal, StringComparison.Ordinal);
        Assert.Equal("\"C:\\Program Files\\Tsubasa-Sharp\\\\\"", ServerServiceDefinition.QuoteWindowsArgument("C:\\Program Files\\Tsubasa-Sharp\\"));
        Assert.Equal("\"a\\\"b\"", ServerServiceDefinition.QuoteWindowsArgument("a\"b"));
    }

    [Fact]
    public void Definition_Validation_RejectsInvalidNamesPathsAndAccounts()
    {
        Assert.Equal(ServerServiceErrorCodes.InvalidArgument, Assert.Throws<ServerServiceException>(() => (MakeLinuxDefinition() with { ServiceName = "bad name" }).Validate()).Code);
        Assert.Equal(ServerServiceErrorCodes.InvalidArgument, Assert.Throws<ServerServiceException>(() => (MakeLinuxDefinition() with { ConfigPath = "relative/server.json" }).Validate()).Code);
        Assert.Equal(ServerServiceErrorCodes.InvalidArgument, Assert.Throws<ServerServiceException>(() => (MakeLinuxDefinition() with { ConfigPath = "/etc/tsubasa-sharp/a%20b.json" }).Validate()).Code);
        Assert.Equal(ServerServiceErrorCodes.InvalidArgument, Assert.Throws<ServerServiceException>(() => (MakeLinuxDefinition() with { UserName = "-root" }).Validate()).Code);
        Assert.Equal(ServerServiceErrorCodes.InvalidArgument, Assert.Throws<ServerServiceException>(() => (MakeWindowsDefinition() with { UserName = "root" }).Validate()).Code);
        Assert.Equal(ServerServiceErrorCodes.InvalidArgument, Assert.Throws<ServerServiceException>(() => (MakeWindowsDefinition() with { WindowsLogPath = "relative/service.log" }).Validate()).Code);
        Assert.Equal(ServerServiceErrorCodes.InvalidArgument, Assert.Throws<ServerServiceException>(() => MakeWindowsDefinition().RenderSystemdUnit()).Code);
    }

    [Fact]
    public async Task CommandLine_HelpAndUsageErrors()
    {
        static async Task<(int Code, string Output, string Error)> RunAsync(params string[] args)
        {
            using var output = new StringWriter();
            using var error = new StringWriter();
            int code = await ServerServiceCommandLine.RunAsync(args, output, error);
            return (code, output.ToString(), error.ToString());
        }
        var help = await RunAsync("service", "--help");
        Assert.Equal(0, help.Code);
        Assert.Contains("service install", help.Output, StringComparison.Ordinal);
        Assert.Contains("--dry-run", help.Output, StringComparison.Ordinal);
        Assert.Contains("fails closed", help.Output, StringComparison.Ordinal);
        Assert.Equal(string.Empty, help.Error);
        var missing = await RunAsync("service");
        Assert.Equal(2, missing.Code);
        Assert.Contains("error: a service command is required.", missing.Error, StringComparison.Ordinal);
        var unknown = await RunAsync("service", "bogus");
        Assert.Equal(2, unknown.Code);
        Assert.Contains("error: unknown service command.", unknown.Error, StringComparison.Ordinal);
        var noConfig = await RunAsync("service", "install");
        Assert.Equal(2, noConfig.Code);
        Assert.Contains("error: service install requires --config <file>.", noConfig.Error, StringComparison.Ordinal);
        var dryRunUninstall = await RunAsync("service", "uninstall", "--dry-run");
        Assert.Equal(2, dryRunUninstall.Code);
        Assert.Contains("error: --dry-run is valid only with install.", dryRunUninstall.Error, StringComparison.Ordinal);
        var missingValue = await RunAsync("service", "install", "--config");
        Assert.Equal(2, missingValue.Code);
        Assert.Contains("error: --config requires a non-empty file path.", missingValue.Error, StringComparison.Ordinal);
        var duplicate = await RunAsync("service", "install", "--config", "a", "--config", "b");
        Assert.Equal(2, duplicate.Code);
        Assert.Contains("error: --config may be specified only once.", duplicate.Error, StringComparison.Ordinal);
        var unknownOption = await RunAsync("service", "install", "--config", "a", "--shell");
        Assert.Equal(2, unknownOption.Code);
        Assert.Contains("error: unknown service option: --shell", unknownOption.Error, StringComparison.Ordinal);
        var relativeConfig = await RunAsync("service", "install", "--config", "relative/server.json", "--dry-run");
        Assert.Equal(1, relativeConfig.Code);
        Assert.Contains("error: " + ServerServiceErrorCodes.InvalidArgument + ":", relativeConfig.Error, StringComparison.Ordinal);
        Assert.Equal(string.Empty, relativeConfig.Output);
    }

    [Fact]
    public async Task CommandLine_InstallDryRun_RendersCurrentPlatformWithoutTouchingHost()
    {
        if (!OperatingSystem.IsLinux() && !OperatingSystem.IsMacOS() && !OperatingSystem.IsWindows()) return;
        string directory = Path.Combine(Path.GetTempPath(), "tsubasa-service-dryrun-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(directory);
        string config = Path.Combine(directory, "server.json");
        await File.WriteAllTextAsync(config, "{}");
        try
        {
            string[] args;
            if (OperatingSystem.IsWindows())
                args = ["service", "install", "--config", config, "--log", Path.Combine(directory, "logs", "service.log"), "--dry-run", "--no-start"];
            else if (OperatingSystem.IsLinux())
                args = ["service", "install", "--config", config, "--name", ServiceName, "--user", "svc", "--group", "svcgrp", "--dry-run"];
            else
                args = ["service", "install", "--config", config, "--name", ServiceName, "--user", "svc", "--dry-run"];
            using var output = new StringWriter();
            using var error = new StringWriter();
            int code = await ServerServiceCommandLine.RunAsync(args, output, error);
            Assert.Equal(0, code);
            Assert.Equal(string.Empty, error.ToString());
            string text = output.ToString();
            Assert.Contains(config, text, StringComparison.Ordinal);
            if (OperatingSystem.IsWindows())
            {
                Assert.Contains("Windows service command line:", text, StringComparison.Ordinal);
                Assert.Contains("--windows-service " + ServerServiceNames.DefaultServiceName, text, StringComparison.Ordinal);
                Assert.Contains("--windows-service-log", text, StringComparison.Ordinal);
                Assert.Contains("sc.exe \"create\"", text, StringComparison.Ordinal);
                Assert.Contains("# --no-start", text, StringComparison.Ordinal);
                Assert.DoesNotContain("sc.exe \"start\"", text, StringComparison.Ordinal);
            }
            else if (OperatingSystem.IsLinux())
            {
                Assert.Contains("[Service]\n", text, StringComparison.Ordinal);
                Assert.Contains("User=svc\nGroup=svcgrp\n", text, StringComparison.Ordinal);
                Assert.Contains("serve --config \"" + config + "\"", text, StringComparison.Ordinal);
                Assert.DoesNotContain("sc.exe", text, StringComparison.Ordinal);
            }
            else
            {
                Assert.Contains("<key>Label</key>", text, StringComparison.Ordinal);
                Assert.Contains("<string>" + ServiceName + "</string>", text, StringComparison.Ordinal);
                Assert.Contains("<key>UserName</key>", text, StringComparison.Ordinal);
                Assert.DoesNotContain("GroupName", text, StringComparison.Ordinal);
                Assert.Contains("--allow-external-certificate-files", text, StringComparison.Ordinal);
            }
        }
        finally
        {
            Directory.Delete(directory, recursive: true);
        }
    }
}
