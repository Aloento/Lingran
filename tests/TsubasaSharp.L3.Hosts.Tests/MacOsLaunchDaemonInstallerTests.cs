using System.Text;
using System.Text.Json;
using TsubasaSharp.L3.Hosts;

namespace TsubasaSharp.L3.Hosts.Tests;

public sealed class MacOsLaunchDaemonInstallerTests
{
    private const string Label = "com.tsubasasharp.l3gate.test";
    private const string Program = "/opt/tsubasa/TsubasaSharp.ServerHost";

    private static L3MacOsLaunchDaemonLayout Layout => new() { Label = Label };

    private static L3MacOsLaunchDaemonDefinition Definition(string variant = "v1") => new()
    {
        ProgramArguments = [Program, "serve", "--config", "/Library/Application Support/TsubasaSharp/server-" + variant + ".json"],
        WorkingDirectory = "/Library/Application Support/TsubasaSharp",
        Layout = Layout,
    };

    private sealed class FakeFileSystem : IL3MacOsLaunchDaemonFileSystem
    {
        private readonly Dictionary<string, byte[]> _files = new(StringComparer.Ordinal);
        private readonly HashSet<string> _directories = new(StringComparer.Ordinal) { "/" };
        private readonly HashSet<string> _executables = new(StringComparer.Ordinal);
        public Dictionary<string, UnixFileMode> Modes { get; } = new(StringComparer.Ordinal);
        public List<string> Writes { get; } = [];

        public void AddTools()
        {
            AddFile("/bin/launchctl", [], Mode755, executable: true);
            AddFile("/usr/bin/plutil", [], Mode755, executable: true);
            AddFile("/usr/sbin/chown", [], Mode755, executable: true);
        }

        public void AddProgram() => AddFile(Program, [], Mode755, executable: true);

        public void AddFile(string path, ReadOnlySpan<byte> content, UnixFileMode mode, bool executable = false)
        {
            _files[path] = content.ToArray();
            Modes[path] = mode;
            if (executable) _executables.Add(path); else _executables.Remove(path);
        }

        public void Overwrite(string path, ReadOnlySpan<byte> content)
        {
            Assert.True(_files.ContainsKey(path), "Overwrite target did not exist: " + path);
            _files[path] = content.ToArray();
        }

        public void DeleteForTest(string path)
        {
            _files.Remove(path);
            Modes.Remove(path);
        }

        public string ReadTextForTest(string path) => Encoding.UTF8.GetString(_files[path]);
        public bool ContainsForTest(string path) => _files.ContainsKey(path);
        public bool DirectoryForTest(string path) => _directories.Contains(path);

        public bool FileExists(string path) => _files.ContainsKey(path);
        public bool DirectoryExists(string path) => _directories.Contains(path);
        public bool IsExecutableFile(string path) => _executables.Contains(path);
        public byte[] ReadAllBytes(string path) => _files.TryGetValue(path, out byte[]? bytes)
            ? bytes.ToArray() : throw new FileNotFoundException("Missing fake file", path);

        public void WriteAtomic(string path, ReadOnlyMemory<byte> content, UnixFileMode mode)
        {
            if (_files.ContainsKey(path)) throw new IOException("Fake target already exists: " + path);
            string parent = Parent(path);
            if (!_directories.Contains(parent)) throw new IOException("Fake parent directory is missing: " + parent);
            _files[path] = content.ToArray();
            Modes[path] = mode;
            Writes.Add(path);
        }

        public void DeleteFile(string path)
        {
            _files.Remove(path);
            Modes.Remove(path);
        }

        public void EnsureDirectory(string path, UnixFileMode mode)
        {
            _directories.Add(path);
            Modes[path] = mode;
        }

        private static string Parent(string path)
        {
            int slash = path.LastIndexOf('/');
            return slash <= 0 ? "/" : path[..slash];
        }

        private static UnixFileMode Mode755 => UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute
            | UnixFileMode.GroupRead | UnixFileMode.GroupExecute | UnixFileMode.OtherRead | UnixFileMode.OtherExecute;
    }

    private sealed class FakeRunner : IL3CommandRunner
    {
        public bool Loaded { get; set; }
        public List<string> Calls { get; } = [];
        public HashSet<string> FailActions { get; } = new(StringComparer.OrdinalIgnoreCase);
        public int FailNextPrints { get; set; }
        public Action? BeforeBootstrap { get; set; }

        public async ValueTask<L3CommandResult> RunAsync(
            string executable, IReadOnlyList<string> arguments, CancellationToken cancellationToken = default)
        {
            cancellationToken.ThrowIfCancellationRequested();
            await Task.CompletedTask;
            Calls.Add(executable + " " + string.Join(' ', arguments));
            string action = executable.EndsWith("/launchctl", StringComparison.Ordinal) ? arguments[0]
                : executable.EndsWith("/plutil", StringComparison.Ordinal) ? "plutil"
                : executable.EndsWith("/chown", StringComparison.Ordinal) ? "chown" : "unknown";
            if (FailActions.Contains(action)) return Result(1, string.Empty, "injected " + action + " failure");
            switch (action)
            {
                case "plutil":
                case "chown":
                    return Result(0, string.Empty, string.Empty);
                case "print":
                    if (FailNextPrints > 0)
                    {
                        FailNextPrints--;
                        return Result(113, string.Empty, "injected print verification failure");
                    }
                    return Loaded ? Result(0, "system/" + Label, string.Empty)
                        : Result(113, string.Empty, "Could not find service \"" + Label + "\" in domain for system");
                case "bootstrap":
                    BeforeBootstrap?.Invoke();
                    if (Loaded) return Result(5, string.Empty, "Service is already loaded");
                    Loaded = true;
                    return Result(0, string.Empty, string.Empty);
                case "bootout":
                    if (!Loaded) return Result(3, string.Empty, "No such process");
                    Loaded = false;
                    return Result(0, string.Empty, string.Empty);
                default:
                    return Result(1, string.Empty, "unexpected command");
            }
        }

        private static L3CommandResult Result(int exitCode, string output, string error)
            => new(exitCode, output, error);
    }

    private static (FakeFileSystem Files, FakeRunner Runner, L3MacOsLaunchDaemonInstaller Installer) Create()
    {
        var files = new FakeFileSystem();
        files.AddTools();
        files.AddProgram();
        var runner = new FakeRunner();
        return (files, runner, new L3MacOsLaunchDaemonInstaller(runner, files, enforceHost: false));
    }

    [Fact]
    public async Task Install_creates_owned_pair_with_modes_and_tools_and_uninstall_removes_only_owned_files()
    {
        (FakeFileSystem files, FakeRunner runner, L3MacOsLaunchDaemonInstaller installer) = Create();
        L3MacOsLaunchDaemonLayout layout = Layout;
        var definition = Definition();
        byte[] expectedPlist = definition.RenderPlistBytes();

        Assert.Equal(L3MacOsLaunchDaemonInstallOutcome.Installed, await installer.InstallAsync(definition));

        Assert.True(files.FileExists(layout.PlistPath));
        Assert.True(files.FileExists(layout.OwnershipPath));
        Assert.Equal(expectedPlist, files.ReadAllBytes(layout.PlistPath));
        Assert.Equal(UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.GroupRead | UnixFileMode.OtherRead, files.Modes[layout.PlistPath]);
        Assert.Equal(UnixFileMode.UserRead | UnixFileMode.UserWrite, files.Modes[layout.OwnershipPath]);
        Assert.Equal(UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute, files.Modes[layout.OwnershipDirectory]);
        Assert.Equal(UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute, files.Modes[layout.LogDirectory]);
        Assert.True(files.DirectoryForTest(layout.LaunchDaemonDirectory));
        Assert.Equal([layout.OwnershipPath, layout.PlistPath], files.Writes);
        Assert.Contains("/usr/sbin/chown root:wheel " + layout.PlistPath, runner.Calls);
        Assert.Contains("/usr/bin/plutil -lint " + layout.PlistPath, runner.Calls);
        Assert.Contains("/bin/launchctl bootstrap system " + layout.PlistPath, runner.Calls);
        Assert.True(runner.Loaded);

        using (JsonDocument record = JsonDocument.Parse(files.ReadAllBytes(layout.OwnershipPath)))
        {
            Assert.Equal(1, record.RootElement.GetProperty("schemaVersion").GetInt32());
            Assert.Equal(Label, record.RootElement.GetProperty("label").GetString());
            Assert.Equal(L3MacOsLaunchDaemonDefinition.Sha256Hex(expectedPlist), record.RootElement.GetProperty("plistSha256").GetString());
            Assert.Equal(3, record.RootElement.EnumerateObject().Count());
        }

        L3MacOsLaunchDaemonStatus status = await installer.GetStatusAsync(layout);
        Assert.Equal(L3MacOsLaunchDaemonOwnership.Owned, status.Ownership);
        Assert.True(status.Loaded);
        Assert.True(status.PlistExists);
        Assert.True(status.OwnershipRecordExists);
        Assert.Equal(L3MacOsLaunchDaemonDefinition.Sha256Hex(expectedPlist), status.ObservedPlistSha256);
        Assert.Equal(status.ObservedPlistSha256, status.RecordedPlistSha256);

        int bootstrapCount = runner.Calls.Count(static call => call.Contains(" bootstrap ", StringComparison.Ordinal));
        Assert.Equal(L3MacOsLaunchDaemonInstallOutcome.AlreadyInstalled, await installer.InstallAsync(definition));
        Assert.Equal(bootstrapCount, runner.Calls.Count(static call => call.Contains(" bootstrap ", StringComparison.Ordinal)));

        Assert.Equal(L3MacOsLaunchDaemonUninstallOutcome.Uninstalled, await installer.UninstallAsync(layout));
        Assert.False(files.FileExists(layout.PlistPath));
        Assert.False(files.FileExists(layout.OwnershipPath));
        Assert.False(runner.Loaded);
        Assert.Equal(L3MacOsLaunchDaemonUninstallOutcome.NotInstalled, await installer.UninstallAsync(layout));
        L3MacOsLaunchDaemonStatus absent = await installer.GetStatusAsync(layout);
        Assert.Equal(L3MacOsLaunchDaemonOwnership.Absent, absent.Ownership);
        Assert.False(absent.Loaded);
    }

    [Fact]
    public async Task Install_refuses_foreign_plist_without_any_system_command_or_mutation()
    {
        (FakeFileSystem files, FakeRunner runner, L3MacOsLaunchDaemonInstaller installer) = Create();
        L3MacOsLaunchDaemonLayout layout = Layout;
        files.AddFile(layout.PlistPath, Encoding.UTF8.GetBytes("foreign"),
            UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.GroupRead | UnixFileMode.OtherRead);

        L3MacOsLaunchDaemonException error = await Assert.ThrowsAsync<L3MacOsLaunchDaemonException>(() => installer.InstallAsync(Definition()));
        Assert.Equal(L3MacOsLaunchDaemonErrorCodes.Unmanaged, error.Code);
        Assert.Equal("foreign", files.ReadTextForTest(layout.PlistPath));
        Assert.False(files.FileExists(layout.OwnershipPath));
        Assert.Empty(runner.Calls);
        Assert.False(runner.Loaded);
        L3MacOsLaunchDaemonException uninstall = await Assert.ThrowsAsync<L3MacOsLaunchDaemonException>(() => installer.UninstallAsync(layout));
        Assert.Equal(L3MacOsLaunchDaemonErrorCodes.Unmanaged, uninstall.Code);
        Assert.Equal("foreign", files.ReadTextForTest(layout.PlistPath));
        Assert.Empty(runner.Calls);
    }

    [Fact]
    public async Task Modified_plist_or_corrupt_record_fails_closed_for_status_install_and_uninstall()
    {
        (FakeFileSystem files, FakeRunner runner, L3MacOsLaunchDaemonInstaller installer) = Create();
        L3MacOsLaunchDaemonLayout layout = Layout;
        Assert.Equal(L3MacOsLaunchDaemonInstallOutcome.Installed, await installer.InstallAsync(Definition()));
        files.Overwrite(layout.PlistPath, Encoding.UTF8.GetBytes("tampered"));

        L3MacOsLaunchDaemonStatus modified = await installer.GetStatusAsync(layout);
        Assert.Equal(L3MacOsLaunchDaemonOwnership.Modified, modified.Ownership);
        Assert.True(modified.Loaded);
        L3MacOsLaunchDaemonException install = await Assert.ThrowsAsync<L3MacOsLaunchDaemonException>(() => installer.InstallAsync(Definition()));
        Assert.Equal(L3MacOsLaunchDaemonErrorCodes.Modified, install.Code);
        L3MacOsLaunchDaemonException uninstall = await Assert.ThrowsAsync<L3MacOsLaunchDaemonException>(() => installer.UninstallAsync(layout));
        Assert.Equal(L3MacOsLaunchDaemonErrorCodes.Modified, uninstall.Code);
        Assert.True(files.FileExists(layout.PlistPath));
        Assert.True(runner.Loaded);
        Assert.DoesNotContain(runner.Calls, static call => call.Contains(" bootout ", StringComparison.Ordinal));

        files.Overwrite(layout.OwnershipPath, Encoding.UTF8.GetBytes("{not-json"));
        L3MacOsLaunchDaemonStatus unmanaged = await installer.GetStatusAsync(layout);
        Assert.Equal(L3MacOsLaunchDaemonOwnership.Unmanaged, unmanaged.Ownership);
        L3MacOsLaunchDaemonException corruptUninstall = await Assert.ThrowsAsync<L3MacOsLaunchDaemonException>(() => installer.UninstallAsync(layout));
        Assert.Equal(L3MacOsLaunchDaemonErrorCodes.Unmanaged, corruptUninstall.Code);
        Assert.True(files.FileExists(layout.PlistPath));
        Assert.True(runner.Loaded);
    }

    [Fact]
    public async Task Changed_definition_is_refused_until_explicit_uninstall()
    {
        (FakeFileSystem files, FakeRunner runner, L3MacOsLaunchDaemonInstaller installer) = Create();
        L3MacOsLaunchDaemonLayout layout = Layout;
        var first = Definition("v1");
        var second = Definition("v2");
        Assert.Equal(L3MacOsLaunchDaemonInstallOutcome.Installed, await installer.InstallAsync(first));
        byte[] original = files.ReadAllBytes(layout.PlistPath);

        L3MacOsLaunchDaemonException changed = await Assert.ThrowsAsync<L3MacOsLaunchDaemonException>(() => installer.InstallAsync(second));
        Assert.Equal(L3MacOsLaunchDaemonErrorCodes.DefinitionChanged, changed.Code);
        Assert.Equal(original, files.ReadAllBytes(layout.PlistPath));
        Assert.True(runner.Loaded);
        Assert.DoesNotContain(runner.Calls, static call => call.Contains(" bootout ", StringComparison.Ordinal));

        Assert.Equal(L3MacOsLaunchDaemonUninstallOutcome.Uninstalled, await installer.UninstallAsync(layout));
        Assert.Equal(L3MacOsLaunchDaemonInstallOutcome.Installed, await installer.InstallAsync(second));
        Assert.Equal(second.RenderPlistBytes(), files.ReadAllBytes(layout.PlistPath));
    }

    [Fact]
    public async Task Plutil_failure_or_bootstrap_failure_removes_owned_pair_and_leaves_nothing_loaded()
    {
        (FakeFileSystem files, FakeRunner runner, L3MacOsLaunchDaemonInstaller installer) = Create();
        L3MacOsLaunchDaemonLayout layout = Layout;
        runner.FailActions.Add("plutil");
        L3MacOsLaunchDaemonException plutil = await Assert.ThrowsAsync<L3MacOsLaunchDaemonException>(() => installer.InstallAsync(Definition()));
        Assert.Equal(L3MacOsLaunchDaemonErrorCodes.CommandFailed, plutil.Code);
        Assert.False(files.FileExists(layout.PlistPath));
        Assert.False(files.FileExists(layout.OwnershipPath));
        Assert.False(runner.Loaded);

        runner.FailActions.Clear();
        runner.FailActions.Add("bootstrap");
        L3MacOsLaunchDaemonException bootstrap = await Assert.ThrowsAsync<L3MacOsLaunchDaemonException>(() => installer.InstallAsync(Definition()));
        Assert.Equal(L3MacOsLaunchDaemonErrorCodes.CommandFailed, bootstrap.Code);
        Assert.False(files.FileExists(layout.PlistPath));
        Assert.False(files.FileExists(layout.OwnershipPath));
        Assert.False(runner.Loaded);
    }

    [Fact]
    public async Task Post_bootstrap_verification_failure_bootouts_and_cleans_up_new_install()
    {
        (FakeFileSystem files, FakeRunner runner, L3MacOsLaunchDaemonInstaller installer) = Create();
        L3MacOsLaunchDaemonLayout layout = Layout;
        runner.BeforeBootstrap = () => runner.FailNextPrints = 1;
        L3MacOsLaunchDaemonException error = await Assert.ThrowsAsync<L3MacOsLaunchDaemonException>(() => installer.InstallAsync(Definition()));
        Assert.Equal(L3MacOsLaunchDaemonErrorCodes.CommandFailed, error.Code);
        Assert.False(files.FileExists(layout.PlistPath));
        Assert.False(files.FileExists(layout.OwnershipPath));
        Assert.False(runner.Loaded);
        Assert.Contains("/bin/launchctl bootout system/" + Label, runner.Calls);
    }

    [Fact]
    public async Task Failed_rollback_retains_ownership_pair_for_retry_and_unloads_after_retry()
    {
        (FakeFileSystem files, FakeRunner runner, L3MacOsLaunchDaemonInstaller installer) = Create();
        L3MacOsLaunchDaemonLayout layout = Layout;
        runner.BeforeBootstrap = () => runner.FailNextPrints = 1;
        runner.FailActions.Add("bootout");
        L3MacOsLaunchDaemonException error = await Assert.ThrowsAsync<L3MacOsLaunchDaemonException>(() => installer.InstallAsync(Definition()));
        Assert.Equal(L3MacOsLaunchDaemonErrorCodes.RollbackFailed, error.Code);
        Assert.True(files.FileExists(layout.PlistPath));
        Assert.True(files.FileExists(layout.OwnershipPath));
        Assert.True(runner.Loaded);
        Assert.IsType<AggregateException>(error.InnerException);

        runner.FailActions.Clear();
        Assert.Equal(L3MacOsLaunchDaemonUninstallOutcome.Uninstalled, await installer.UninstallAsync(layout));
        Assert.False(files.FileExists(layout.PlistPath));
        Assert.False(files.FileExists(layout.OwnershipPath));
        Assert.False(runner.Loaded);
    }

    [Fact]
    public async Task Owned_unloaded_service_is_repaired_and_bootout_failure_keeps_files_and_load_state()
    {
        (FakeFileSystem files, FakeRunner runner, L3MacOsLaunchDaemonInstaller installer) = Create();
        L3MacOsLaunchDaemonLayout layout = Layout;
        Assert.Equal(L3MacOsLaunchDaemonInstallOutcome.Installed, await installer.InstallAsync(Definition()));
        runner.Loaded = false;
        Assert.Equal(L3MacOsLaunchDaemonInstallOutcome.RepairedLoad, await installer.InstallAsync(Definition()));
        Assert.True(runner.Loaded);

        runner.FailActions.Add("bootout");
        L3MacOsLaunchDaemonException bootout = await Assert.ThrowsAsync<L3MacOsLaunchDaemonException>(() => installer.UninstallAsync(layout));
        Assert.Equal(L3MacOsLaunchDaemonErrorCodes.CommandFailed, bootout.Code);
        Assert.True(files.FileExists(layout.PlistPath));
        Assert.True(files.FileExists(layout.OwnershipPath));
        Assert.True(runner.Loaded);
        runner.FailActions.Clear();
        Assert.Equal(L3MacOsLaunchDaemonUninstallOutcome.Uninstalled, await installer.UninstallAsync(layout));
    }

    [Fact]
    public async Task Owned_missing_plist_record_blocks_install_while_loaded_and_is_removed_by_uninstall_when_unloaded()
    {
        (FakeFileSystem files, FakeRunner runner, L3MacOsLaunchDaemonInstaller installer) = Create();
        L3MacOsLaunchDaemonLayout layout = Layout;
        Assert.Equal(L3MacOsLaunchDaemonInstallOutcome.Installed, await installer.InstallAsync(Definition()));
        files.DeleteForTest(layout.PlistPath);
        L3MacOsLaunchDaemonStatus orphan = await installer.GetStatusAsync(layout);
        Assert.Equal(L3MacOsLaunchDaemonOwnership.OwnedPlistMissing, orphan.Ownership);
        L3MacOsLaunchDaemonException loadedOrphan = await Assert.ThrowsAsync<L3MacOsLaunchDaemonException>(() => installer.InstallAsync(Definition()));
        Assert.Equal(L3MacOsLaunchDaemonErrorCodes.Unmanaged, loadedOrphan.Code);
        Assert.True(files.FileExists(layout.OwnershipPath));

        runner.Loaded = false;
        Assert.Equal(L3MacOsLaunchDaemonInstallOutcome.Installed, await installer.InstallAsync(Definition()));
        Assert.True(files.FileExists(layout.PlistPath));
        Assert.True(files.FileExists(layout.OwnershipPath));
    }

    [Fact]
    public async Task Missing_executable_is_rejected_before_any_write_or_command()
    {
        var files = new FakeFileSystem();
        files.AddTools();
        var runner = new FakeRunner();
        var installer = new L3MacOsLaunchDaemonInstaller(runner, files, enforceHost: false);
        L3MacOsLaunchDaemonException error = await Assert.ThrowsAsync<L3MacOsLaunchDaemonException>(() => installer.InstallAsync(Definition()));
        Assert.Equal(L3MacOsLaunchDaemonErrorCodes.MissingProgram, error.Code);
        Assert.Empty(files.Writes);
        Assert.Empty(runner.Calls);
    }

    [Fact]
    public async Task Absent_label_with_an_already_loaded_job_refuses_fresh_install_without_writes_or_commands()
    {
        (FakeFileSystem files, FakeRunner runner, L3MacOsLaunchDaemonInstaller installer) = Create();
        L3MacOsLaunchDaemonLayout layout = Layout;
        runner.Loaded = true;

        L3MacOsLaunchDaemonException error = await Assert.ThrowsAsync<L3MacOsLaunchDaemonException>(() => installer.InstallAsync(Definition()));

        Assert.Equal(L3MacOsLaunchDaemonErrorCodes.Unmanaged, error.Code);
        Assert.True(runner.Loaded);
        Assert.Empty(files.Writes);
        Assert.False(files.FileExists(layout.PlistPath));
        Assert.False(files.FileExists(layout.OwnershipPath));
        Assert.False(files.DirectoryForTest(layout.LaunchDaemonDirectory));
        Assert.False(files.DirectoryForTest(layout.OwnershipDirectory));
        Assert.False(files.DirectoryForTest(layout.LogDirectory));
        Assert.Equal(["/bin/launchctl print system/" + Label], runner.Calls);
    }

    [Fact]
    public async Task Failed_fresh_bootstrap_never_bootouts_a_job_that_became_loaded_and_removes_only_own_pair()
    {
        (FakeFileSystem files, FakeRunner runner, L3MacOsLaunchDaemonInstaller installer) = Create();
        L3MacOsLaunchDaemonLayout layout = Layout;
        runner.BeforeBootstrap = () => runner.Loaded = true;

        L3MacOsLaunchDaemonException error = await Assert.ThrowsAsync<L3MacOsLaunchDaemonException>(() => installer.InstallAsync(Definition()));

        Assert.Equal(L3MacOsLaunchDaemonErrorCodes.CommandFailed, error.Code);
        Assert.True(runner.Loaded);
        Assert.False(files.FileExists(layout.PlistPath));
        Assert.False(files.FileExists(layout.OwnershipPath));
        Assert.Contains("/bin/launchctl bootstrap system " + layout.PlistPath, runner.Calls);
        Assert.DoesNotContain(runner.Calls, static call => call.Contains(" bootout ", StringComparison.Ordinal));
    }
}
