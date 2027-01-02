using System.Text;
using System.Text.Json;
using Lingran.Config;

namespace Lingran.SystemDns.Host.Tests;

internal sealed class RecordingProcessExecutor : ISystemDnsProcessExecutor
{
    public List<SystemDnsCommand> Commands { get; } = [];
    public Func<SystemDnsCommand, SystemDnsProcessResult>? Handler { get; set; }
    public int Calls { get; private set; }

    public ValueTask<SystemDnsProcessResult> ExecuteAsync(SystemDnsCommand command, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        Calls++;
        Commands.Add(command);
        return ValueTask.FromResult(Handler?.Invoke(command) ?? new SystemDnsProcessResult(0, "", ""));
    }

    public string[] Rendered() => Commands.Select(command => command.FileName + " " + string.Join(" ", command.Arguments)).ToArray();
}

internal sealed class FakeWindowsStore : IWindowsDnsStaticStore
{
    public string? Ipv4 { get; set; }
    public string? Ipv6 { get; set; }
    public string? ReadStaticNameServers(string interfaceGuid, bool ipv6) => ipv6 ? Ipv6 : Ipv4;
}

internal sealed class FakeNetworkSetup
{
    public List<string> Servers { get; set; } = [];
    public string Services { get; set; } = "An asterisk (*) denotes that a network service is disabled.\nWi-Fi\n*Thunderbolt Bridge\nUSB LAN\n";
    public bool FailSet { get; set; }
    public string GetHostOutput { get; set; } = "";

    public SystemDnsProcessResult Execute(SystemDnsCommand command)
    {
        if (!string.Equals(command.FileName, "networksetup", StringComparison.Ordinal))
            return new SystemDnsProcessResult(1, "", "unexpected executable");
        switch (command.Arguments[0])
        {
            case "-listallnetworkservices":
                return new SystemDnsProcessResult(0, Services, "");
            case "-getdnsservers":
                if (Servers.Count == 0)
                    return new SystemDnsProcessResult(0, "There aren't any DNS Servers set on " + command.Arguments[1] + ".\n", "");
                return new SystemDnsProcessResult(0, string.Join("\n", Servers) + "\n", "");
            case "-setdnsservers":
                if (FailSet)
                    return new SystemDnsProcessResult(1, "", "You must be root to run this script.\n");
                string[] requested = command.Arguments.Skip(2).ToArray();
                Servers = requested.Length == 1 && requested[0] == "Empty" ? [] : [.. requested];
                return new SystemDnsProcessResult(0, "", "");
            default:
                return new SystemDnsProcessResult(1, "", "unexpected networksetup verb");
        }
    }
}

internal sealed class FakeDnsFileSystem : ISystemDnsFileSystem
{
    public SystemDnsFileSnapshot Snapshot { get; set; } = new(false, false, null, null);
    public bool ThrowUnauthorizedOnWrite { get; set; }
    public bool ThrowIoAfterApplyingOnce { get; set; }
    public int WriteFileCalls { get; private set; }
    public int WriteLinkCalls { get; private set; }
    public int DeleteCalls { get; private set; }

    public ValueTask<SystemDnsFileSnapshot> ReadAsync(string path, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        if (Snapshot.Exists && Snapshot.Content is not null)
            return ValueTask.FromResult(Snapshot with { Content = Snapshot.Content.ToArray() });
        return ValueTask.FromResult(Snapshot);
    }

    public ValueTask WriteFileAtomicAsync(string path, ReadOnlyMemory<byte> content, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        WriteFileCalls++;
        if (ThrowUnauthorizedOnWrite)
            throw new UnauthorizedAccessException("Synthetic permission failure.");
        Snapshot = new SystemDnsFileSnapshot(true, false, null, content.ToArray());
        if (ThrowIoAfterApplyingOnce)
        {
            ThrowIoAfterApplyingOnce = false;
            throw new IOException("Synthetic write failure after applying.");
        }
        return ValueTask.CompletedTask;
    }

    public ValueTask WriteSymbolicLinkAtomicAsync(string path, string target, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        WriteLinkCalls++;
        Snapshot = new SystemDnsFileSnapshot(true, true, target, null);
        return ValueTask.CompletedTask;
    }

    public ValueTask DeleteAsync(string path, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        DeleteCalls++;
        Snapshot = new SystemDnsFileSnapshot(false, false, null, null);
        return ValueTask.CompletedTask;
    }
}

public sealed class PlatformBackendTests
{
    private const string TestGuid = "11111111-2222-3333-4444-555555555555";

    private static Func<SystemDnsCommand, SystemDnsProcessResult> WindowsHandler(
        FakeWindowsStore store, string interfaceName, RefBool failIpv6Desired) => command =>
    {
        if (command.FileName == "powershell.exe")
            return new SystemDnsProcessResult(0, JsonSerializer.Serialize(new { Name = interfaceName, Guid = TestGuid }), "");
        if (command.FileName != "netsh")
            return new SystemDnsProcessResult(1, "", "unexpected executable");
        string family = command.Arguments[1];
        string verb = command.Arguments[2];
        bool ipv6 = family == "ipv6";
        string[] options = command.Arguments.Skip(5).ToArray();
        string? Address() => options.FirstOrDefault(option => option.StartsWith("address=", StringComparison.Ordinal))?[8..];
        if (verb == "set")
        {
            string source = options.First(option => option.StartsWith("source=", StringComparison.Ordinal));
            if (source == "source=dhcp")
            {
                if (ipv6) store.Ipv6 = null; else store.Ipv4 = null;
                return new SystemDnsProcessResult(0, "", "");
            }
            string? address = Address();
            if (ipv6 && address == "::1" && failIpv6Desired.Value)
            {
                failIpv6Desired.Value = false;
                return new SystemDnsProcessResult(1, "", "Access is denied.");
            }
            if (ipv6) store.Ipv6 = address; else store.Ipv4 = address;
            return new SystemDnsProcessResult(0, "", "");
        }
        if (verb == "add")
        {
            string? existing = ipv6 ? store.Ipv6 : store.Ipv4;
            string? address = Address();
            if (ipv6) store.Ipv6 = existing + ", " + address; else store.Ipv4 = existing + ", " + address;
            return new SystemDnsProcessResult(0, "", "");
        }
        return new SystemDnsProcessResult(1, "", "unexpected netsh verb");
    };

    private sealed class RefBool { public bool Value; }

    [Fact]
    public async Task Windows_apply_and_restore_generate_exact_netsh_commands_and_restore_static_lists()
    {
        using var state = new TempDirectory();
        const string interfaceName = "Ethernet '2'";
        var store = new FakeWindowsStore { Ipv4 = "10.0.0.10, 10.0.0.11", Ipv6 = "2001:4860:4860::8888" };
        var executor = new RecordingProcessExecutor { Handler = WindowsHandler(store, interfaceName, new RefBool()) };
        var backend = new WindowsSystemDnsBackend(executor, interfaceName, store);
        var manager = new SystemDnsTransactionManager(backend, state.Path);

        SystemDnsOperationResult applied = await manager.ApplyAsync();
        Assert.True(applied.Succeeded, applied.Message);
        Assert.Equal(SystemDnsOutcome.Applied, applied.Outcome);
        Assert.Equal("127.0.0.1", store.Ipv4);
        Assert.Equal("::1", store.Ipv6);
        Assert.True(File.Exists(manager.JournalFilePath));
        Assert.Contains(executor.Commands, command => command.FileName == "powershell.exe"
            && command.Arguments[^1].Contains("Get-NetAdapter -Name 'Ethernet ''2'''", StringComparison.Ordinal));
        Assert.Contains(executor.Commands, command => command.FileName == "netsh"
            && command.Arguments.SequenceEqual(new[] { "interface", "ipv4", "set", "dnsservers", "name=Ethernet '2'", "source=static", "address=127.0.0.1", "register=primary", "validate=no" }));
        Assert.Contains(executor.Commands, command => command.FileName == "netsh"
            && command.Arguments.SequenceEqual(new[] { "interface", "ipv6", "set", "dnsservers", "name=Ethernet '2'", "source=static", "address=::1", "register=primary", "validate=no" }));
        executor.Commands.Clear();
        SystemDnsOperationResult restored = await manager.RestoreAsync();
        Assert.True(restored.Succeeded, restored.Message);
        Assert.Equal(SystemDnsOutcome.Restored, restored.Outcome);
        Assert.Equal("10.0.0.10, 10.0.0.11", store.Ipv4);
        Assert.Equal("2001:4860:4860::8888", store.Ipv6);
        Assert.False(File.Exists(manager.JournalFilePath));
        Assert.Contains(executor.Commands, command => command.FileName == "netsh"
            && command.Arguments.SequenceEqual(new[] { "interface", "ipv4", "set", "dnsservers", "name=Ethernet '2'", "source=static", "address=10.0.0.10", "register=primary", "validate=no" }));
        Assert.Contains(executor.Commands, command => command.FileName == "netsh"
            && command.Arguments.SequenceEqual(new[] { "interface", "ipv4", "add", "dnsservers", "name=Ethernet '2'", "address=10.0.0.11", "index=2", "validate=no" }));
        Assert.Contains(executor.Commands, command => command.FileName == "netsh"
            && command.Arguments.SequenceEqual(new[] { "interface", "ipv6", "set", "dnsservers", "name=Ethernet '2'", "source=static", "address=2001:4860:4860::8888", "register=primary", "validate=no" }));
        Assert.DoesNotContain(executor.Commands, command => command.Arguments.Any(argument => argument.Contains("source=dhcp", StringComparison.Ordinal)));
        Assert.All(executor.Commands, command => Assert.True(command.FileName is "powershell.exe" or "netsh"));
    }

    [Fact]
    public async Task Windows_default_route_backend_restores_dhcp_for_automatic_families()
    {
        using var state = new TempDirectory();
        const string interfaceName = "Wi-Fi";
        var store = new FakeWindowsStore();
        var executor = new RecordingProcessExecutor { Handler = WindowsHandler(store, interfaceName, new RefBool()) };
        var backend = new WindowsSystemDnsBackend(executor, null, store);
        var manager = new SystemDnsTransactionManager(backend, state.Path);

        SystemDnsOperationResult applied = await manager.ApplyAsync();
        Assert.True(applied.Succeeded, applied.Message);
        Assert.Equal("127.0.0.1", store.Ipv4);
        Assert.Equal("::1", store.Ipv6);
        Assert.Contains(executor.Commands, command => command.FileName == "powershell.exe"
            && command.Arguments[^1].Contains("Get-NetIPConfiguration", StringComparison.Ordinal));
        Assert.Equal("windows.netsh.dns:default-route", backend.BackendId);

        SystemDnsOperationResult restored = await manager.RestoreAsync();
        Assert.True(restored.Succeeded, restored.Message);
        Assert.Null(store.Ipv4);
        Assert.Null(store.Ipv6);
        Assert.Contains(executor.Commands, command => command.FileName == "netsh"
            && command.Arguments.SequenceEqual(new[] { "interface", "ipv4", "set", "dnsservers", "name=Wi-Fi", "source=dhcp" }));
        Assert.Contains(executor.Commands, command => command.FileName == "netsh"
            && command.Arguments.SequenceEqual(new[] { "interface", "ipv6", "set", "dnsservers", "name=Wi-Fi", "source=dhcp" }));
        Assert.False(File.Exists(manager.JournalFilePath));
    }

    [Fact]
    public async Task Windows_permission_failure_rolls_back_the_family_that_was_already_changed()
    {
        using var state = new TempDirectory();
        var store = new FakeWindowsStore();
        var failIpv6 = new RefBool { Value = true };
        var executor = new RecordingProcessExecutor { Handler = WindowsHandler(store, "Wi-Fi", failIpv6) };
        var backend = new WindowsSystemDnsBackend(executor, null, store);
        var manager = new SystemDnsTransactionManager(backend, state.Path);

        SystemDnsOperationResult result = await manager.ApplyAsync();

        Assert.False(result.Succeeded);
        Assert.Equal(SystemDnsOutcome.PermissionDenied, result.Outcome);
        Assert.Contains("administrator privileges", result.Message, StringComparison.OrdinalIgnoreCase);
        Assert.Null(store.Ipv4);
        Assert.Null(store.Ipv6);
        Assert.False(File.Exists(manager.JournalFilePath));
        Assert.Contains(executor.Commands, command => command.Arguments.SequenceEqual(new[] { "interface", "ipv4", "set", "dnsservers", "name=Wi-Fi", "source=dhcp" }));
        Assert.Contains(executor.Commands, command => command.Arguments.SequenceEqual(new[] { "interface", "ipv6", "set", "dnsservers", "name=Wi-Fi", "source=dhcp" }));
    }

    [Fact]
    public async Task Mac_apply_and_restore_use_networksetup_arguments_and_empty_keyword()
    {
        using var state = new TempDirectory();
        var networksetup = new FakeNetworkSetup();
        var executor = new RecordingProcessExecutor { Handler = networksetup.Execute };
        var backend = new MacOsSystemDnsBackend(executor, "Wi-Fi");
        var manager = new SystemDnsTransactionManager(backend, state.Path);

        SystemDnsOperationResult applied = await manager.ApplyAsync();
        Assert.True(applied.Succeeded, applied.Message);
        Assert.Equal(["127.0.0.1", "::1"], networksetup.Servers);
        Assert.Contains(executor.Commands, command => command.Arguments.SequenceEqual(new[] { "-setdnsservers", "Wi-Fi", "127.0.0.1", "::1" }));
        Assert.Equal(SystemDnsOutcome.Applied, applied.Outcome);

        SystemDnsOperationResult restored = await manager.RestoreAsync();
        Assert.True(restored.Succeeded, restored.Message);
        Assert.Equal(SystemDnsOutcome.Restored, restored.Outcome);
        Assert.Empty(networksetup.Servers);
        Assert.Contains(executor.Commands, command => command.Arguments.SequenceEqual(new[] { "-setdnsservers", "Wi-Fi", "Empty" }));
        Assert.False(File.Exists(manager.JournalFilePath));
    }

    [Fact]
    public async Task Mac_restores_multiple_manual_servers_in_order()
    {
        using var state = new TempDirectory();
        var networksetup = new FakeNetworkSetup { Servers = ["8.8.8.8", "2001:4860:4860::8888"] };
        var executor = new RecordingProcessExecutor { Handler = networksetup.Execute };
        var backend = new MacOsSystemDnsBackend(executor, "USB LAN");
        var manager = new SystemDnsTransactionManager(backend, state.Path);

        SystemDnsOperationResult applied = await manager.ApplyAsync();
        Assert.True(applied.Succeeded, applied.Message);
        SystemDnsOperationResult restored = await manager.RestoreAsync();
        Assert.True(restored.Succeeded, restored.Message);
        Assert.Equal(["8.8.8.8", "2001:4860:4860::8888"], networksetup.Servers);
        Assert.Contains(executor.Commands, command => command.Arguments.SequenceEqual(new[] { "-setdnsservers", "USB LAN", "8.8.8.8", "2001:4860:4860::8888" }));
    }

    [Fact]
    public async Task Mac_requires_an_explicit_enabled_service_and_reports_permission_denial()
    {
        var missingExecutor = new RecordingProcessExecutor { Handler = new FakeNetworkSetup().Execute };
        var missing = new MacOsSystemDnsBackend(missingExecutor, "Missing Service");
        SystemDnsBackendException missingError = await Assert.ThrowsAsync<SystemDnsBackendException>(async () => await missing.CaptureAsync());
        Assert.Equal(SystemDnsBackendError.InvalidState, missingError.Error);

        var disabledExecutor = new RecordingProcessExecutor { Handler = new FakeNetworkSetup().Execute };
        var disabled = new MacOsSystemDnsBackend(disabledExecutor, "Thunderbolt Bridge");
        SystemDnsBackendException disabledError = await Assert.ThrowsAsync<SystemDnsBackendException>(async () => await disabled.CaptureAsync());
        Assert.Equal(SystemDnsBackendError.InvalidState, disabledError.Error);

        using var state = new TempDirectory();
        var networksetup = new FakeNetworkSetup { FailSet = true };
        var executor = new RecordingProcessExecutor { Handler = networksetup.Execute };
        var manager = new SystemDnsTransactionManager(new MacOsSystemDnsBackend(executor, "Wi-Fi"), state.Path);
        SystemDnsOperationResult result = await manager.ApplyAsync();
        Assert.False(result.Succeeded);
        Assert.Equal(SystemDnsOutcome.PermissionDenied, result.Outcome);
        Assert.Empty(networksetup.Servers);
        Assert.False(File.Exists(manager.JournalFilePath));
    }

    [Fact]
    public void Factory_rejects_platform_specific_target_options_and_invalid_names()
    {
        var executor = new RecordingProcessExecutor();
        Assert.NotNull(SystemDnsBackendFactory.Create(SystemDnsPlatform.Windows, executor, "Ethernet", null).Backend);
        Assert.NotNull(SystemDnsBackendFactory.Create(SystemDnsPlatform.Windows, executor, null, null).Backend);
        Assert.Null(SystemDnsBackendFactory.Create(SystemDnsPlatform.Windows, executor, null, "Wi-Fi").Backend);
        Assert.Null(SystemDnsBackendFactory.Create(SystemDnsPlatform.Windows, executor, "-bad", null).Backend);
        Assert.NotNull(SystemDnsBackendFactory.Create(SystemDnsPlatform.Linux, executor, null, null).Backend);
        Assert.Null(SystemDnsBackendFactory.Create(SystemDnsPlatform.Linux, executor, "eth0", null).Backend);
        Assert.Null(SystemDnsBackendFactory.Create(SystemDnsPlatform.Linux, executor, null, "Wi-Fi").Backend);
        Assert.NotNull(SystemDnsBackendFactory.Create(SystemDnsPlatform.MacOs, executor, null, "Wi-Fi").Backend);
        Assert.Null(SystemDnsBackendFactory.Create(SystemDnsPlatform.MacOs, executor, null, null).Backend);
        Assert.Null(SystemDnsBackendFactory.Create(SystemDnsPlatform.MacOs, executor, "en0", "Wi-Fi").Backend);
        Assert.False(MacOsSystemDnsBackend.IsValidServiceName("-bad"));
        Assert.False(WindowsSystemDnsBackend.IsValidInterfaceName("bad\nname"));
    }

    [Fact]
    public async Task Linux_regular_file_is_backed_up_replaced_and_restored_exactly()
    {
        using var state = new TempDirectory();
        byte[] original = Encoding.UTF8.GetBytes("search lan\nnameserver 192.168.1.1\n");
        var fileSystem = new FakeDnsFileSystem { Snapshot = new SystemDnsFileSnapshot(true, false, null, original) };
        var backend = new LinuxSystemDnsBackend(fileSystem);
        var manager = new SystemDnsTransactionManager(backend, state.Path);

        SystemDnsOperationResult applied = await manager.ApplyAsync();
        Assert.True(applied.Succeeded, applied.Message);
        Assert.Equal(SystemDnsOutcome.Applied, applied.Outcome);
        Assert.True(fileSystem.Snapshot.Exists && !fileSystem.Snapshot.IsSymbolicLink);
        Assert.Equal("# Managed by Lingran system DNS takeover.\nnameserver 127.0.0.1\nnameserver ::1\n", Encoding.UTF8.GetString(fileSystem.Snapshot.Content!));
        Assert.True(File.Exists(manager.JournalFilePath));
        string journalText = File.ReadAllText(manager.JournalFilePath);
        Assert.DoesNotContain("192.168.1.1", journalText);
        Assert.DoesNotContain("nameserver", journalText);
        Assert.Equal(1, fileSystem.WriteFileCalls);
        if (!OperatingSystem.IsWindows())
        {
            UnixFileMode mode = File.GetUnixFileMode(manager.JournalFilePath);
            Assert.Equal(UnixFileMode.UserRead | UnixFileMode.UserWrite, mode);
        }

        SystemDnsOperationResult restored = await manager.RestoreAsync();
        Assert.True(restored.Succeeded, restored.Message);
        Assert.Equal(SystemDnsOutcome.Restored, restored.Outcome);
        Assert.True(fileSystem.Snapshot.Exists && !fileSystem.Snapshot.IsSymbolicLink);
        Assert.Equal(original, fileSystem.Snapshot.Content);
        Assert.False(File.Exists(manager.JournalFilePath));
        Assert.Equal(2, fileSystem.WriteFileCalls);
    }

    [Fact]
    public async Task Linux_symbolic_link_is_restored_as_a_symbolic_link()
    {
        using var state = new TempDirectory();
        const string target = "../run/systemd/resolve/stub-resolv.conf";
        var fileSystem = new FakeDnsFileSystem { Snapshot = new SystemDnsFileSnapshot(true, true, target, null) };
        var manager = new SystemDnsTransactionManager(new LinuxSystemDnsBackend(fileSystem), state.Path);

        SystemDnsOperationResult applied = await manager.ApplyAsync();
        Assert.True(applied.Succeeded, applied.Message);
        Assert.True(fileSystem.Snapshot.Exists && !fileSystem.Snapshot.IsSymbolicLink);

        SystemDnsOperationResult restored = await manager.RestoreAsync();
        Assert.True(restored.Succeeded, restored.Message);
        Assert.True(fileSystem.Snapshot.Exists && fileSystem.Snapshot.IsSymbolicLink);
        Assert.Equal(target, fileSystem.Snapshot.LinkTarget);
        Assert.Equal(1, fileSystem.WriteLinkCalls);
        Assert.Equal(0, fileSystem.DeleteCalls);
    }

    [Fact]
    public async Task Linux_absent_resolver_file_is_removed_on_restore()
    {
        using var state = new TempDirectory();
        var fileSystem = new FakeDnsFileSystem();
        var manager = new SystemDnsTransactionManager(new LinuxSystemDnsBackend(fileSystem), state.Path);

        SystemDnsOperationResult applied = await manager.ApplyAsync();
        Assert.True(applied.Succeeded, applied.Message);
        Assert.True(fileSystem.Snapshot.Exists);
        SystemDnsOperationResult restored = await manager.RestoreAsync();
        Assert.True(restored.Succeeded, restored.Message);
        Assert.False(fileSystem.Snapshot.Exists);
        Assert.Equal(1, fileSystem.DeleteCalls);
        Assert.False(File.Exists(manager.JournalFilePath));
    }

    [Fact]
    public async Task Linux_permission_failure_leaves_the_file_untouched_and_removes_the_journal()
    {
        using var state = new TempDirectory();
        byte[] original = Encoding.UTF8.GetBytes("nameserver 192.168.1.1\n");
        var fileSystem = new FakeDnsFileSystem { Snapshot = new SystemDnsFileSnapshot(true, false, null, original), ThrowUnauthorizedOnWrite = true };
        var manager = new SystemDnsTransactionManager(new LinuxSystemDnsBackend(fileSystem), state.Path);

        SystemDnsOperationResult result = await manager.ApplyAsync();
        Assert.False(result.Succeeded);
        Assert.Equal(SystemDnsOutcome.PermissionDenied, result.Outcome);
        Assert.Contains("privileges", result.Message, StringComparison.OrdinalIgnoreCase);
        Assert.Equal(original, fileSystem.Snapshot.Content);
        Assert.False(fileSystem.Snapshot.IsSymbolicLink);
        Assert.False(File.Exists(manager.JournalFilePath));
    }

    [Fact]
    public async Task Linux_failure_after_partial_write_rolls_back_to_the_original_file()
    {
        using var state = new TempDirectory();
        byte[] original = Encoding.UTF8.GetBytes("nameserver 192.168.1.1\n");
        var fileSystem = new FakeDnsFileSystem
        {
            Snapshot = new SystemDnsFileSnapshot(true, false, null, original),
            ThrowIoAfterApplyingOnce = true,
        };
        var manager = new SystemDnsTransactionManager(new LinuxSystemDnsBackend(fileSystem), state.Path);

        SystemDnsOperationResult result = await manager.ApplyAsync();
        Assert.False(result.Succeeded);
        Assert.Equal(SystemDnsOutcome.Failed, result.Outcome);
        Assert.Contains("rollback", result.Message, StringComparison.OrdinalIgnoreCase);
        Assert.Equal(original, fileSystem.Snapshot.Content);
        Assert.False(fileSystem.Snapshot.IsSymbolicLink);
        Assert.False(File.Exists(manager.JournalFilePath));
        Assert.Equal(2, fileSystem.WriteFileCalls);
    }
}
