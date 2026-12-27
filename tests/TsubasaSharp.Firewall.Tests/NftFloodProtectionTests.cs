using System.Collections.Concurrent;

namespace TsubasaSharp.Firewall.Tests;

public sealed class NftFloodProtectionTests
{
    private const int Port = 45991;
    private const string Table = "tsubasa_45991";

    private static FakeNftRunner NewFake() => new();

    private static FloodProtectionResult Start(FakeNftRunner fake, int port = Port,
        FloodProtectionOptions? options = null, bool isLinux = true, bool hasNetAdmin = true, bool startWorker = false)
        => NftFloodProtection.StartCore(port, options ?? new FloodProtectionOptions(), fake, isLinux, hasNetAdmin, startWorker);

    private static int CreateScripts(FakeNftRunner fake, string table)
        => fake.Calls.Count(call => call.IsScript && call.Stdin is not null
            && call.Stdin.StartsWith("add table inet " + table + "\n", StringComparison.Ordinal));

    private static async Task WaitUntilAsync(Func<bool> condition, string message, int timeoutMs = 5000)
    {
        long deadline = Environment.TickCount64 + timeoutMs;
        while (!condition())
        {
            if (Environment.TickCount64 >= deadline) Assert.Fail(message + " (timed out after " + timeoutMs + " ms)");
            await Task.Delay(20);
        }
    }

    [Fact]
    public void StartCore_OnNonLinuxOrWithoutCapability_MakesNoNftCalls()
    {
        var fake = NewFake();
        FloodProtectionResult nonLinux = Start(fake, isLinux: false);
        Assert.Equal(FloodProtectionOutcome.UnsupportedPlatform, nonLinux.Outcome);
        Assert.False(nonLinux.IsActive);
        Assert.Null(nonLinux.Protection);
        Assert.Empty(fake.Calls);

        FloodProtectionResult noCapability = Start(fake, hasNetAdmin: false);
        Assert.Equal(FloodProtectionOutcome.MissingCapability, noCapability.Outcome);
        Assert.False(noCapability.IsActive);
        Assert.Null(noCapability.Protection);
        Assert.Empty(fake.Calls);
    }

    [Fact]
    public void StartCore_MissingOrUnusableNft_IsNftUnavailableWithoutScript()
    {
        var missing = NewFake();
        missing.NftExists = false;
        FloodProtectionResult absent = Start(missing);
        Assert.Equal(FloodProtectionOutcome.NftUnavailable, absent.Outcome);
        Assert.False(absent.IsActive);
        Assert.Null(absent.Protection);
        Assert.Empty(missing.Calls.Skip(1));
        Assert.Equal(new[] { "--version" }, missing.Calls[0].Args);

        var failing = NewFake();
        failing.VersionExitCode = 1;
        FloodProtectionResult badVersion = Start(failing);
        Assert.Equal(FloodProtectionOutcome.NftUnavailable, badVersion.Outcome);
        Assert.False(badVersion.IsActive);
        Assert.Null(badVersion.Protection);
        Assert.Single(failing.Calls);
        Assert.False(failing.HasTable(Table));
    }

    [Fact]
    public async Task StartCore_InstallsMarkedTableAndDisposeRemovesOnlyThatTable()
    {
        var fake = NewFake();
        FloodProtectionResult result = Start(fake);
        Assert.Equal(FloodProtectionOutcome.Active, result.Outcome);
        Assert.True(result.IsActive);
        NftFloodProtection protection = Assert.IsType<NftFloodProtection>(result.Protection);
        Assert.Equal(Table, protection.TableName);
        Assert.Equal(Port, protection.Port);
        Assert.True(fake.HasTable(Table));
        NftCall[] calls = fake.Calls;
        Assert.Equal(3, calls.Length);
        Assert.Equal(new[] { "--version" }, calls[0].Args);
        Assert.Equal(new[] { "list", "table", "inet", Table }, calls[1].Args);
        Assert.True(calls[2].IsScript);
        Assert.NotNull(calls[2].Stdin);
        Assert.Contains("add table inet " + Table, calls[2].Stdin);
        Assert.Contains("th dport " + Port, calls[2].Stdin);
        Assert.DoesNotContain("th dport 443", calls[2].Stdin);

        await protection.DisposeAsync();
        Assert.False(fake.HasTable(Table));
        Assert.Contains(fake.Calls, call => call.Args.SequenceEqual(new[] { "delete", "table", "inet", Table }));

        int countAfterDispose = fake.Calls.Length;
        await protection.DisposeAsync();
        Assert.Equal(countAfterDispose, fake.Calls.Length);
    }

    [Fact]
    public void StartCore_ForeignSameNamedTable_IsReportedAndLeftUntouched()
    {
        var fake = NewFake();
        fake.SetForeignTable("tsubasa_443");
        string before = fake.TableOutput("tsubasa_443")!;
        FloodProtectionResult result = Start(fake, port: 443);
        Assert.Equal(FloodProtectionOutcome.ForeignTable, result.Outcome);
        Assert.False(result.IsActive);
        Assert.Null(result.Protection);
        Assert.Equal(2, fake.Calls.Length);
        Assert.DoesNotContain(fake.Calls, call => call.IsScript);
        Assert.DoesNotContain(fake.Calls, call => call.Args.Length > 0 && call.Args[0] == "delete");
        Assert.Equal(before, fake.TableOutput("tsubasa_443"));
    }

    [Fact]
    public async Task StartCore_ExistingOwnedTable_IsReplacedAtomically()
    {
        var fake = NewFake();
        FloodProtectionResult first = Start(fake);
        Assert.True(first.IsActive);
        Assert.NotNull(first.Protection);
        FloodProtectionResult second = Start(fake);
        Assert.True(second.IsActive);
        Assert.NotNull(second.Protection);
        Assert.True(fake.HasTable(Table));
        Assert.Equal(2, CreateScripts(fake, Table));
        Assert.All(fake.Calls.Where(call => call.IsScript), call =>
        {
            Assert.Contains("delete table inet " + Table, call.Stdin);
            Assert.Contains("comment \"tsubasa-sharp-flood-v1\"", call.Stdin);
        });
        await second.Protection!.DisposeAsync();
        Assert.False(fake.HasTable(Table));
        await first.Protection!.DisposeAsync();
    }

    [Fact]
    public void StartCore_InstallFailure_IsGracefulAndLeavesNoTable()
    {
        var fake = NewFake();
        fake.CreateFailure = "Error: Could not process rule: No such file or directory";
        FloodProtectionResult result = Start(fake);
        Assert.Equal(FloodProtectionOutcome.InstallFailed, result.Outcome);
        Assert.False(result.IsActive);
        Assert.Null(result.Protection);
        Assert.Contains("continues without firewall protection", result.Detail);
        Assert.Contains("No such file or directory", result.Detail);
        Assert.False(fake.HasTable(Table));
        Assert.Single(fake.Calls, call => call.IsScript);
        Assert.DoesNotContain(fake.Calls, call => call.Args.Length > 0 && call.Args[0] == "delete");
    }

    [Fact]
    public void StartCore_ListFailureOtherThanMissing_IsInstallFailedWithoutScript()
    {
        var fake = NewFake();
        fake.ListFailure = "Error: Permission denied";
        FloodProtectionResult result = Start(fake);
        Assert.Equal(FloodProtectionOutcome.InstallFailed, result.Outcome);
        Assert.False(result.IsActive);
        Assert.Null(result.Protection);
        Assert.Contains("no firewall changes were made", result.Detail);
        Assert.Equal(2, fake.Calls.Length);
        Assert.DoesNotContain(fake.Calls, call => call.IsScript);
        Assert.False(fake.HasTable(Table));
    }

    [Fact]
    public void StartCore_RejectsInvalidPortsAndOptionsBeforeCallingNft()
    {
        var fake = NewFake();
        Assert.Throws<ArgumentOutOfRangeException>(() => Start(fake, port: 0));
        Assert.Throws<ArgumentOutOfRangeException>(() => Start(fake, options: new FloodProtectionOptions
        {
            TrustedRefreshInterval = TimeSpan.FromHours(1),
        }));
        Assert.Throws<ArgumentOutOfRangeException>(() => Start(fake, options: new FloodProtectionOptions
        {
            TrustedRefreshInterval = TimeSpan.Zero,
        }));
        Assert.Throws<ArgumentNullException>(() => NftFloodProtection.StartCore(Port, new FloodProtectionOptions(), null!, true, true, false));
        Assert.Empty(fake.Calls);
    }

    [Fact]
    public void PublicStart_OnWindows_ReportsUnsupportedWithoutSideEffects()
    {
        if (!OperatingSystem.IsWindows()) return;
        FloodProtectionResult result = NftFloodProtection.Start(45991);
        Assert.Equal(FloodProtectionOutcome.UnsupportedPlatform, result.Outcome);
        Assert.False(result.IsActive);
        Assert.Null(result.Protection);
    }

    [Fact]
    public async Task UpdateSession_ExemptsAuthenticatedRemoteByReferenceCount()
    {
        var fake = NewFake();
        NftFloodProtection protection = Start(fake).Protection!;
        try
        {
            IPAddress address = IPAddress.Parse("203.0.113.10");
            int callsBefore = fake.Calls.Length;
            protection.UpdateSession(1, address);
            protection.UpdateSession(2, IPAddress.Parse("203.0.113.10"));
            Assert.Equal(callsBefore, fake.Calls.Length);

            await protection.SynchronizeTrustedAsync();
            Assert.Equal(new[] { "203.0.113.10" }, fake.Trusted(Table, "trusted4"));
            Assert.Equal(1, fake.ScriptsContaining("add element inet " + Table + " trusted4 { 203.0.113.10 timeout 3600s }"));
            Assert.Equal(0, fake.ScriptsContaining("delete element inet " + Table + " trusted4"));

            protection.UpdateSession(1, null);
            await protection.SynchronizeTrustedAsync();
            Assert.Equal(new[] { "203.0.113.10" }, fake.Trusted(Table, "trusted4"));
            Assert.Equal(0, fake.ScriptsContaining("delete element inet " + Table + " trusted4"));

            protection.UpdateSession(2, null);
            await protection.SynchronizeTrustedAsync();
            Assert.Empty(fake.Trusted(Table, "trusted4"));
            Assert.Equal(1, fake.ScriptsContaining("delete element inet " + Table + " trusted4 { 203.0.113.10 }"));
            Assert.Empty(fake.Trusted(Table, "trusted6"));
        }
        finally
        {
            await protection.DisposeAsync();
        }
    }

    [Fact]
    public async Task UpdateSession_ReplacesSessionAddressAndNormalizesOrRejectsAddresses()
    {
        var fake = NewFake();
        NftFloodProtection protection = Start(fake).Protection!;
        try
        {
            IPAddress first = IPAddress.Parse("203.0.113.5");
            IPAddress second = IPAddress.Parse("203.0.113.6");
            protection.UpdateSession(10, first);
            protection.UpdateSession(8, first);
            await protection.SynchronizeTrustedAsync();
            Assert.Equal(new[] { "203.0.113.5" }, fake.Trusted(Table, "trusted4"));

            protection.UpdateSession(10, second);
            await protection.SynchronizeTrustedAsync();
            Assert.Equal(new[] { "203.0.113.5", "203.0.113.6" }, fake.Trusted(Table, "trusted4"));

            protection.UpdateSession(8, null);
            await protection.SynchronizeTrustedAsync();
            Assert.Equal(new[] { "203.0.113.6" }, fake.Trusted(Table, "trusted4"));
            Assert.Equal(1, fake.ScriptsContaining("delete element inet " + Table + " trusted4 { 203.0.113.5 }"));

            protection.UpdateSession(1, IPAddress.Parse("::ffff:198.51.100.8"));
            protection.UpdateSession(2, IPAddress.Parse("2001:db8::1"));
            protection.UpdateSession(3, IPAddress.Parse("fe80::1%7"));
            protection.UpdateSession(4, IPAddress.IPv6None);
            protection.UpdateSession(5, IPAddress.Any);
            protection.UpdateSession(6, IPAddress.Broadcast);
            protection.UpdateSession(7, IPAddress.Parse("ff02::1"));
            protection.UpdateSession(9, IPAddress.Parse("224.0.0.1"));
            await protection.SynchronizeTrustedAsync();
            Assert.Equal(new[] { "198.51.100.8", "203.0.113.6" }, fake.Trusted(Table, "trusted4"));
            string[] v6 = fake.Trusted(Table, "trusted6");
            Assert.Equal(2, v6.Length);
            IPAddress[] parsed = v6.Select(IPAddress.Parse).ToArray();
            Assert.Contains(IPAddress.Parse("2001:db8::1"), parsed);
            Assert.Contains(IPAddress.Parse("fe80::1"), parsed);
            Assert.All(fake.Calls.Where(call => call.IsScript && call.Stdin!.Contains("element inet", StringComparison.Ordinal)),
                call =>
                {
                    Assert.DoesNotContain("0.0.0.0", call.Stdin, StringComparison.Ordinal);
                    Assert.DoesNotContain("255.255.255.255", call.Stdin, StringComparison.Ordinal);
                    Assert.DoesNotContain("224.0.0.1", call.Stdin, StringComparison.Ordinal);
                    Assert.DoesNotContain("ff02::1", call.Stdin, StringComparison.Ordinal);
                    Assert.DoesNotContain("element inet " + Table + " trusted6 { :: ", call.Stdin, StringComparison.Ordinal);
                });
        }
        finally
        {
            await protection.DisposeAsync();
        }
    }

    [Fact]
    public async Task SynchronizeTrusted_RetriesFailedAddAndRemoveAndLogsOncePerProblem()
    {
        var fake = NewFake();
        var logs = new ConcurrentBag<string>();
        NftFloodProtection protection = Start(fake, options: new FloodProtectionOptions { Log = logs.Add }).Protection!;
        try
        {
            const string Address = "203.0.113.30";
            protection.UpdateSession(1, IPAddress.Parse(Address));
            fake.ElementFailure = "Error: Permission denied";
            await protection.SynchronizeTrustedAsync();
            Assert.Empty(fake.Trusted(Table, "trusted4"));
            Assert.Contains(logs, message => message.Contains("could not exempt authenticated remote " + Address, StringComparison.Ordinal));
            await protection.SynchronizeTrustedAsync();
            Assert.Equal(1, logs.Count(message => message.Contains("could not exempt authenticated remote " + Address, StringComparison.Ordinal)));

            fake.ElementFailure = null;
            await protection.SynchronizeTrustedAsync();
            Assert.Equal(new[] { Address }, fake.Trusted(Table, "trusted4"));

            protection.UpdateSession(1, null);
            fake.ElementFailure = "Error: Permission denied";
            await protection.SynchronizeTrustedAsync();
            Assert.Equal(new[] { Address }, fake.Trusted(Table, "trusted4"));
            Assert.Contains(logs, message => message.Contains("could not remove expired firewall exemption for " + Address, StringComparison.Ordinal));

            fake.ElementFailure = null;
            await protection.SynchronizeTrustedAsync();
            Assert.Empty(fake.Trusted(Table, "trusted4"));
        }
        finally
        {
            fake.ElementFailure = null;
            await protection.DisposeAsync();
        }
    }

    [Fact]
    public async Task VerifyTable_AfterHostReload_RestoresTableAndAllCurrentTrustedSessions()
    {
        var fake = NewFake();
        var logs = new ConcurrentBag<string>();
        NftFloodProtection protection = Start(fake, options: new FloodProtectionOptions { Log = logs.Add }).Protection!;
        try
        {
            protection.UpdateSession(7, IPAddress.Parse("2001:db8::7"));
            await protection.SynchronizeTrustedAsync();
            Assert.Contains(IPAddress.Parse("2001:db8::7"), fake.Trusted(Table, "trusted6").Select(IPAddress.Parse));
            Assert.Equal(1, CreateScripts(fake, Table));

            fake.SimulateHostReload();
            Assert.False(fake.HasTable(Table));
            protection.UpdateSession(8, IPAddress.Parse("198.51.100.20"));
            await protection.VerifyTableAsync();

            Assert.True(fake.HasTable(Table));
            Assert.Equal(2, CreateScripts(fake, Table));
            Assert.Equal(new[] { "198.51.100.20" }, fake.Trusted(Table, "trusted4"));
            Assert.Equal(new[] { IPAddress.Parse("2001:db8::7") }, fake.Trusted(Table, "trusted6").Select(IPAddress.Parse));
            Assert.Contains(logs, message => message.Contains("removed by a host firewall reload and has been restored", StringComparison.Ordinal));

            await protection.VerifyTableAsync();
            Assert.Equal(2, CreateScripts(fake, Table));
            Assert.True(fake.HasTable(Table));
        }
        finally
        {
            await protection.DisposeAsync();
        }
    }

    [Fact]
    public async Task VerifyTable_WhenForeignTableReplacesOwn_LeavesItUntouchedEvenOnDispose()
    {
        var fake = NewFake();
        var logs = new ConcurrentBag<string>();
        NftFloodProtection protection = Start(fake, options: new FloodProtectionOptions { Log = logs.Add }).Protection!;
        try
        {
            fake.SetForeignTable(Table);
            string foreign = fake.TableOutput(Table)!;
            await protection.VerifyTableAsync();
            Assert.Equal(foreign, fake.TableOutput(Table));
            Assert.Equal(1, CreateScripts(fake, Table));
            Assert.Contains(logs, message => message.Contains("exists without the Tsubasa-Sharp ownership marker; it is left untouched", StringComparison.Ordinal));
            await protection.DisposeAsync();
            Assert.Equal(foreign, fake.TableOutput(Table));
            Assert.DoesNotContain(fake.Calls, call => call.Args.Length > 0 && call.Args[0] == "delete");
            Assert.Contains(logs, message => message.Contains("left untouched during cleanup", StringComparison.Ordinal));
        }
        finally
        {
            await protection.DisposeAsync();
        }
    }

    [Fact]
    public async Task Dispose_AfterHostReload_IsNoOpAndDoesNotRecreate()
    {
        var fake = NewFake();
        NftFloodProtection protection = Start(fake).Protection!;
        Assert.Equal(1, CreateScripts(fake, Table));
        fake.SimulateHostReload();
        Assert.False(fake.HasTable(Table));
        await protection.DisposeAsync();
        Assert.False(fake.HasTable(Table));
        Assert.Equal(1, CreateScripts(fake, Table));
        Assert.DoesNotContain(fake.Calls, call => call.Args.Length > 0 && call.Args[0] == "delete");
        int callsAfterDispose = fake.Calls.Length;
        protection.UpdateSession(1, IPAddress.Parse("203.0.113.77"));
        Assert.Equal(callsAfterDispose, fake.Calls.Length);
        await protection.DisposeAsync();
        Assert.Equal(callsAfterDispose, fake.Calls.Length);
    }

    [Fact]
    public async Task Dispose_WhenDeleteFails_LogsAndRemainsIdempotent()
    {
        var fake = NewFake();
        var logs = new ConcurrentBag<string>();
        NftFloodProtection protection = Start(fake, options: new FloodProtectionOptions { Log = logs.Add }).Protection!;
        fake.DeleteTableFailure = "Error: Permission denied";
        await protection.DisposeAsync();
        Assert.True(fake.HasTable(Table));
        Assert.Contains(logs, message => message.Contains("could not remove firewall table 'inet " + Table + "' during cleanup", StringComparison.Ordinal));
        int callsAfterDispose = fake.Calls.Length;
        await protection.DisposeAsync();
        Assert.Equal(callsAfterDispose, fake.Calls.Length);
        Assert.True(fake.HasTable(Table));
        protection.UpdateSession(1, IPAddress.Parse("203.0.113.78"));
        Assert.Equal(callsAfterDispose, fake.Calls.Length);
    }

    [Fact]
    public async Task Worker_AppliesTrustedSessionAndRestoresAfterHostReload()
    {
        var fake = NewFake();
        var logs = new ConcurrentBag<string>();
        var options = new FloodProtectionOptions
        {
            Log = logs.Add,
            Limits = new FloodProtectionLimits { TrustedEntryTimeout = TimeSpan.FromSeconds(60) },
            VerificationInterval = TimeSpan.FromMilliseconds(100),
            TrustedRefreshInterval = TimeSpan.FromSeconds(1),
        };
        FloodProtectionResult result = Start(fake, options: options, startWorker: true);
        Assert.True(result.IsActive);
        NftFloodProtection protection = result.Protection!;
        try
        {
            protection.UpdateSession(1, IPAddress.Parse("203.0.113.21"));
            await WaitUntilAsync(() => fake.Trusted(Table, "trusted4").Contains("203.0.113.21"), "worker did not add the authenticated remote");
            fake.SimulateHostReload();
            await WaitUntilAsync(() => fake.HasTable(Table) && fake.Trusted(Table, "trusted4").Contains("203.0.113.21"),
                "worker did not restore the table and trusted remote after a host reload");
            Assert.Contains(logs, message => message.Contains("removed by a host firewall reload and has been restored", StringComparison.Ordinal));
        }
        finally
        {
            await protection.DisposeAsync();
        }
        Assert.False(fake.HasTable(Table));
    }

    [Fact]
    public async Task Worker_RefreshesTrustedElementBeforeItsTimeout()
    {
        var fake = NewFake();
        var options = new FloodProtectionOptions
        {
            Limits = new FloodProtectionLimits { TrustedEntryTimeout = TimeSpan.FromSeconds(60) },
            VerificationInterval = TimeSpan.FromSeconds(5),
            TrustedRefreshInterval = TimeSpan.FromMilliseconds(80),
        };
        FloodProtectionResult result = Start(fake, options: options, startWorker: true);
        Assert.True(result.IsActive);
        NftFloodProtection protection = result.Protection!;
        try
        {
            protection.UpdateSession(2, IPAddress.Parse("203.0.113.22"));
            await WaitUntilAsync(() => fake.Trusted(Table, "trusted4").Contains("203.0.113.22"), "worker did not add the authenticated remote");
            const string Add = "add element inet " + Table + " trusted4 { 203.0.113.22 timeout 60s }";
            await WaitUntilAsync(() => fake.ScriptsContaining(Add) >= 2, "worker did not refresh the trusted element");
            Assert.Equal(new[] { "203.0.113.22" }, fake.Trusted(Table, "trusted4"));
        }
        finally
        {
            await protection.DisposeAsync();
        }
        Assert.False(fake.HasTable(Table));
    }
}
