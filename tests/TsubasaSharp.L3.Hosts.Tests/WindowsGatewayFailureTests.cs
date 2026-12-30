// privacy-scan: allow-file ip.cgnat reason="Synthetic Windows L3 tunnel test-fixture IP literals; not deployed hosts"
using System.Net;
using System.Net.Sockets;
using System.Text.Json;
using TsubasaSharp.L3.Hosts;
using Xunit;

namespace TsubasaSharp.L3.Hosts.Tests;

public sealed class WindowsGatewayFailureTests : IDisposable
{
    private readonly string _dir;

    public WindowsGatewayFailureTests()
    {
        _dir = Path.Combine(Path.GetTempPath(), "tsl3-win-fail-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(_dir);
    }

    public void Dispose()
    {
        try { Directory.Delete(_dir, recursive: true); } catch (IOException) { } catch (UnauthorizedAccessException) { }
    }

    private static L3WindowsGatewayBackend NewBackend(L3WindowsGatewayOptions options, FakeWindowsHost host, FakeWindowsWfpState wfp)
        => new(options, host, () => new FakeWindowsWfp(wfp), host.CreateTunOpener(), enforceHost: false);

    private static string JournalPath(L3WindowsGatewayOptions options) => Path.Combine(options.StateDirectory, options.JournalFileName);

    [Fact]
    public async Task ApplyFailure_RollsBackEverythingAndThrows()
    {
        var options = WindowsHostTestOptions.Create(_dir, L3AddressFamilies.IPv4);
        FakeWindowsHost host = FakeWindowsHost.CreateDefault();
        host.FailWhen = op => op.StartsWith("AddNat:", StringComparison.Ordinal) ? new IOException("injected NAT failure") : null;
        var wfp = new FakeWindowsWfpState();
        await using var backend = NewBackend(options, host, wfp);

        L3GatewayException ex = await Assert.ThrowsAsync<L3GatewayException>(async () => await backend.StartAsync());
        Assert.Contains("was rolled back", ex.Message, StringComparison.Ordinal);
        Assert.Contains("injected NAT failure", ex.Message, StringComparison.Ordinal);
        Assert.Equal(L3GatewayBackendState.RolledBack, backend.State);
        Assert.False(File.Exists(JournalPath(options)));
        Assert.Empty(host.Nats);
        Assert.Empty(wfp.Providers);
        Assert.Empty(wfp.Sublayers);
        Assert.Empty(wfp.Filters);
        Assert.DoesNotContain(host.Adapters, a => a.Name == "tsl3s0");
        Assert.DoesNotContain(host.Interfaces, i => i.InterfaceIndex == 42);
        Assert.DoesNotContain(host.Addresses, a => a.InterfaceIndex == 42);
        Assert.Equal(2, host.RoutesV4.Count);
        Assert.DoesNotContain(host.RoutesV4, r => r.InterfaceIndex == 42);
        Assert.False(Assert.Single(host.Interfaces, i => i.InterfaceIndex == FakeWindowsHost.EgressIndex && !i.Ipv6).ForwardingEnabled);
        Assert.True(Assert.Single(host.Tuns).Disposed);
    }

    [Fact]
    public async Task ApplyAndRollbackFailure_FaultsWithJournal_ThenRetryRollbackSucceeds()
    {
        var options = WindowsHostTestOptions.Create(_dir, L3AddressFamilies.IPv4);
        FakeWindowsHost host = FakeWindowsHost.CreateDefault();
        bool failing = true;
        bool natAttempted = false;
        host.FailWhen = op =>
        {
            if (!failing) return null;
            if (op.StartsWith("AddNat:", StringComparison.Ordinal))
            {
                natAttempted = true;
                return new IOException("injected failure " + op);
            }
            // Fail the forwarding restore after apply has failed, leaving the egress switch enabled. The WFP deny
            // backstop must remain until a retry actually restores forwarding and removes it last.
            if (natAttempted && op == "SetForwarding:" + FakeWindowsHost.EgressIndex + ":v4:Disabled")
                return new IOException("injected failure " + op);
            return null;
        };
        var wfp = new FakeWindowsWfpState();
        var backend = NewBackend(options, host, wfp);

        L3GatewayException ex = await Assert.ThrowsAsync<L3GatewayException>(async () => await backend.StartAsync());
        Assert.Contains("rollback also failed", ex.Message, StringComparison.Ordinal);
        Assert.Contains("journal retained", ex.Message, StringComparison.Ordinal);
        Assert.Equal(L3GatewayBackendState.Faulted, backend.State);
        Assert.Contains("rollback failed", backend.LastError, StringComparison.Ordinal);
        Assert.True(File.Exists(JournalPath(options)));
        // Fail-closed: WFP deny filters stay as the backstop while the route removal failed.
        Assert.Single(wfp.Providers);
        Assert.Single(wfp.Sublayers);
        Assert.NotEmpty(wfp.Filters);
        Assert.Empty(host.Nats);
        Assert.DoesNotContain(host.Adapters, a => a.Name == "tsl3s0");
        Assert.True(Assert.Single(host.Interfaces, i => i.InterfaceIndex == FakeWindowsHost.EgressIndex && !i.Ipv6).ForwardingEnabled);

        failing = false;
        Assert.True(await backend.RollbackAsync());
        Assert.Equal(L3GatewayBackendState.RolledBack, backend.State);
        Assert.Null(backend.LastError);
        Assert.False(File.Exists(JournalPath(options)));
        Assert.Empty(wfp.Providers);
        Assert.Empty(wfp.Sublayers);
        Assert.Empty(wfp.Filters);
        Assert.False(Assert.Single(host.Interfaces, i => i.InterfaceIndex == FakeWindowsHost.EgressIndex && !i.Ipv6).ForwardingEnabled);
        await backend.DisposeAsync();
    }

    [Fact]
    public async Task RollbackFailure_KeepsJournalAndFaults_ThenRetrySucceeds()
    {
        var options = WindowsHostTestOptions.Create(_dir, L3AddressFamilies.IPv4);
        FakeWindowsHost host = FakeWindowsHost.CreateDefault();
        var wfp = new FakeWindowsWfpState();
        var backend = NewBackend(options, host, wfp);
        await backend.StartAsync();

        host.FailWhen = op => op.StartsWith("RemoveNat:", StringComparison.Ordinal) ? new IOException("injected NAT delete failure") : null;
        Assert.False(await backend.RollbackAsync());
        Assert.Equal(L3GatewayBackendState.Faulted, backend.State);
        Assert.Contains("Rollback failed", backend.LastError, StringComparison.Ordinal);
        Assert.Contains("injected NAT delete failure", backend.LastError, StringComparison.Ordinal);
        Assert.True(File.Exists(JournalPath(options)));
        Assert.Single(host.Nats);
        // Fail-closed: WFP deny filters are retained until the NAT removal retry also succeeds.
        Assert.Single(wfp.Providers);
        Assert.NotEmpty(wfp.Filters);

        host.FailWhen = null;
        Assert.True(await backend.RollbackAsync());
        Assert.Equal(L3GatewayBackendState.RolledBack, backend.State);
        Assert.Null(backend.LastError);
        Assert.False(File.Exists(JournalPath(options)));
        Assert.Empty(host.Nats);
        Assert.Empty(wfp.Providers);
        Assert.Empty(wfp.Filters);
        Assert.Empty(wfp.Sublayers);
        Assert.DoesNotContain(host.Adapters, a => a.Name == "tsl3s0");
        await backend.DisposeAsync();
    }

    [Fact]
    public async Task OrphanJournalRecovery_CleansOwnedObjectsAndStartsFresh()
    {
        var options = WindowsHostTestOptions.Create(_dir, L3AddressFamilies.IPv4);
        FakeWindowsHost staleHost = FakeWindowsHost.CreateDefault();
        var staleWfp = new FakeWindowsWfpState { NextFilterId = 500 };
        List<ulong> oldIds = SeedStaleAppliedState(options, staleHost, staleWfp);

        var wfp = new FakeWindowsWfpState { NextFilterId = 1000 };
        await using var backend = NewBackend(options, staleHost, wfp);
        await backend.StartAsync();
        Assert.Equal(L3GatewayBackendState.Running, backend.State);

        // Recovery removed the stale WFP objects/NAT, restored egress forwarding, then a fresh apply replaced them.
        Assert.All(oldIds, id => Assert.False(wfp.Filters.ContainsKey(id)));
        Assert.Contains(staleHost.Calls, c => c.StartsWith("SetForwarding:7:v4:Disabled", StringComparison.Ordinal));
        Assert.Contains(staleHost.Calls, c => c.StartsWith("SetForwarding:7:v4:Enabled", StringComparison.Ordinal));
        Assert.Contains(staleHost.Calls, c => c == "RemoveNat:TsubasaSharp-L3-Gateway-v4");
        Assert.Single(wfp.Providers);
        Assert.Single(wfp.Sublayers);
        L3WindowsGatewayJournal fresh = L3WindowsGatewayJournal.Deserialize(await File.ReadAllTextAsync(JournalPath(options)));
        Assert.True(fresh.Matches(options));
        Assert.Equal(42u, fresh.TunInterfaceIndex);
        Assert.NotEqual(0xBEEF0001UL, fresh.TunNetLuid);
        Assert.Single(fresh.Nats);
        Assert.NotEmpty(fresh.Filters);
        Assert.Single(staleHost.Nats);
        Assert.True(Assert.Single(staleHost.Interfaces, i => i.InterfaceIndex == FakeWindowsHost.EgressIndex && !i.Ipv6).ForwardingEnabled);

        Assert.True(await backend.RollbackAsync());
        Assert.Empty(staleHost.Nats);
        Assert.Empty(wfp.Filters);
        Assert.False(File.Exists(JournalPath(options)));
    }

    [Fact]
    public async Task OrphanJournalRecovery_FailureKeepsJournal_AndRetryRollbackSucceeds()
    {
        var options = WindowsHostTestOptions.Create(_dir, L3AddressFamilies.IPv4);
        FakeWindowsHost host = FakeWindowsHost.CreateDefault();
        var wfp = new FakeWindowsWfpState { NextFilterId = 500 };
        List<ulong> oldIds = SeedStaleAppliedState(options, host, wfp);
        wfp.FailWhen = op => op.StartsWith("DeleteFilter:", StringComparison.Ordinal) ? new IOException("injected WFP delete failure") : null;
        var backend = NewBackend(options, host, wfp);

        L3GatewayException ex = await Assert.ThrowsAsync<L3GatewayException>(async () => await backend.StartAsync());
        Assert.Contains("Rollback failed; journal retained", ex.Message, StringComparison.Ordinal);
        Assert.Contains("injected WFP delete failure", ex.Message, StringComparison.Ordinal);
        Assert.True(File.Exists(JournalPath(options)));
        Assert.All(oldIds, id => Assert.True(wfp.Filters.ContainsKey(id)));
        Assert.Empty(host.Nats);
        Assert.DoesNotContain(host.Calls, c => c.StartsWith("AddNat:", StringComparison.Ordinal));

        wfp.FailWhen = null;
        Assert.True(await backend.RollbackAsync());
        Assert.Equal(L3GatewayBackendState.RolledBack, backend.State);
        Assert.False(File.Exists(JournalPath(options)));
        Assert.Empty(wfp.Providers);
        Assert.Empty(wfp.Sublayers);
        Assert.Empty(wfp.Filters);
        Assert.Empty(host.Nats);
        Assert.False(Assert.Single(host.Interfaces, i => i.InterfaceIndex == FakeWindowsHost.EgressIndex && !i.Ipv6).ForwardingEnabled);
        await backend.DisposeAsync();
    }

    [Fact]
    public async Task EngineFault_RunningBackend_RaisesFaulted_StopsServing_AndAutoRollsBackEverything()
    {
        var options = WindowsHostTestOptions.Create(_dir, L3AddressFamilies.IPv4);
        FakeWindowsHost host = FakeWindowsHost.CreateDefault();
        var wfp = new FakeWindowsWfpState();
        await using var backend = NewBackend(options, host, wfp);
        await backend.StartAsync();
        Assert.Equal(L3GatewayBackendState.Running, backend.State);
        Assert.NotNull(backend.TunDevice);
        string? observed = null;
        backend.Faulted += reason => observed = reason;

        backend.InjectEngineFaultForTest("injected WinDivert reader failure");

        Assert.Equal("injected WinDivert reader failure", observed);
        for (int i = 0; i < 200 && backend.State != L3GatewayBackendState.RolledBack; i++) await Task.Delay(25);
        Assert.Equal(L3GatewayBackendState.RolledBack, backend.State);
        Assert.Null(backend.LastError);
        Assert.False(File.Exists(JournalPath(options)));
        Assert.Empty(host.Nats);
        Assert.Empty(wfp.Providers);
        Assert.Empty(wfp.Sublayers);
        Assert.Empty(wfp.Filters);
        Assert.DoesNotContain(host.Adapters, a => a.Name == "tsl3s0");
        Assert.False(Assert.Single(host.Interfaces, i => i.InterfaceIndex == FakeWindowsHost.EgressIndex && !i.Ipv6).ForwardingEnabled);
        Assert.Throws<InvalidOperationException>(() => backend.TunDevice);
        await backend.DisposeAsync();
    }

    [Fact]
    public async Task FailedRollback_SerializeWithDispose_RetainsWfpAndJournal_UntilRetrySucceeds()
    {
        var options = WindowsHostTestOptions.Create(_dir, L3AddressFamilies.IPv4);
        FakeWindowsHost host = FakeWindowsHost.CreateDefault();
        var wfp = new FakeWindowsWfpState();
        var backend = NewBackend(options, host, wfp);
        await backend.StartAsync();
        host.FailWhen = op => op.StartsWith("RemoveNat:", StringComparison.Ordinal) ? new IOException("injected NAT delete failure") : null;

        Task<bool> rollback = backend.RollbackAsync().AsTask();
        Task dispose = backend.DisposeAsync().AsTask();
        await Task.WhenAll(rollback, dispose);

        Assert.False(await rollback);
        Assert.Single(host.Nats);
        Assert.True(File.Exists(JournalPath(options)));
        Assert.Single(wfp.Providers);
        Assert.NotEmpty(wfp.Filters);

        host.FailWhen = null;
        Assert.True(await backend.RollbackAsync());
        Assert.Equal(L3GatewayBackendState.RolledBack, backend.State);
        Assert.Null(backend.LastError);
        Assert.False(File.Exists(JournalPath(options)));
        Assert.Empty(host.Nats);
        Assert.Empty(wfp.Providers);
        Assert.Empty(wfp.Sublayers);
        Assert.Empty(wfp.Filters);
        Assert.DoesNotContain(host.Adapters, a => a.Name == "tsl3s0");
        Assert.False(Assert.Single(host.Interfaces, i => i.InterfaceIndex == FakeWindowsHost.EgressIndex && !i.Ipv6).ForwardingEnabled);
        await backend.DisposeAsync();
    }

    [Fact]
    public async Task Recovery_RejectsMismatchedAndForeignPlatformJournals_WithoutTouchingHost()
    {
        var options = WindowsHostTestOptions.Create(_dir, L3AddressFamilies.IPv4);
        string journalPath = JournalPath(options);
        await File.WriteAllTextAsync(journalPath, JsonSerializer.Serialize(L3WindowsGatewayJournal.Create(options, 1500)));
        string originalJson = await File.ReadAllTextAsync(journalPath);

        var otherOptions = options with { NatName = "OtherDeployment" };
        FakeWindowsHost host = FakeWindowsHost.CreateDefault();
        await using (var backend = NewBackend(otherOptions, host, new FakeWindowsWfpState()))
        {
            L3GatewayException ex = await Assert.ThrowsAsync<L3GatewayException>(async () => await backend.StartAsync());
            Assert.Contains("different gateway options", ex.Message, StringComparison.Ordinal);
        }
        Assert.Empty(host.Calls);
        Assert.Equal(originalJson, await File.ReadAllTextAsync(journalPath));
        Assert.True(File.Exists(journalPath));

        // A Linux journal (version 2) or any unknown version is rejected as invalid for this backend.
        string linuxish = originalJson.Replace("\"Version\":1", "\"Version\":2", StringComparison.Ordinal);
        Assert.Contains("\"Version\":2", linuxish, StringComparison.Ordinal);
        await File.WriteAllTextAsync(journalPath, linuxish);
        FakeWindowsHost host2 = FakeWindowsHost.CreateDefault();
        await using (var backend = NewBackend(options, host2, new FakeWindowsWfpState()))
        {
            L3GatewayException ex = await Assert.ThrowsAsync<L3GatewayException>(async () => await backend.StartAsync());
            Assert.Contains("Unsupported Windows gateway journal version 2", ex.Message, StringComparison.Ordinal);
        }
        Assert.Empty(host2.Calls);
        Assert.True(File.Exists(journalPath));
        File.Delete(journalPath);
    }

    private static List<ulong> SeedStaleAppliedState(L3WindowsGatewayOptions options, FakeWindowsHost host, FakeWindowsWfpState wfp)
    {
        const uint staleTunIndex = 42;
        const ulong staleLuid = 0xBEEF0001UL;
        var staleGuid = new Guid("deadbeef-0000-0000-0000-000000000042");
        int egressIndex = host.Interfaces.FindIndex(i => i.InterfaceIndex == FakeWindowsHost.EgressIndex && !i.Ipv6);
        host.Interfaces[egressIndex] = host.Interfaces[egressIndex] with { Forwarding = "Enabled" };
        host.Nats.Add(new L3WindowsNatInfo("TsubasaSharp-L3-Gateway-v4", "100.64.10.0/24", null));
        L3WindowsWfpFilterPlan plan = L3WindowsWfpPlan.Build(options, staleTunIndex, FakeWindowsHost.EgressIndex, staleLuid, host.Addresses.Select(a => a.Address));
        var journal = L3WindowsGatewayJournal.Create(options, 1500);
        journal.TunInterfaceIndex = staleTunIndex;
        journal.TunNetLuid = staleLuid;
        journal.TunAdapterGuid = staleGuid;
        journal.Interfaces.Add(new L3WindowsJournalInterfaceEntry { InterfaceAlias = "Ethernet", InterfaceIndex = FakeWindowsHost.EgressIndex, AddressFamily = "IPv4", OriginalForwarding = false, AppliedForwarding = true, Changed = true });
        journal.Interfaces.Add(new L3WindowsJournalInterfaceEntry { InterfaceAlias = "tsl3s0", InterfaceIndex = staleTunIndex, AddressFamily = "IPv4", OriginalForwarding = false, AppliedForwarding = true, Changed = true });
        var oldIds = new List<ulong>();
        using (var engine = new FakeWindowsWfp(wfp))
        {
            engine.BeginTransaction();
            engine.AddProvider(options.WfpProviderKey, options.WfpProviderName);
            engine.AddSublayer(options.WfpSublayerKey, options.WfpProviderKey, options.WfpSublayerName, options.WfpSublayerWeight);
            foreach (L3WindowsWfpFilterSpec spec in plan.Filters)
            {
                Guid key = L3WindowsWfpPlan.ComputeFilterKey(options.WfpProviderKey, spec.Tag);
                ulong id = engine.AddFilter(options.WfpProviderKey, options.WfpSublayerKey, key, spec);
                oldIds.Add(id);
                journal.Filters.Add(new L3WindowsJournalFilterEntry { Tag = spec.Tag, Key = key, FilterId = id });
            }
            engine.CommitTransaction();
        }
        File.WriteAllText(JournalPath(options), JsonSerializer.Serialize(journal));
        return oldIds;
    }
}
