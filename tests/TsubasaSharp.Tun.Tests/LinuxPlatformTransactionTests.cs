using System.Net;
using TsubasaSharp.SplitTun.Platform;
using TsubasaSharp.SplitTun.Protection;
using TsubasaSharp.SplitTun.Routing;
using TsubasaSharp.Tun.Platform;

namespace TsubasaSharp.Tun.Tests;

public sealed class LinuxPlatformTransactionTests
{
    private const string IpPath = "/usr/sbin/ip";

    private static PlatformTunPlan Plan()
    {
        CapturePlan capture = CapturePlan.Create(CaptureConfiguration.Default);
        return PlatformTunPlan.Create(capture, new TunInterfaceRequest("ts-tun0", IPAddress.Parse("10.77.0.1"), IPAddress.Parse("fd00:77::1"), 1380));
    }

    private static LinuxTunPlatformBackend Backend(FakeLinuxIpRunner runner)
        => LinuxTunPlatformBackend.CreateForTesting(runner, IpPath);

    private static void AssertBaseline(FakeLinuxIpRunner runner)
    {
        Assert.False(runner.IsUp);
        Assert.Equal(1400, runner.LinkMtu);
        Assert.Empty(runner.Addresses(4));
        Assert.Empty(runner.Addresses(6));
        Assert.Empty(runner.DedicatedRouteLines(4, 51820));
        Assert.Empty(runner.DedicatedRouteLines(6, 51820));
        Assert.Equal(["0", "32766", "32767"], runner.Rules(4).Select(rule => rule.Priority.ToString()).ToArray());
        Assert.Equal(["0", "32766", "32767"], runner.Rules(6).Select(rule => rule.Priority.ToString()).ToArray());
    }

    private static bool IsMutation(CommandRequest request)
        => request.Arguments.Contains("set") || request.Arguments.Contains("replace") || request.Arguments.Contains("add") || request.Arguments.Contains("del");

    [Fact]
    public async Task EndToEnd_ApplyAndExplicitRollback_RestoreInMemoryKernelSurface()
    {
        FakeLinuxIpRunner runner = new();
        LinuxTunPlatformBackend backend = Backend(runner);
        InMemoryPlatformJournalStore store = new();
        PlatformTunTransactionManager manager = new(backend, store);

        PlatformTunTransaction prepared = await manager.PrepareAsync(Plan());
        Assert.Equal(PlatformTransactionStatus.Prepared, prepared.Journal.Status);
        AssertBaseline(runner);
        Assert.DoesNotContain(runner.Requests, IsMutation);
        Assert.NotEmpty(prepared.Journal.Entries);

        PlatformTransactionJournal applied = await manager.ApplyAsync(prepared);
        Assert.Equal(PlatformTransactionStatus.Applied, applied.Status);
        Assert.True(runner.IsUp);
        Assert.Equal(1380, runner.LinkMtu);
        Assert.Equal(["10.77.0.1/32"], runner.Addresses(4));
        Assert.Equal(["fd00:77::1/128"], runner.Addresses(6));
        Assert.NotEmpty(runner.DedicatedRouteLines(4, 51820));
        Assert.NotEmpty(runner.DedicatedRouteLines(6, 51820));
        Assert.Contains(runner.Rules(4), rule => rule.Priority == 17000 && rule.Body == "from all lookup 51820");
        Assert.Contains(runner.Rules(6), rule => rule.Priority == 17000 && rule.Body == "from all lookup 51820");
        Assert.Equal(PlatformTransactionStatus.Applied, (await store.LoadAsync(prepared.TransactionId))!.Status);

        PlatformTransactionJournal rolledBack = await manager.RollbackAsync(applied);
        Assert.Equal(PlatformTransactionStatus.RolledBack, rolledBack.Status);
        AssertBaseline(runner);
        Assert.Equal(PlatformTransactionStatus.RolledBack, (await store.LoadAsync(prepared.TransactionId))!.Status);

        PlatformTunTransaction next = await manager.PrepareAsync(Plan());
        Assert.Equal(PlatformTransactionStatus.Prepared, next.Journal.Status);
        AssertBaseline(runner);
    }

    [Fact]
    public async Task ApplyFailure_InjectedRuleAddError_CompensatesAllEarlierWritesAndRethrowsOriginal()
    {
        FakeLinuxIpRunner runner = new();
        int remainingFailures = 1;
        runner.Interceptor = request =>
        {
            if (remainingFailures > 0 && request.Arguments.Contains("rule") && request.Arguments.Contains("add") && request.Arguments.Contains("main"))
            {
                remainingFailures--;
                return new CommandResult(2, "", "injected rule add failure");
            }
            return null;
        };
        LinuxTunPlatformBackend backend = Backend(runner);
        InMemoryPlatformJournalStore store = new();
        PlatformTunTransactionManager manager = new(backend, store);
        PlatformTunTransaction prepared = await manager.PrepareAsync(Plan());

        LinuxPlatformBackendException exception = await Assert.ThrowsAsync<LinuxPlatformBackendException>(async () => await manager.ApplyAsync(prepared));

        Assert.Equal("rule.add", exception.Operation);
        Assert.Equal(2, exception.ExitCode);
        Assert.Contains("injected rule add failure", exception.Message, StringComparison.Ordinal);
        Assert.Equal(0, remainingFailures);
        Assert.Contains(runner.Requests, IsMutation);
        AssertBaseline(runner);
        Assert.Equal(PlatformTransactionStatus.RolledBack, (await store.LoadAsync(prepared.TransactionId))!.Status);
    }

    [Fact]
    public async Task KernelIpv6LinkLocalOnLinkUp_ApplyAndRollbackSucceedAndPreserveKernelState()
    {
        FakeLinuxIpRunner runner = new() { AutoAssignIpv6LinkLocalOnLinkUp = true };
        InMemoryPlatformJournalStore store = new();
        PlatformTunTransactionManager manager = new(Backend(runner), store);
        PlatformTunTransaction prepared = await manager.PrepareAsync(Plan());
        AssertBaseline(runner);

        PlatformTransactionJournal applied = await manager.ApplyAsync(prepared);
        Assert.Equal(PlatformTransactionStatus.Applied, applied.Status);
        Assert.Contains("fe80::/64", runner.Addresses(6));
        Assert.Contains("fd00:77::1/128", runner.Addresses(6));

        PlatformTransactionJournal rolledBack = await manager.RollbackAsync(applied);
        Assert.Equal(PlatformTransactionStatus.RolledBack, rolledBack.Status);
        AssertBaseline(runner);
        Assert.Equal(PlatformTransactionStatus.RolledBack, (await store.LoadAsync(prepared.TransactionId))!.Status);
        Assert.DoesNotContain(runner.Requests, request => request.Arguments.Contains("fe80::/64"));
    }

    [Fact]
    public async Task ApplyFailure_AtIpv6LeaseAdd_WithKernelLinkLocal_RollsBackCleanly()
    {
        FakeLinuxIpRunner runner = new() { AutoAssignIpv6LinkLocalOnLinkUp = true };
        int remainingFailures = 1;
        runner.Interceptor = request =>
        {
            if (remainingFailures > 0 && request.Arguments.Contains("addr") && request.Arguments.Contains("replace") && request.Arguments.Contains("fd00:77::1/128"))
            {
                remainingFailures--;
                return new CommandResult(2, "", "injected ipv6 lease address failure");
            }
            return null;
        };
        InMemoryPlatformJournalStore store = new();
        PlatformTunTransactionManager manager = new(Backend(runner), store);
        PlatformTunTransaction prepared = await manager.PrepareAsync(Plan());

        LinuxPlatformBackendException exception = await Assert.ThrowsAsync<LinuxPlatformBackendException>(async () => await manager.ApplyAsync(prepared));

        Assert.Equal("address.set", exception.Operation);
        Assert.Equal(0, remainingFailures);
        AssertBaseline(runner);
        Assert.Equal(PlatformTransactionStatus.RolledBack, (await store.LoadAsync(prepared.TransactionId))!.Status);
        Assert.DoesNotContain(runner.Requests, request => request.Arguments.Contains("fe80::/64"));
    }

    [Fact]
    public async Task RollbackFailure_LeavesJournalForRecovery_ThenRecoveryRestoresAndIsIdempotent()
    {
        FakeLinuxIpRunner runner = new();
        LinuxTunPlatformBackend backend = Backend(runner);
        InMemoryPlatformJournalStore store = new();
        PlatformTunTransactionManager manager = new(backend, store);
        PlatformTunTransaction prepared = await manager.PrepareAsync(Plan());
        PlatformTransactionJournal applied = await manager.ApplyAsync(prepared);
        int remainingFailures = 1;
        runner.Interceptor = request =>
        {
            if (remainingFailures > 0 && request.Arguments.Contains("rule") && request.Arguments.Contains("del"))
            {
                remainingFailures--;
                return new CommandResult(2, "", "injected rollback failure");
            }
            return null;
        };

        PlatformTransactionRollbackException exception = await Assert.ThrowsAsync<PlatformTransactionRollbackException>(async () => await manager.RollbackAsync(applied));

        Assert.Equal(applied.TransactionId, exception.TransactionId);
        Assert.Contains("Rollback could not restore", exception.Message, StringComparison.Ordinal);
        Assert.Equal(0, remainingFailures);
        PlatformTransactionJournal failed = (await store.LoadAsync(prepared.TransactionId))!;
        Assert.Equal(PlatformTransactionStatus.RollbackFailed, failed.Status);
        Assert.True(runner.IsUp);
        Assert.NotEmpty(runner.Addresses(4));
        Assert.NotEmpty(runner.Addresses(6));

        PlatformRecoveryReport report = await manager.RecoverAsync();

        Assert.True(report.IsComplete);
        Assert.Equal([prepared.TransactionId], report.RecoveredTransactionIds.ToArray());
        Assert.Empty(report.UnresolvedTransactionIds);
        Assert.Empty(report.Failures);
        AssertBaseline(runner);
        Assert.Equal(PlatformTransactionStatus.RolledBack, (await store.LoadAsync(prepared.TransactionId))!.Status);
        PlatformRecoveryReport second = await manager.RecoverAsync();
        Assert.True(second.IsComplete);
        Assert.Empty(second.RecoveredTransactionIds);
        AssertBaseline(runner);
    }

    [Fact]
    public async Task Recovery_FromPersistedApplyingJournalAfterPartialWrites_RestoresBaseline()
    {
        FakeLinuxIpRunner runner = new();
        LinuxTunPlatformBackend backend = Backend(runner);
        InMemoryPlatformJournalStore store = new();
        PlatformTunTransactionManager firstProcess = new(backend, store);
        PlatformTunTransaction prepared = await firstProcess.PrepareAsync(Plan());
        PlatformTransactionJournal interrupted = prepared.Journal with { Status = PlatformTransactionStatus.Applying };
        await store.SaveAsync(interrupted);
        for (int index = 0; index < 4; index++)
        {
            PlatformJournalEntry entry = interrupted.Entries[index];
            await backend.WriteAsync(entry.Key, entry.NewValue);
        }
        Assert.True(runner.IsUp);
        Assert.Equal(1380, runner.LinkMtu);
        Assert.Equal(["10.77.0.1/32"], runner.Addresses(4));
        Assert.Equal(["fd00:77::1/128"], runner.Addresses(6));

        PlatformTunTransactionManager restarted = new(Backend(runner), store);
        PlatformRecoveryReport report = await restarted.RecoverAsync();

        Assert.True(report.IsComplete);
        Assert.Equal([prepared.TransactionId], report.RecoveredTransactionIds.ToArray());
        Assert.Empty(report.UnresolvedTransactionIds);
        AssertBaseline(runner);
        Assert.Equal(PlatformTransactionStatus.RolledBack, (await store.LoadAsync(prepared.TransactionId))!.Status);
    }

    [Fact]
    public async Task Recovery_LeavesCommittedJournalActive_NewCoordinatorCanRollItBack()
    {
        FakeLinuxIpRunner runner = new();
        InMemoryPlatformJournalStore store = new();
        PlatformTunTransactionManager firstProcess = new(Backend(runner), store);
        PlatformTransactionJournal committed = await firstProcess.ApplyAsync(await firstProcess.PrepareAsync(Plan()));

        PlatformTunTransactionManager restarted = new(Backend(runner), store);
        PlatformRecoveryReport report = await restarted.RecoverAsync();

        Assert.True(report.IsComplete);
        Assert.Empty(report.RecoveredTransactionIds);
        Assert.Empty(report.UnresolvedTransactionIds);
        Assert.Equal(PlatformTransactionStatus.Applied, (await store.LoadAsync(committed.TransactionId))!.Status);
        Assert.True(runner.IsUp);
        Assert.NotEmpty(runner.Addresses(4));
        PlatformTransactionJournal rolledBack = await restarted.RollbackAsync(committed);
        Assert.Equal(PlatformTransactionStatus.RolledBack, rolledBack.Status);
        AssertBaseline(runner);
    }
}
