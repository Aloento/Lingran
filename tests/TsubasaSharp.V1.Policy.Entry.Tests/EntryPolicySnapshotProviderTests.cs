using System.Collections.Concurrent;
using TsubasaSharp.V1.Entry;
using TsubasaSharp.V1.Policy;
using TsubasaSharp.V1.Policy.Entry;

namespace TsubasaSharp.V1.Policy.Entry.Tests;

public sealed class EntryPolicySnapshotProviderTests
{
    [Fact]
    public void Publish_binds_explicit_generation_number_id_and_snapshot_hash()
    {
        EntryPolicySnapshotProvider provider = new();
        Assert.Null(provider.Current);

        PolicyDocument block = GateFixtures.Document(
            "provider-block",
            GateFixtures.Rule("block-domain", PolicyMatcher.DomainExact(GateFixtures.Domain), PolicyActionDefinition.Block()),
            GateFixtures.CatchAll(PolicyActionDefinition.Block(), "block-rest"));

        EntryPolicyPublishResult first = provider.Publish(block, generationId: "policy-entry-block-v1");
        Assert.True(first.Succeeded, GateFixtures.FormatDiagnostics(first.Diagnostics));
        Assert.False(first.KeptLastGood);
        EntryPolicyGeneration generation = Assert.IsType<EntryPolicyGeneration>(first.ActiveGeneration);
        Assert.Equal(1, generation.Generation);
        Assert.Equal("policy-entry-block-v1", generation.GenerationId);
        Assert.Equal(64, generation.Fingerprint.Length);
        Assert.Equal(generation.Fingerprint, generation.Snapshot.Fingerprint);
        Assert.Same(generation, provider.Current);
        Assert.Equal(1, first.GenerationNumber);
        Assert.Equal("policy-entry-block-v1", first.GenerationId);
        Assert.Equal(generation.Fingerprint, first.Fingerprint);

        RecordingDispatcher downstream = new();
        EntryFlowPolicyGate gate = new(provider, downstream);
        EntryPolicyEvaluation evaluation = gate.Evaluate(GateFixtures.TcpDomain());
        Assert.Equal(EntryPolicyDisposition.Block, evaluation.Disposition);
        Assert.Equal(1, evaluation.GenerationNumber);
        Assert.Equal("policy-entry-block-v1", evaluation.GenerationId);
        Assert.Equal(generation.Fingerprint, evaluation.SnapshotFingerprint);
        Assert.Equal(generation.Fingerprint, evaluation.Decision!.SnapshotFingerprint);
        Assert.Same(generation.Snapshot, evaluation.Snapshot);
        Assert.Equal(0, downstream.TcpCalls);
    }

    [Fact]
    public void PublishSnapshot_swaps_generation_atomically_while_a_pinned_evaluation_stays_unchanged()
    {
        EntryPolicySnapshotProvider provider = new();
        EntryPolicyGeneration first = GateFixtures.Publish(
            provider,
            GateFixtures.BlockDomainDocument("provider-block"),
            "policy-entry-block-v1");

        PolicyDocument rejectDocument = GateFixtures.Document(
            "provider-reject",
            GateFixtures.Rule("reject-domain", PolicyMatcher.DomainExact(GateFixtures.Domain), PolicyActionDefinition.Reject()),
            GateFixtures.CatchAll(PolicyActionDefinition.Reject(), "reject-rest"));
        PolicyCompilationResult compilation = PolicyCompiler.Compile(rejectDocument);
        Assert.True(compilation.Succeeded, GateFixtures.FormatDiagnostics(compilation.Diagnostics));
        CompiledPolicySnapshot compiled = Assert.IsType<CompiledPolicySnapshot>(compilation.Snapshot);

        RecordingDispatcher downstream = new();
        EntryFlowPolicyGate gate = new(provider, downstream);
        EntryPolicyEvaluation pinned = gate.Evaluate(GateFixtures.TcpDomain());
        Assert.Equal(EntryPolicyDisposition.Block, pinned.Disposition);
        CompiledPolicySnapshot pinnedSnapshot = Assert.IsType<CompiledPolicySnapshot>(pinned.Snapshot);

        EntryPolicyPublishResult second = provider.PublishSnapshot(compiled, "policy-entry-reject-v2");
        Assert.True(second.Succeeded);
        Assert.False(second.KeptLastGood);
        EntryPolicyGeneration secondGeneration = Assert.IsType<EntryPolicyGeneration>(second.ActiveGeneration);
        Assert.Equal(2, secondGeneration.Generation);
        Assert.Equal("policy-entry-reject-v2", secondGeneration.GenerationId);
        Assert.Same(compiled, secondGeneration.Snapshot);
        Assert.Same(secondGeneration, provider.Current);
        Assert.NotEqual(first.Fingerprint, secondGeneration.Fingerprint);

        EntryPolicyEvaluation replacement = gate.Evaluate(GateFixtures.TcpDomain());
        Assert.Equal(EntryPolicyDisposition.Reject, replacement.Disposition);
        Assert.Equal(2, replacement.GenerationNumber);
        Assert.Equal("policy-entry-reject-v2", replacement.GenerationId);
        Assert.Equal(secondGeneration.Fingerprint, replacement.SnapshotFingerprint);
        Assert.Equal("reject-domain", replacement.MatchedRuleId);

        Assert.Equal(1, pinned.GenerationNumber);
        Assert.Equal("policy-entry-block-v1", pinned.GenerationId);
        Assert.Equal(first.Fingerprint, pinned.SnapshotFingerprint);
        Assert.Same(pinnedSnapshot, pinned.Snapshot);
        Assert.Equal(EntryPolicyDisposition.Block, pinned.Disposition);
        Assert.Equal("block-domain", pinned.MatchedRuleId);
        Assert.Equal(0, downstream.TcpCalls);
    }

    [Fact]
    public void Failed_compile_keeps_last_good_and_diagnostics_never_clear_the_active_generation()
    {
        EntryPolicySnapshotProvider provider = new();
        EntryPolicyGeneration lastGood = GateFixtures.Publish(
            provider,
            GateFixtures.BlockDomainDocument("provider-block"),
            "last-good");

        PolicyDocument invalid = GateFixtures.Document(
            "provider-invalid",
            GateFixtures.Rule("block-domain", PolicyMatcher.DomainExact(GateFixtures.Domain), PolicyActionDefinition.Block()));
        EntryPolicyPublishResult failed = provider.Publish(invalid, generationId: "candidate-v2");

        Assert.False(failed.Succeeded);
        Assert.True(failed.KeptLastGood);
        Assert.Same(lastGood, failed.ActiveGeneration);
        Assert.Equal(1, failed.GenerationNumber);
        Assert.Equal("last-good", failed.GenerationId);
        Assert.Equal(lastGood.Fingerprint, failed.Fingerprint);
        Assert.Contains(failed.Diagnostics, d => d.Severity == PolicyDiagnosticSeverity.Error);
        Assert.Same(lastGood, provider.Current);

        RecordingDispatcher downstream = new();
        EntryFlowPolicyGate gate = new(provider, downstream);
        EntryPolicyEvaluation stillBlocked = gate.Evaluate(GateFixtures.TcpDomain());
        Assert.Equal(EntryPolicyDisposition.Block, stillBlocked.Disposition);
        Assert.Equal("last-good", stillBlocked.GenerationId);
        Assert.Equal("block-domain", stillBlocked.MatchedRuleId);
        Assert.Equal(0, downstream.TcpCalls);

        EntryPolicyGeneration next = GateFixtures.Publish(
            provider,
            GateFixtures.Document(
                "provider-reject",
                GateFixtures.Rule("reject-domain", PolicyMatcher.DomainExact(GateFixtures.Domain), PolicyActionDefinition.Reject()),
                GateFixtures.CatchAll(PolicyActionDefinition.Reject(), "reject-rest")),
            "after-fix");
        Assert.Equal(2, next.Generation);
        Assert.Equal(EntryPolicyDisposition.Reject, gate.Evaluate(GateFixtures.TcpDomain()).Disposition);
        Assert.NotSame(lastGood, provider.Current);
        Assert.Equal(2, provider.Current!.Generation);
    }

    [Fact]
    public void Failed_first_publish_leaves_no_snapshot_and_gate_fails_closed()
    {
        EntryPolicySnapshotProvider provider = new();
        PolicyDocument invalid = GateFixtures.Document(
            "provider-invalid",
            GateFixtures.Rule("block-domain", PolicyMatcher.DomainExact(GateFixtures.Domain), PolicyActionDefinition.Block()));

        EntryPolicyPublishResult failed = provider.Publish(invalid);
        Assert.False(failed.Succeeded);
        Assert.False(failed.KeptLastGood);
        Assert.Null(failed.ActiveGeneration);
        Assert.Null(failed.GenerationNumber);
        Assert.Null(failed.GenerationId);
        Assert.Null(failed.Fingerprint);
        Assert.Contains(failed.Diagnostics, d => d.Severity == PolicyDiagnosticSeverity.Error);
        Assert.Null(provider.Current);

        RecordingDispatcher downstream = new();
        EntryFlowPolicyGate gate = new(provider, downstream);
        EntryPolicyEvaluation evaluation = gate.Evaluate(GateFixtures.TcpDomain());
        Assert.Equal(EntryPolicyDisposition.FailClosed, evaluation.Disposition);
        Assert.Null(evaluation.ActiveGeneration);
        Assert.False(evaluation.CanDelegate);
        Assert.Equal(PolicyFailureKind.NoSnapshotLoaded, evaluation.Failure!.Kind);
        Assert.False(evaluation.Decision!.UsesPolicyExit);
        Assert.Equal(0, downstream.TcpCalls);

        EntryFlowDispatchException exception = Assert.Throws<EntryFlowDispatchException>(() => gate.DispatchTcpAsync(GateFixtures.TcpDomain()));
        Assert.Equal(EntryFlowFailure.Denied, exception.Failure);
        Assert.Equal(0, downstream.TcpCalls);
    }

    [Fact]
    public void Automatic_generation_id_contains_generation_number_and_fingerprint_prefix_and_ids_are_validated()
    {
        EntryPolicySnapshotProvider provider = new();
        EntryPolicyGeneration generation = GateFixtures.Publish(provider, GateFixtures.BlockDomainDocument("automatic-id"));

        Assert.StartsWith("generation-1:", generation.GenerationId, StringComparison.Ordinal);
        Assert.EndsWith(generation.Fingerprint[..16], generation.GenerationId, StringComparison.Ordinal);
        Assert.Equal($"generation-1:{generation.Fingerprint[..16]}", generation.GenerationId);

        Assert.Throws<ArgumentException>(() => provider.Publish(GateFixtures.BlockDomainDocument("blank-id"), generationId: "  "));
        Assert.Throws<ArgumentException>(() => provider.Publish(
            GateFixtures.BlockDomainDocument("long-id"),
            generationId: new string('x', 129)));
        Assert.Throws<ArgumentException>(() => provider.Publish(
            GateFixtures.BlockDomainDocument("control-id"),
            generationId: "generation-1\nsecond-line"));
        Assert.Same(generation, provider.Current);
        Assert.Throws<ArgumentOutOfRangeException>(() => new EntryPolicyGeneration(0, "invalid-generation", generation.Snapshot));
        Assert.Throws<ArgumentException>(() => new EntryPolicyGeneration(1, " ", generation.Snapshot));
    }

    [Fact]
    public async Task Concurrent_publishers_and_evaluators_never_observe_a_mixed_generation_bundle()
    {
        EntryPolicySnapshotProvider provider = new();
        GateFixtures.Publish(provider, GateFixtures.BlockDomainDocument("concurrent-block"), "block-generation");

        PolicyDocument rejectDocument = GateFixtures.Document(
            "concurrent-reject",
            GateFixtures.Rule("reject-domain", PolicyMatcher.DomainExact(GateFixtures.Domain), PolicyActionDefinition.Reject()),
            GateFixtures.CatchAll(PolicyActionDefinition.Reject(), "reject-rest"));
        RecordingDispatcher dispatcher = new();
        EntryFlowPolicyGate gate = new(provider, dispatcher);
        EntryFlowRequest request = GateFixtures.TcpDomain();
        ConcurrentDictionary<string, byte> observedFingerprints = new(StringComparer.Ordinal);
        int done = 0;
        using Barrier start = new(5);

        Task[] readers = Enumerable.Range(0, 4).Select(_ => Task.Run(() =>
        {
            start.SignalAndWait();
            while (Volatile.Read(ref done) == 0)
            {
                EntryPolicyEvaluation evaluation = gate.Evaluate(request);
                Assert.True(
                    evaluation.Disposition is EntryPolicyDisposition.Block or EntryPolicyDisposition.Reject,
                    $"Unexpected disposition {evaluation.Disposition}: {evaluation.Reason}");
                Assert.Equal(evaluation.SnapshotFingerprint, evaluation.Decision!.SnapshotFingerprint);
                if (evaluation.GenerationNumber == 1)
                {
                    Assert.Equal("block-generation", evaluation.GenerationId);
                }
                else
                {
                    Assert.Equal(
                        $"generation-{evaluation.GenerationNumber}:{evaluation.SnapshotFingerprint![..16]}",
                        evaluation.GenerationId);
                }
                Assert.Equal(
                    evaluation.Disposition == EntryPolicyDisposition.Block ? "block-domain" : "reject-domain",
                    evaluation.MatchedRuleId);
                Assert.Same(evaluation.ActiveGeneration!.Snapshot, evaluation.Snapshot);
                observedFingerprints.TryAdd(evaluation.GenerationId!, 0);
                Thread.Yield();
            }
        })).ToArray();

        Task writer = Task.Run(() =>
        {
            start.SignalAndWait();
            try
            {
                for (int i = 0; i < 20; i++)
                {
                    PolicyDocument document = i % 2 == 0 ? rejectDocument : GateFixtures.BlockDomainDocument("concurrent-block");
                    EntryPolicyPublishResult result = provider.Publish(document);
                    Assert.True(result.Succeeded, GateFixtures.FormatDiagnostics(result.Diagnostics));
                    Thread.Sleep(1);
                }
            }
            finally
            {
                Volatile.Write(ref done, 1);
            }
        });

        await Task.WhenAll(readers.Append(writer));

        Assert.True(observedFingerprints.Count >= 2, "Readers should observe at least two coherent generations.");
        Assert.Equal(0, dispatcher.TcpCalls);
        Assert.Equal(0, dispatcher.UdpCalls);
    }
}
