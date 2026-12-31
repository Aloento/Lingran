using System.Text;
using System.Text.Json;

namespace TsubasaSharp.Nodes.Tests;

public sealed class SnapshotTests
{
    private static readonly DateTimeOffset Start = new(2025, 7, 1, 12, 0, 0, TimeSpan.Zero);

    private static Ts1SnapshotStore NewStore(TempDirectory temp, TimeProvider? timeProvider = null)
        => new(Path.Combine(temp.Path, "snapshots"), timeProvider);

    private static async Task<Ts1SnapshotException> ExpectCode(Func<Task> operation, string code)
    {
        Ts1SnapshotException error = await Assert.ThrowsAsync<Ts1SnapshotException>(operation);
        Assert.Equal(code, error.Code);
        Assert.Equal($"TS1 snapshot operation failed ({code}).", error.Message);
        return error;
    }

    [Fact]
    public async Task Preview_is_read_only_then_confirm_appends_immutable_versions()
    {
        using var temp = new TempDirectory();
        var clock = new MutableTimeProvider(Start);
        Ts1SnapshotStore store = NewStore(temp, clock);
        Assert.Null(await store.GetCurrentAsync());
        Assert.Empty(await store.ListAsync());

        Ts1NodeManifest manifest1 = TestData.Manifest(
            TestData.Node("node-a"),
            TestData.Node("node-b", region: "us-east"));
        Ts1PolicyBinding binding1 = TestData.Binding("policy-rev-1");
        Ts1SnapshotPreview preview1 = await store.ProposeAsync(manifest1, binding1, "first note");

        Assert.Null(preview1.BaseSnapshot);
        Assert.Null(preview1.BaseSequence);
        Assert.Equal(1, preview1.Sequence);
        Assert.Equal(1, preview1.Candidate.Sequence);
        Assert.Null(preview1.Candidate.PreviousSequence);
        Assert.Equal(Start, preview1.Candidate.CreatedAtUtc);
        Assert.Equal("first note", preview1.Candidate.Note);
        Assert.Equal(binding1, preview1.Candidate.PolicyBinding);
        Assert.Equal(64, preview1.Candidate.ChecksumSha256.Length);
        Assert.Equal(new[] { "node-a", "node-b" }, preview1.Comparison.AddedNodes.Select(node => node.Id).ToArray());
        Assert.Empty(preview1.Comparison.RemovedNodes);
        Assert.Empty(preview1.Comparison.ChangedNodes);
        Assert.Equal(0, preview1.Comparison.UnchangedNodeCount);
        Assert.True(preview1.Comparison.PolicyBindingChanged);
        Assert.True(preview1.HasChanges);
        Assert.Null(preview1.RollbackTarget);
        Assert.False(preview1.IsRollback);
        Assert.Null(await store.GetCurrentAsync());
        Assert.Empty(await store.ListAsync());
        Assert.Empty(Directory.EnumerateFiles(store.DirectoryPath, "snapshot-*.json"));

        Ts1Snapshot first = await store.ConfirmAsync(preview1);
        Assert.Equal(1, first.Sequence);
        Assert.Equal(preview1.Candidate.ChecksumSha256, first.ChecksumSha256);
        Assert.Equal(Start, first.CreatedAtUtc);
        string firstPath = Path.Combine(store.DirectoryPath, "snapshot-00000001.json");
        Assert.True(File.Exists(firstPath));
        string persisted = await File.ReadAllTextAsync(firstPath);
        Assert.DoesNotContain(TestData.Token(0), persisted, StringComparison.Ordinal);
        Assert.DoesNotContain("synthetic-subscription-route-token", persisted, StringComparison.Ordinal);
        Assert.DoesNotContain("\"credentials\"", persisted, StringComparison.Ordinal);
        await ExpectCode(() => store.ConfirmAsync(preview1), "sequence_conflict");

        clock.Advance(TimeSpan.FromMinutes(5));
        Ts1NodeManifest manifest2 = TestData.Manifest(
            TestData.Node("node-a", displayName: "Renamed node a"),
            TestData.Node("node-c", region: "ap-east"));
        Ts1PolicyBinding binding2 = TestData.Binding("policy-rev-2");
        Ts1SnapshotPreview preview2 = await store.ProposeAsync(manifest2, binding2, "second note");
        Assert.Equal(1, preview2.BaseSequence);
        Assert.Equal(first.ChecksumSha256, preview2.BaseSnapshot!.ChecksumSha256);
        Assert.Equal(2, preview2.Sequence);
        Assert.Equal(1, preview2.Candidate.PreviousSequence);
        Assert.Equal(clock.UtcNow, preview2.Candidate.CreatedAtUtc);
        Assert.Equal(new[] { "node-c" }, preview2.Comparison.AddedNodes.Select(node => node.Id).ToArray());
        Assert.Equal(new[] { "node-b" }, preview2.Comparison.RemovedNodes.Select(node => node.Id).ToArray());
        Ts1ChangedNode changed = Assert.Single(preview2.Comparison.ChangedNodes);
        Assert.Equal("node-a", changed.NodeId);
        Assert.Equal(new[] { "displayName" }, changed.ChangedFields.ToArray());
        Assert.Equal("Node node-a", changed.Before.DisplayName);
        Assert.Equal("Renamed node a", changed.After.DisplayName);
        Assert.Equal(0, preview2.Comparison.UnchangedNodeCount);
        Assert.True(preview2.Comparison.PolicyBindingChanged);
        Assert.Equal(1, (await store.GetCurrentAsync())!.Sequence);

        Ts1Snapshot second = await store.ConfirmAsync(preview2);
        IReadOnlyList<Ts1Snapshot> versions = await store.ListAsync();
        Assert.Equal(2, versions.Count);
        Assert.Equal(new[] { 1, 2 }, versions.Select(snapshot => snapshot.Sequence).ToArray());
        Assert.Equal(first.ChecksumSha256, versions[0].ChecksumSha256);
        Assert.Equal("first note", versions[0].Note);
        Assert.Equal(second.ChecksumSha256, versions[1].ChecksumSha256);
        Assert.Equal("second note", versions[1].Note);
        Assert.Equal(1, versions[1].PreviousSequence);

        Ts1SnapshotComparison diff = await store.CompareAsync(1, 2);
        Assert.Equal(1, diff.Before!.Sequence);
        Assert.Equal(2, diff.After.Sequence);
        Assert.Equal("node-c", Assert.Single(diff.AddedNodes).Id);
        Assert.Equal("node-b", Assert.Single(diff.RemovedNodes).Id);
        Assert.Equal("node-a", Assert.Single(diff.ChangedNodes).NodeId);
        Assert.True(diff.PolicyBindingChanged);
        Assert.True(diff.HasChanges);
        Ts1SnapshotComparison fromEmpty = await store.CompareWithEmptyAsync(2);
        Assert.Null(fromEmpty.Before);
        Assert.Equal(new[] { "node-a", "node-c" }, fromEmpty.AddedNodes.Select(node => node.Id).ToArray());
        Assert.True(fromEmpty.PolicyBindingChanged);
        Assert.True(fromEmpty.HasChanges);

        Ts1SnapshotPreview noContentChange = await store.ProposeAsync(manifest2, binding2, "note only");
        Assert.Equal(3, noContentChange.Sequence);
        Assert.False(noContentChange.Comparison.HasChanges);
        Assert.False(noContentChange.HasChanges);
        Assert.Equal(2, (await store.GetCurrentAsync())!.Sequence);
        Assert.DoesNotContain(Directory.EnumerateFiles(store.DirectoryPath), path => path.EndsWith(".tmp", StringComparison.Ordinal));
    }

    [Fact]
    public async Task ProposeRollback_previews_exact_old_content_and_confirm_appends_a_new_version()
    {
        using var temp = new TempDirectory();
        var clock = new MutableTimeProvider(Start);
        Ts1SnapshotStore store = NewStore(temp, clock);
        Ts1NodeManifest manifest1 = TestData.Manifest(TestData.Node("node-a"));
        Ts1NodeManifest manifest2 = TestData.Manifest(
            TestData.Node("node-a", displayName: "Changed"),
            TestData.Node("node-b", region: "us-east"));
        Ts1PolicyBinding binding1 = TestData.Binding("policy-rev-1");
        Ts1PolicyBinding binding2 = TestData.Binding("policy-rev-2");
        Ts1Snapshot first = await store.ConfirmAsync(await store.ProposeAsync(manifest1, binding1, "v1"));
        clock.Advance(TimeSpan.FromMinutes(1));
        Ts1Snapshot second = await store.ConfirmAsync(await store.ProposeAsync(manifest2, binding2, "v2"));
        clock.Advance(TimeSpan.FromMinutes(1));

        Ts1SnapshotPreview rollback = await store.ProposeRollbackAsync(1, "restored");
        Assert.Equal(2, rollback.BaseSequence);
        Assert.Equal(3, rollback.Sequence);
        Assert.Equal(2, rollback.Candidate.PreviousSequence);
        Assert.True(rollback.IsRollback);
        Assert.Equal(1, rollback.RollbackTarget);
        Assert.Equal("restored", rollback.Candidate.Note);
        Assert.Equal(manifest1.Nodes, rollback.Candidate.Manifest.Nodes);
        Assert.Equal(binding1, rollback.Candidate.PolicyBinding);
        Assert.Equal(clock.UtcNow, rollback.Candidate.CreatedAtUtc);
        Assert.True(rollback.HasChanges);
        Assert.Equal(2, (await store.GetCurrentAsync())!.Sequence);
        Assert.Equal(2, (await store.ListAsync()).Count);

        Ts1Snapshot third = await store.ConfirmAsync(rollback);
        Assert.Equal(3, third.Sequence);
        Assert.Equal(1, third.RollbackTarget);
        IReadOnlyList<Ts1Snapshot> all = await store.ListAsync();
        Assert.Equal(new[] { 1, 2, 3 }, all.Select(snapshot => snapshot.Sequence).ToArray());
        Assert.Equal(first.ChecksumSha256, all[0].ChecksumSha256);
        Assert.Equal(second.ChecksumSha256, all[1].ChecksumSha256);
        Assert.Equal(third.ChecksumSha256, all[2].ChecksumSha256);
        Assert.Equal(manifest1.Nodes, all[2].Manifest.Nodes);
        Assert.Equal(binding1, all[2].PolicyBinding);
        Assert.Equal(2, all[2].PreviousSequence);
        Assert.Null(all[0].RollbackTarget);
        Assert.Null(all[1].RollbackTarget);

        Ts1SnapshotComparison restored = Ts1SnapshotComparison.Compare(all[0], all[2]);
        Assert.False(restored.HasChanges);
        Assert.False(restored.PolicyBindingChanged);
        Assert.Empty(restored.AddedNodes);
        Assert.Empty(restored.RemovedNodes);
        Assert.Empty(restored.ChangedNodes);
        Assert.Equal(manifest1.Count, restored.UnchangedNodeCount);

        await ExpectCode(() => store.ProposeRollbackAsync(3), "rollback_target_current");
        await ExpectCode(() => store.ProposeRollbackAsync(4), "not_found");
        await ExpectCode(() => store.ProposeRollbackAsync(99), "not_found");
        await Assert.ThrowsAsync<ArgumentOutOfRangeException>(() => store.ProposeRollbackAsync(0));
        Assert.Equal(3, (await store.GetCurrentAsync())!.Sequence);
    }

    [Fact]
    public void Snapshot_codec_round_trips_deterministically_and_rejects_tampering_without_echoing_values()
    {
        Ts1NodeManifest manifest = TestData.Manifest(
            TestData.Node("node-a", "Node node-a", "eu-west", "cred-main", null, 443, null, "quic", "t1"),
            TestData.Node("node-b", region: "us-east"));
        Ts1PolicyBinding binding = TestData.Binding("policy-rev-2");
        var snapshot = new Ts1Snapshot(2, 1, Start, manifest, binding, "local note", 1);
        byte[] bytes = Ts1SnapshotCodec.SerializeUtf8(snapshot);
        Ts1Snapshot parsed = Ts1SnapshotCodec.ParseUtf8(bytes);
        Assert.Equal(snapshot.Sequence, parsed.Sequence);
        Assert.Equal(snapshot.PreviousSequence, parsed.PreviousSequence);
        Assert.Equal(snapshot.CreatedAtUtc, parsed.CreatedAtUtc);
        Assert.Equal(manifest.Nodes, parsed.Manifest.Nodes);
        Assert.Equal(binding, parsed.PolicyBinding);
        Assert.Equal("local note", parsed.Note);
        Assert.Equal(1, parsed.RollbackTarget);
        Assert.Equal(snapshot.ChecksumSha256, parsed.ChecksumSha256);
        Assert.Equal(bytes, Ts1SnapshotCodec.SerializeUtf8(parsed));
        string json = Encoding.UTF8.GetString(bytes);
        Assert.Equal(json, Ts1SnapshotCodec.Serialize(parsed));
        Assert.Contains("\"format\":\"ts1-snapshot\"", json);
        Assert.DoesNotContain(TestData.Token(0), json, StringComparison.Ordinal);
        Assert.DoesNotContain("synthetic-subscription-route-token", json, StringComparison.Ordinal);
        using (JsonDocument document = JsonDocument.Parse(json))
        {
            string[] rootFields = document.RootElement.EnumerateObject().Select(property => property.Name).ToArray();
            Assert.DoesNotContain("credentials", rootFields);
            Assert.DoesNotContain("token", rootFields);
            Assert.DoesNotContain("subscriptionUrl", rootFields);
            Assert.DoesNotContain("headers", rootFields);
        }

        const string display = "\"Node node-a\"";
        Assert.Contains(display, json, StringComparison.Ordinal);
        string tampered = json.Replace(display, "\"Node node-z\"", StringComparison.Ordinal);
        Assert.NotEqual(json, tampered);
        Ts1FormatException tamper = Assert.Throws<Ts1FormatException>(() => Ts1SnapshotCodec.Parse(tampered));
        Assert.Equal("snapshot_checksum_mismatch", tamper.Code);
        Assert.Equal("$.checksumSha256", tamper.Path);

        string unknownField = json.Insert(json.Length - 1, ",\"rawSecretField\":\"synthetic-secret-value\"");
        Ts1FormatException unknown = Assert.Throws<Ts1FormatException>(() => Ts1SnapshotCodec.Parse(unknownField));
        Assert.Equal("unknown_field", unknown.Code);
        Assert.Equal("$", unknown.Path);
        Assert.DoesNotContain("rawSecretField", unknown.Message, StringComparison.Ordinal);
        Assert.DoesNotContain("synthetic-secret-value", unknown.Message, StringComparison.Ordinal);

        string wrongVersion = json.Replace("\"version\":1", "\"version\":2", StringComparison.Ordinal);
        Assert.NotEqual(json, wrongVersion);
        Ts1FormatException version = Assert.Throws<Ts1FormatException>(() => Ts1SnapshotCodec.Parse(wrongVersion));
        Assert.Equal("unsupported_version", version.Code);
        Assert.Equal("$.version", version.Path);

        string badChecksum = json.Replace(snapshot.ChecksumSha256, new string('g', 64), StringComparison.Ordinal);
        Ts1FormatException checksum = Assert.Throws<Ts1FormatException>(() => Ts1SnapshotCodec.Parse(badChecksum));
        Assert.Equal("invalid_checksum", checksum.Code);
        Assert.Equal("$.checksumSha256", checksum.Path);
    }

    [Fact]
    public void Snapshot_constructor_rejects_broken_sequence_and_rollback_links()
    {
        Ts1NodeManifest manifest = TestData.Manifest(TestData.Node("node-a"));
        Ts1FormatException previous = Assert.Throws<Ts1FormatException>(
            () => new Ts1Snapshot(2, null, Start, manifest, null, null, null));
        Assert.Equal("invalid_previous_sequence", previous.Code);
        Assert.Equal("$.previousSequence", previous.Path);
        Ts1FormatException previousWrong = Assert.Throws<Ts1FormatException>(
            () => new Ts1Snapshot(3, 1, Start, manifest, null, null, null));
        Assert.Equal("invalid_previous_sequence", previousWrong.Code);
        Ts1FormatException sequence = Assert.Throws<Ts1FormatException>(
            () => new Ts1Snapshot(0, null, Start, manifest, null, null, null));
        Assert.Equal("invalid_sequence", sequence.Code);
        Ts1FormatException rollback = Assert.Throws<Ts1FormatException>(
            () => new Ts1Snapshot(2, 1, Start, manifest, null, null, 2));
        Assert.Equal("invalid_rollback_target", rollback.Code);
        Assert.Equal("$.rollbackTarget", rollback.Path);
    }

    [Fact]
    public void Snapshot_comparison_tracks_all_changed_fields_and_policy_binding_only()
    {
        Ts1NodeManifest original = TestData.Manifest(
            TestData.Node("node-a", "Node node-a", "eu-west", "cred-main", "a.nodes.example.test", 443, null, "quic", "t1"),
            TestData.Node("node-b", region: "us-east"));
        Ts1PolicyBinding binding = TestData.Binding("policy-rev-1");
        var first = new Ts1Snapshot(1, null, Start, original, binding, "one", null);
        var sameContentNewMetadata = new Ts1Snapshot(2, 1, Start.AddMinutes(1), original, binding, "two", null);
        var metadataOnly = Ts1SnapshotComparison.Compare(first, sameContentNewMetadata);
        Assert.False(metadataOnly.HasChanges);
        Assert.False(metadataOnly.PolicyBindingChanged);
        Assert.Equal(original.Count, metadataOnly.UnchangedNodeCount);
        var withoutBinding = new Ts1Snapshot(3, 2, Start.AddMinutes(2), original, null, "three", 1);
        var bindingOnly = Ts1SnapshotComparison.Compare(sameContentNewMetadata, withoutBinding);
        Assert.True(bindingOnly.PolicyBindingChanged);
        Assert.True(bindingOnly.HasChanges);
        Assert.Empty(bindingOnly.AddedNodes);
        Assert.Empty(bindingOnly.RemovedNodes);
        Assert.Empty(bindingOnly.ChangedNodes);
        Assert.Equal(original.Count, bindingOnly.UnchangedNodeCount);

        Ts1Node changedNode = new(
            "node-a",
            "Renamed node-a",
            new Ts1Endpoint("new.nodes.example.test", 8443, "sni.example.test"),
            "cred-other",
            "us-east",
            new[] { "t1", "quic" });
        Ts1NodeManifest changed = TestData.Manifest(changedNode, TestData.Node("node-c"));
        var fourth = new Ts1Snapshot(4, 3, Start.AddMinutes(3), changed, null, null, null);
        Ts1SnapshotComparison comparison = Ts1SnapshotComparison.Compare(withoutBinding, fourth);
        Assert.Equal(new[] { "node-c" }, comparison.AddedNodes.Select(node => node.Id).ToArray());
        Assert.Equal(new[] { "node-b" }, comparison.RemovedNodes.Select(node => node.Id).ToArray());
        Ts1ChangedNode changedResult = Assert.Single(comparison.ChangedNodes);
        Assert.Equal("node-a", changedResult.NodeId);
        Assert.Equal(
            new[] { "displayName", "region", "credentialId", "endpoint", "carriers" },
            changedResult.ChangedFields.ToArray());
        Assert.Equal(original.Nodes[0], changedResult.Before);
        Assert.Equal(changedNode, changedResult.After);
        Assert.False(comparison.PolicyBindingChanged);
        Assert.True(comparison.HasChanges);
        Assert.Equal(0, comparison.UnchangedNodeCount);
        Ts1SnapshotComparison fromEmpty = Ts1SnapshotComparison.Compare(null, first);
        Assert.Equal(2, fromEmpty.AddedNodes.Count);
        Assert.True(fromEmpty.PolicyBindingChanged);
        Assert.True(fromEmpty.HasChanges);
    }

    [Fact]
    public async Task Oversize_snapshot_is_rejected_before_confirmation_without_writing()
    {
        using var temp = new TempDirectory();
        Ts1SnapshotStore store = NewStore(temp);
        string host = new string('h', 63) + "." + new string('i', 63) + "." + new string('j', 63) + ".example.test";
        string[] carriers = Enumerable.Range(0, Ts1Limits.MaxCarriers)
            .Select(index => "c" + index.ToString(CultureInfo.InvariantCulture) + new string('a', 22))
            .ToArray();
        var nodes = new Ts1Node[Ts1Limits.MaxNodes];
        for (int index = 0; index < nodes.Length; index++)
        {
            nodes[index] = new Ts1Node(
                "node-" + index.ToString("D3", CultureInfo.InvariantCulture),
                new string('N', Ts1Limits.MaxDisplayNameLength),
                new Ts1Endpoint(host, 443),
                "cred-main",
                new string('r', Ts1Limits.MaxRegionLength),
                carriers);
        }

        Ts1NodeManifest manifest = Ts1NodeManifest.Create(nodes);
        Ts1SnapshotException error = await ExpectCode(
            () => store.ProposeAsync(manifest, TestData.Binding()), "snapshot_too_large");
        Assert.IsType<Ts1FormatException>(error.InnerException);
        Assert.Null(await store.GetCurrentAsync());
        Assert.Empty(await store.ListAsync());
        Assert.Empty(Directory.EnumerateFiles(store.DirectoryPath, "snapshot-*.json"));
    }

    [Fact]
    public async Task Foreign_and_stale_previews_are_rejected_without_writing()
    {
        using var temp = new TempDirectory();
        Ts1SnapshotStore store = NewStore(temp);
        Ts1SnapshotPreview firstPreview = await store.ProposeAsync(TestData.Manifest(TestData.Node("node-a")));
        Ts1SnapshotPreview stalePreview = await store.ProposeAsync(TestData.Manifest(TestData.Node("node-b")));
        Assert.Equal(1, firstPreview.Sequence);
        Assert.Equal(1, stalePreview.Sequence);
        Ts1Snapshot first = await store.ConfirmAsync(firstPreview);
        await ExpectCode(() => store.ConfirmAsync(stalePreview), "sequence_conflict");
        Ts1NodeManifest onlyCurrent = (await store.GetCurrentAsync())!.Manifest;
        Assert.Equal("node-a", Assert.Single(onlyCurrent.Nodes).Id);
        Assert.Equal(first.ChecksumSha256, (await store.GetCurrentAsync())!.ChecksumSha256);

        Ts1SnapshotStore otherStore = new(store.DirectoryPath);
        Ts1SnapshotPreview currentStorePreview = await store.ProposeAsync(TestData.Manifest(TestData.Node("node-c")));
        await ExpectCode(() => otherStore.ConfirmAsync(currentStorePreview), "preview_mismatch");
        Ts1SnapshotPreview otherStorePreview = await otherStore.ProposeAsync(TestData.Manifest(TestData.Node("node-d")));
        Assert.Equal(2, otherStorePreview.Sequence);
        await ExpectCode(() => store.ConfirmAsync(otherStorePreview), "preview_mismatch");
        Assert.Single(await store.ListAsync());
        Assert.Equal(1, (await store.GetCurrentAsync())!.Sequence);
        Assert.DoesNotContain(Directory.EnumerateFiles(store.DirectoryPath), path => path.EndsWith(".tmp", StringComparison.Ordinal));
    }

    [Fact]
    public async Task Concurrent_confirmations_of_same_base_allow_exactly_one_commit()
    {
        using var temp = new TempDirectory();
        Ts1SnapshotStore store = NewStore(temp);
        var previews = new Ts1SnapshotPreview[8];
        for (int index = 0; index < previews.Length; index++)
        {
            previews[index] = await store.ProposeAsync(TestData.Manifest(TestData.Node($"node-{index}")));
            Assert.Equal(1, previews[index].Sequence);
            Assert.Null(previews[index].BaseSequence);
        }

        var gate = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        var attempts = new Task<(Ts1Snapshot? Snapshot, string? Error)>[previews.Length];
        for (int index = 0; index < previews.Length; index++)
        {
            Ts1SnapshotPreview preview = previews[index];
            attempts[index] = Task.Run(async () =>
            {
                await gate.Task;
                try
                {
                    Ts1Snapshot written = await store.ConfirmAsync(preview);
                    return ((Ts1Snapshot?)written, (string?)null);
                }
                catch (Ts1SnapshotException error)
                {
                    return (null, error.Code);
                }
            });
        }

        gate.SetResult(true);
        (Ts1Snapshot? Snapshot, string? Error)[] outcomes = await Task.WhenAll(attempts);
        Ts1Snapshot winner = Assert.Single(outcomes, outcome => outcome.Snapshot is not null).Snapshot!;
        Assert.Equal(1, winner.Sequence);
        Assert.All(outcomes.Where(outcome => outcome.Snapshot is null), outcome => Assert.Equal("sequence_conflict", outcome.Error));
        Assert.Equal(1, (await store.GetCurrentAsync())!.Sequence);
        Ts1Snapshot only = Assert.Single(await store.ListAsync());
        Assert.Equal(winner.ChecksumSha256, only.ChecksumSha256);
        Assert.Single(Directory.EnumerateFiles(store.DirectoryPath, "snapshot-*.json"));
        Assert.DoesNotContain(Directory.EnumerateFiles(store.DirectoryPath), path => path.EndsWith(".tmp", StringComparison.Ordinal));
    }

    [Fact]
    public async Task Concurrent_propose_and_confirm_loops_keep_a_contiguous_valid_history()
    {
        using var temp = new TempDirectory();
        Ts1SnapshotStore store = NewStore(temp);
        const int workerCount = 6;
        const int roundsPerWorker = 3;
        Task[] workers = Enumerable.Range(0, workerCount).Select(worker => Task.Run(async () =>
        {
            for (int round = 0; round < roundsPerWorker; round++)
            {
                string id = $"worker-{worker}-round-{round}";
                while (true)
                {
                    Ts1SnapshotPreview preview = await store.ProposeAsync(
                        TestData.Manifest(TestData.Node(id)), TestData.Binding("policy-" + id));
                    try
                    {
                        await store.ConfirmAsync(preview);
                        break;
                    }
                    catch (Ts1SnapshotException error) when (error.Code == "sequence_conflict")
                    {
                        // Another writer won this optimistic round; re-read through ProposeAsync and retry.
                    }
                }
            }
        })).ToArray();
        await Task.WhenAll(workers);

        IReadOnlyList<Ts1Snapshot> snapshots = await store.ListAsync();
        Assert.Equal(workerCount * roundsPerWorker, snapshots.Count);
        var ids = new HashSet<string>(StringComparer.Ordinal);
        for (int index = 0; index < snapshots.Count; index++)
        {
            Ts1Snapshot snapshot = snapshots[index];
            Assert.Equal(index + 1, snapshot.Sequence);
            Assert.Equal<int?>(index == 0 ? null : index, snapshot.PreviousSequence);
            string id = Assert.Single(snapshot.Manifest.Nodes).Id;
            Assert.True(ids.Add(id), "Each worker round must be committed exactly once.");
            Ts1Snapshot reparsed = Ts1SnapshotCodec.ParseUtf8(Ts1SnapshotCodec.SerializeUtf8(snapshot));
            Assert.Equal(snapshot.ChecksumSha256, reparsed.ChecksumSha256);
        }
        Assert.Equal(workerCount * roundsPerWorker, ids.Count);
        Assert.Equal(snapshots.Count, Directory.EnumerateFiles(store.DirectoryPath, "snapshot-*.json").Count());
    }

    [Fact]
    public async Task Store_rejects_gaps_corrupted_and_tampered_files_instead_of_serving_partial_state()
    {
        using var temp = new TempDirectory();
        Ts1SnapshotStore store = NewStore(temp);
        Ts1Snapshot first = await store.ConfirmAsync(
            await store.ProposeAsync(TestData.Manifest(TestData.Node("node-a"))));
        string path1 = Path.Combine(store.DirectoryPath, "snapshot-00000001.json");
        string path3 = Path.Combine(store.DirectoryPath, "snapshot-00000003.json");
        byte[] valid = await File.ReadAllBytesAsync(path1);
        File.Copy(path1, path3);
        Ts1SnapshotException gap = await ExpectCode(() => store.GetCurrentAsync(), "corrupt");
        Assert.Null(gap.InnerException);
        await ExpectCode(() => store.ListAsync(), "corrupt");
        Assert.Null(await store.GetAsync(2));
        File.Delete(path3);
        Assert.Equal(1, (await store.GetCurrentAsync())!.Sequence);

        await File.WriteAllTextAsync(path1, "{\"format\":\"ts1-snapshot\"");
        Ts1SnapshotException truncated = await ExpectCode(() => store.GetCurrentAsync(), "corrupt");
        Assert.IsType<Ts1FormatException>(truncated.InnerException);
        await File.WriteAllBytesAsync(path1, valid);

        string json = Encoding.UTF8.GetString(valid);
        string tampered = json.Replace("\"Node node-a\"", "\"Node node-z\"", StringComparison.Ordinal);
        Assert.NotEqual(json, tampered);
        await File.WriteAllTextAsync(path1, tampered);
        Ts1SnapshotException checksum = await ExpectCode(() => store.GetCurrentAsync(), "corrupt");
        Ts1FormatException inner = Assert.IsType<Ts1FormatException>(checksum.InnerException);
        Assert.Equal("snapshot_checksum_mismatch", inner.Code);
        await File.WriteAllBytesAsync(path1, valid);
        Ts1Snapshot restored = Assert.IsType<Ts1Snapshot>(await store.GetCurrentAsync());
        Assert.Equal(first.ChecksumSha256, restored.ChecksumSha256);
    }

    [Fact]
    public async Task Orphaned_temp_files_and_stale_locks_are_ignored_and_cancelled_confirmation_writes_nothing()
    {
        using var temp = new TempDirectory();
        string directory = temp.Subdirectory("orphan-store");
        string orphanTemp = Path.Combine(directory, ".snapshot-00000001.json.0123456789abcdef.tmp");
        await File.WriteAllTextAsync(orphanTemp, "{partial");
        await File.WriteAllTextAsync(Path.Combine(directory, "snapshot-not-a-sequence.json"), "garbage");
        await File.WriteAllTextAsync(Path.Combine(directory, "unrelated.txt"), "garbage");
        await File.WriteAllBytesAsync(Path.Combine(directory, ".snapshot-store.lock"), Array.Empty<byte>());
        int filesBefore = Directory.EnumerateFiles(directory).Count();
        var clock = new MutableTimeProvider(Start);
        Ts1SnapshotStore store = new(directory, clock);
        Assert.Null(await store.GetCurrentAsync());
        Assert.Empty(await store.ListAsync());
        Ts1SnapshotPreview preview = await store.ProposeAsync(TestData.Manifest(TestData.Node("node-a")));
        Assert.Equal(1, preview.Sequence);

        using (var cancellation = new CancellationTokenSource())
        {
            cancellation.Cancel();
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => store.ConfirmAsync(preview, cancellation.Token));
        }

        Assert.Null(await store.GetCurrentAsync());
        Assert.False(File.Exists(Path.Combine(directory, "snapshot-00000001.json")));
        Assert.Equal(filesBefore, Directory.EnumerateFiles(directory).Count());
        Ts1Snapshot confirmed = await store.ConfirmAsync(preview);
        Assert.Equal(1, confirmed.Sequence);
        Assert.Equal(filesBefore + 1, Directory.EnumerateFiles(directory).Count());
        Assert.True(File.Exists(orphanTemp));
        Assert.True(File.Exists(Path.Combine(directory, "snapshot-not-a-sequence.json")));
        Assert.Equal(1, (await store.GetCurrentAsync())!.Sequence);
        Assert.Single(await store.ListAsync());
    }

    [Fact]
    public async Task Empty_store_and_invalid_arguments_fail_without_side_effects()
    {
        using var temp = new TempDirectory();
        Ts1SnapshotStore store = NewStore(temp);
        Assert.Null(await store.GetCurrentAsync());
        Assert.Empty(await store.ListAsync());
        Assert.Null(await store.GetAsync(1));
        await ExpectCode(() => store.ProposeRollbackAsync(1), "not_found");
        await ExpectCode(() => store.CompareAsync(1, 1), "not_found");
        await ExpectCode(() => store.CompareWithEmptyAsync(1), "not_found");
        await Assert.ThrowsAsync<ArgumentOutOfRangeException>(() => store.GetAsync(0));
        await Assert.ThrowsAsync<ArgumentOutOfRangeException>(() => store.ProposeRollbackAsync(0));
        await Assert.ThrowsAsync<ArgumentOutOfRangeException>(() => store.CompareAsync(0, 1));
        await Assert.ThrowsAsync<ArgumentOutOfRangeException>(() => store.CompareAsync(1, 0));
        await Assert.ThrowsAsync<ArgumentOutOfRangeException>(() => store.CompareWithEmptyAsync(0));
        await Assert.ThrowsAsync<ArgumentNullException>(() => store.ProposeAsync(null!));
        await Assert.ThrowsAsync<ArgumentNullException>(() => store.ConfirmAsync(null!));
        Ts1FormatException noteError = await Assert.ThrowsAsync<Ts1FormatException>(
            () => store.ProposeAsync(TestData.Manifest(TestData.Node("node-a")), note: new string('n', Ts1Limits.MaxNoteLength + 1)));
        Assert.Equal("$.note", noteError.Path);
        Assert.Null(await store.GetCurrentAsync());
        Assert.Empty(await store.ListAsync());
    }
}
