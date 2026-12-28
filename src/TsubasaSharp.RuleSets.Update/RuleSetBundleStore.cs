using TsubasaSharp.RuleSets;

namespace TsubasaSharp.RuleSets.Update;

/// <summary>Builtin manifest bytes plus the 16 compiled v5 set files used to initialize a store.</summary>
public sealed record RuleSetBundleSource
{
    public required byte[] ManifestJson { get; init; }
    public required IReadOnlyDictionary<string, byte[]> Sets { get; init; }
}

/// <summary>A fully validated bundle (manifest + all 16 compiled rule sets).</summary>
public sealed record RuleSetBundle
{
    public required RuleSetBundleDescriptor Descriptor { get; init; }
    public required RuleSetUpdateManifest Manifest { get; init; }
    public required IReadOnlyList<CompiledRuleSet> Sets { get; init; }
    public required byte[] ManifestJson { get; init; }
}

/// <summary>
/// Local, atomic on-disk bundle store. Layout: state.json, bundles/&lt;bundleId&gt;/manifest.json and
/// 16 *.srs files, plus a staging directory. There is one writer per root. State files contain
/// no absolute paths. The store is not a scheduler and performs no network access itself.
/// </summary>
public sealed class RuleSetBundleStore
{
    private readonly string _root;
    private readonly string _statePath;
    private readonly string _bundlesPath;
    private readonly string _stagingPath;
    private readonly RuleSetLimits _limits;
    private readonly object _stateLock = new();
    private volatile RuleSetUpdateState _state;

    public RuleSetBundleStore(string rootPath, RuleSetLimits? limits = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(rootPath);
        _root = Path.GetFullPath(rootPath);
        _statePath = Path.Combine(_root, "state.json");
        _bundlesPath = Path.Combine(_root, "bundles");
        _stagingPath = Path.Combine(_root, "staging");
        _limits = limits ?? RuleSetLimits.Default;
        Directory.CreateDirectory(_root);
        Directory.CreateDirectory(_bundlesPath);
        Directory.CreateDirectory(_stagingPath);
        _state = ReadStateFile(_statePath);
        CleanupStaging();
    }

    /// <summary>The local root. This value is an API property and is never written into state JSON.</summary>
    public string RootPath => _root;
    public RuleSetLimits Limits => _limits;
    public RuleSetUpdateState State => _state;

    /// <summary>
    /// Reads the persisted state without creating the store directory, creating its layout,
    /// cleaning staging or opening any writer. This is the read-only path for check/config
    /// inspection. A missing state file yields <see cref="RuleSetUpdateState.Empty"/>.
    /// </summary>
    public static RuleSetUpdateState ReadStateReadOnly(string rootPath)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(rootPath);
        return ReadStateFile(Path.Combine(Path.GetFullPath(rootPath), "state.json"));
    }

    private static RuleSetUpdateState ReadStateFile(string path)
    {
        if (!File.Exists(path)) return RuleSetUpdateState.Empty;
        try { return RuleSetUpdateStateCodec.Parse(File.ReadAllBytes(path)); }
        catch (RuleSetUpdateFormatException ex) { throw new RuleSetBundleException(RuleSetUpdateReason.StateReadError, "Persisted update state is invalid: " + ex.Message, ex); }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { throw new RuleSetBundleException(RuleSetUpdateReason.StateReadError, "Persisted update state could not be read.", ex); }
    }

    private void CleanupStaging()
    {
        try
        {
            foreach (string entry in Directory.EnumerateFileSystemEntries(_stagingPath))
            {
                try
                {
                    if (Directory.Exists(entry)) Directory.Delete(entry, recursive: true);
                    else File.Delete(entry);
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }
    }

    private static async Task WriteFileDurableAsync(string path, ReadOnlyMemory<byte> data, CancellationToken cancellationToken)
    {
        await using var stream = new FileStream(path, FileMode.CreateNew, FileAccess.Write, FileShare.None, 81_920,
            FileOptions.Asynchronous | FileOptions.WriteThrough);
        await stream.WriteAsync(data, cancellationToken).ConfigureAwait(false);
        await stream.FlushAsync(cancellationToken).ConfigureAwait(false);
        stream.Flush(flushToDisk: true);
    }

    internal async Task<RuleSetUpdateState> UpdateStateAsync(Func<RuleSetUpdateState, RuleSetUpdateState> mutation, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(mutation);
        RuleSetUpdateState next;
        lock (_stateLock) next = mutation(_state);
        byte[] json;
        try { json = RuleSetUpdateStateCodec.Serialize(next); }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            throw new RuleSetBundleException(RuleSetUpdateReason.StateWriteError, "Update state could not be serialized.", ex);
        }

        string temporary = Path.Combine(_root, "state.json.tmp-" + Guid.NewGuid().ToString("N"));
        try
        {
            await WriteFileDurableAsync(temporary, json, cancellationToken).ConfigureAwait(false);
            File.Move(temporary, _statePath, overwrite: true);
        }
        catch (OperationCanceledException)
        {
            TryDeleteFile(temporary);
            throw;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            TryDeleteFile(temporary);
            throw new RuleSetBundleException(RuleSetUpdateReason.StateWriteError, "Update state could not be persisted.", ex);
        }

        lock (_stateLock) _state = next;
        return next;
    }

    private static void TryDeleteFile(string path)
    {
        try { if (File.Exists(path)) File.Delete(path); } catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }
    }

    private static void TryDeleteDirectory(string path)
    {
        try { if (Directory.Exists(path)) Directory.Delete(path, recursive: true); } catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }
    }

    private static void ValidateSource(RuleSetBundleSource source)
    {
        if (source.ManifestJson is null || source.ManifestJson.Length == 0) throw new ArgumentException("Builtin manifest bytes are required.", nameof(source));
        if (source.Sets is null) throw new ArgumentException("Builtin rule set bytes are required.", nameof(source));
    }

    /// <summary>
    /// Validates and installs the builtin bundle on first use, then seeds current=builtin. Calling
    /// again with the same manifest is idempotent and never resets an accepted update.
    /// </summary>
    public async Task<RuleSetBundle> InitializeBuiltinAsync(RuleSetBundleSource source, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(source);
        ValidateSource(source);
        RuleSetUpdateManifest manifest;
        try { manifest = RuleSetUpdateManifestParser.Parse(source.ManifestJson); }
        catch (RuleSetUpdateFormatException ex) { throw new RuleSetBundleException(ex.Reason, ex.Message, ex); }
        string manifestSha = RuleSetBundleValidator.HashHex(source.ManifestJson);
        RuleSetBundleDescriptor descriptor = manifest.ToDescriptor(manifestSha);
        CompiledRuleSet[] compiled;
        try { compiled = RuleSetBundleValidator.Validate(manifest, source.Sets, _limits); }
        catch (RuleSetUpdateFormatException ex) { throw new RuleSetBundleException(ex.Reason, ex.Message, ex); }

        RuleSetUpdateState existing = _state;
        if (existing.Builtin is not null)
        {
            if (!RuleSetBundleDescriptorComparer.Same(existing.Builtin, descriptor))
                throw new RuleSetBundleException(RuleSetUpdateReason.BundleInvalid, "The store already has a different builtin bundle.");
            return await LoadDescriptorAsync(existing.Builtin, cancellationToken).ConfigureAwait(false);
        }
        if (existing.Current is not null)
            throw new RuleSetBundleException(RuleSetUpdateReason.BundleInvalid, "The store has a current bundle but no builtin bundle.");

        try { await WriteBundleDirectoryAsync(manifest, source.ManifestJson, source.Sets, descriptor, cancellationToken).ConfigureAwait(false); }
        catch (RuleSetBundleException ex) { throw new RuleSetBundleException(ex.Reason, ex.Message, ex); }
        catch (OperationCanceledException) { throw; }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            throw new RuleSetBundleException(RuleSetUpdateReason.StateWriteError, "Builtin bundle files could not be written.", ex);
        }

        await UpdateStateAsync(s => s with
        {
            Builtin = descriptor,
            Current = descriptor,
            Previous = null,
            RolledBackFrom = null,
            ManifestETag = null,
            ConsecutiveFailures = 0,
            LastAttempt = null,
            LastSuccess = null,
            NextEarliestAttemptAt = null,
        }, cancellationToken).ConfigureAwait(false);
        PruneBundles();
        return new RuleSetBundle { Descriptor = descriptor, Manifest = manifest, Sets = compiled, ManifestJson = source.ManifestJson };
    }

    private async Task WriteBundleDirectoryAsync(
        RuleSetUpdateManifest manifest, byte[] manifestBytes, IReadOnlyDictionary<string, byte[]> sets,
        RuleSetBundleDescriptor descriptor, CancellationToken cancellationToken)
    {
        string destination = Path.Combine(_bundlesPath, descriptor.BundleId);
        if (Directory.Exists(destination))
        {
            // A directory can be left behind by a crash after move and before state save.
            // It is reused only after full manifest, hash, size, v5 compile and rule-count validation.
            await LoadDescriptorAsync(descriptor, cancellationToken).ConfigureAwait(false);
            return;
        }

        string staging = Path.Combine(_stagingPath, Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(staging);
        try
        {
            await WriteFileDurableAsync(Path.Combine(staging, "manifest.json"), manifestBytes, cancellationToken).ConfigureAwait(false);
            foreach (RuleSetUpdateSet set in manifest.Sets)
            {
                await WriteFileDurableAsync(Path.Combine(staging, set.FileName), sets[set.Id], cancellationToken).ConfigureAwait(false);
            }
            Directory.Move(staging, destination);
        }
        catch
        {
            TryDeleteDirectory(staging);
            throw;
        }
    }

    private async Task<RuleSetBundle> LoadDescriptorAsync(RuleSetBundleDescriptor descriptor, CancellationToken cancellationToken)
    {
        string directory = Path.Combine(_bundlesPath, descriptor.BundleId);
        if (!Directory.Exists(directory)) throw new RuleSetBundleException(RuleSetUpdateReason.BundleInvalid, "The bundle directory is missing.");
        byte[] manifestBytes;
        try { manifestBytes = await File.ReadAllBytesAsync(Path.Combine(directory, "manifest.json"), cancellationToken).ConfigureAwait(false); }
        catch (OperationCanceledException) { throw; }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { throw new RuleSetBundleException(RuleSetUpdateReason.BundleInvalid, "Bundle manifest bytes could not be read.", ex); }
        string manifestSha = RuleSetBundleValidator.HashHex(manifestBytes);
        if (!string.Equals(manifestSha, descriptor.ManifestSha256, StringComparison.Ordinal))
            throw new RuleSetBundleException(RuleSetUpdateReason.BundleInvalid, "Stored manifest SHA-256 does not match the state descriptor.");

        RuleSetUpdateManifest manifest;
        try { manifest = RuleSetUpdateManifestParser.Parse(manifestBytes); }
        catch (RuleSetUpdateFormatException ex) { throw new RuleSetBundleException(ex.Reason, "Stored bundle manifest is invalid: " + ex.Message, ex); }
        RuleSetBundleDescriptor recreated = manifest.ToDescriptor(manifestSha);
        if (!RuleSetBundleDescriptorComparer.Same(descriptor, recreated))
            throw new RuleSetBundleException(RuleSetUpdateReason.BundleInvalid, "Stored manifest does not match the state descriptor.");

        var sets = new Dictionary<string, byte[]>(StringComparer.Ordinal);
        foreach (RuleSetUpdateSet set in manifest.Sets)
        {
            try { sets.Add(set.Id, await File.ReadAllBytesAsync(Path.Combine(directory, set.FileName), cancellationToken).ConfigureAwait(false)); }
            catch (OperationCanceledException) { throw; }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { throw new RuleSetBundleException(RuleSetUpdateReason.BundleInvalid, "A bundle set file could not be read.", ex); }
        }

        CompiledRuleSet[] compiled;
        try { compiled = RuleSetBundleValidator.Validate(manifest, sets, _limits); }
        catch (RuleSetUpdateFormatException ex) { throw new RuleSetBundleException(ex.Reason, ex.Message, ex); }
        return new RuleSetBundle { Descriptor = recreated, Manifest = manifest, Sets = compiled, ManifestJson = manifestBytes };
    }

    internal async Task<RuleSetBundleDescriptor> CommitVerifiedAsync(
        RuleSetUpdateManifest manifest, byte[] manifestBytes, IReadOnlyDictionary<string, byte[]> sets,
        DateTimeOffset now, CancellationToken cancellationToken)
    {
        string manifestSha = RuleSetBundleValidator.HashHex(manifestBytes);
        RuleSetBundleDescriptor descriptor = manifest.ToDescriptor(manifestSha);
        await WriteBundleDirectoryAsync(manifest, manifestBytes, sets, descriptor, cancellationToken).ConfigureAwait(false);
        await UpdateStateAsync(s => s with
        {
            Current = descriptor,
            Previous = s.Current,
            RolledBackFrom = null,
            LastSuccess = new RuleSetUpdateLastSuccess(now, descriptor.BundleVersion, manifestSha),
            ConsecutiveFailures = 0,
        }, cancellationToken).ConfigureAwait(false);
        PruneBundles();
        return descriptor;
    }

    private void PruneBundles()
    {
        RuleSetUpdateState state = _state;
        var keep = new HashSet<string>(StringComparer.Ordinal);
        if (state.Builtin is not null) keep.Add(state.Builtin.BundleId);
        if (state.Current is not null) keep.Add(state.Current.BundleId);
        if (state.Previous is not null) keep.Add(state.Previous.BundleId);
        string[] directories;
        try { directories = Directory.GetDirectories(_bundlesPath); }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { return; }
        foreach (string directory in directories)
        {
            if (keep.Contains(Path.GetFileName(directory))) continue;
            TryDeleteDirectory(directory);
        }
    }

    /// <summary>
    /// Loads the verified active bundle. If current fails manifest/hash/size/v5/rule-count
    /// validation, it falls back to previous, then builtin, and persists that choice so a crash
    /// cannot silently resurrect the rejected bytes. Throws when no verified bundle exists.
    /// </summary>
    public async Task<RuleSetBundle> LoadActiveAsync(CancellationToken cancellationToken = default)
    {
        RuleSetUpdateState snapshot = _state;
        if (snapshot.Builtin is null) throw new RuleSetBundleException(RuleSetUpdateReason.BundleInvalid, "No builtin bundle has been initialized.");

        RuleSetBundle? active = await TryLoadAsync(snapshot.Current, cancellationToken).ConfigureAwait(false);
        if (active is not null) return active;

        RuleSetBundle? previous = await TryLoadAsync(snapshot.Previous, cancellationToken).ConfigureAwait(false);
        if (previous is not null)
        {
            await UpdateStateAsync(s => s with
            {
                Current = s.Previous,
                Previous = null,
                RolledBackFrom = s.Current ?? s.RolledBackFrom,
            }, cancellationToken).ConfigureAwait(false);
            PruneBundles();
            return previous;
        }

        RuleSetBundle? builtin = await TryLoadAsync(snapshot.Builtin, cancellationToken).ConfigureAwait(false);
        if (builtin is not null)
        {
            bool needsStateChange = !RuleSetBundleDescriptorComparer.Same(snapshot.Current, snapshot.Builtin) || snapshot.Previous is not null;
            if (needsStateChange)
            {
                await UpdateStateAsync(s => s with
                {
                    Current = s.Builtin,
                    Previous = null,
                    RolledBackFrom = s.Current ?? s.RolledBackFrom,
                }, cancellationToken).ConfigureAwait(false);
                PruneBundles();
            }
            return builtin;
        }

        throw new RuleSetBundleException(RuleSetUpdateReason.BundleInvalid, "No verified builtin, current or previous bundle is available.");
    }

    private async Task<RuleSetBundle?> TryLoadAsync(RuleSetBundleDescriptor? descriptor, CancellationToken cancellationToken)
    {
        if (descriptor is null) return null;
        try { return await LoadDescriptorAsync(descriptor, cancellationToken).ConfigureAwait(false); }
        catch (OperationCanceledException) { throw; }
        catch (Exception ex) when (ex is not OutOfMemoryException) { return null; }
    }

    /// <summary>Shows the local, manual rollback delta (current -> previous) without mutating anything.</summary>
    public RuleSetBundleDiff? DescribeRollback()
    {
        RuleSetUpdateState state = _state;
        if (state.Current is null || state.Previous is null) return null;
        return CreateDiff(state.Current, state.Previous);
    }

    internal static RuleSetBundleDiff CreateDiff(RuleSetBundleDescriptor from, RuleSetBundleDescriptor to)
    {
        var sets = new List<RuleSetBundleSetDiff>(RuleSetCatalog.ExpectedSetCount);
        foreach (string id in RuleSetCatalog.SetIds)
        {
            RuleSetBundleSetSummary oldSet = from.Sets.First(s => string.Equals(s.Id, id, StringComparison.Ordinal));
            RuleSetBundleSetSummary newSet = to.Sets.First(s => string.Equals(s.Id, id, StringComparison.Ordinal));
            sets.Add(new RuleSetBundleSetDiff(id, oldSet.Rules, newSet.Rules, newSet.Bytes - oldSet.Bytes, !string.Equals(oldSet.Sha256, newSet.Sha256, StringComparison.Ordinal)));
        }
        return new RuleSetBundleDiff(from, to, sets);
    }

    /// <summary>
    /// Manual local rollback: verifies previous then atomically makes it current and remembers the
    /// abandoned version so the automatic updater will reject that same version as a replay.
    /// Requires a prior validated upgrade. Rollback never downloads anything.
    /// </summary>
    public async Task<RuleSetBundle> RollbackAsync(CancellationToken cancellationToken = default)
    {
        RuleSetUpdateState state = _state;
        if (state.Previous is null) throw new RuleSetBundleException(RuleSetUpdateReason.NoPreviousBundle, "There is no previous bundle to roll back to.");
        if (state.Current is null) throw new RuleSetBundleException(RuleSetUpdateReason.NoPreviousBundle, "There is no current bundle to roll back from.");
        RuleSetBundle previous;
        try { previous = await LoadDescriptorAsync(state.Previous, cancellationToken).ConfigureAwait(false); }
        catch (OperationCanceledException) { throw; }
        catch (Exception ex) when (ex is RuleSetBundleException or RuleSetUpdateFormatException or IOException or UnauthorizedAccessException)
        {
            throw new RuleSetBundleException(RuleSetUpdateReason.BundleInvalid, "The previous bundle failed validation; the active bundle was not changed.", ex);
        }
        await UpdateStateAsync(s =>
        {
            if (s.Previous is null || !RuleSetBundleDescriptorComparer.Same(s.Previous, previous.Descriptor))
                throw new RuleSetBundleException(RuleSetUpdateReason.NoPreviousBundle, "The previous bundle changed before rollback could be committed.");
            return s with { Current = s.Previous, Previous = null, RolledBackFrom = s.Current };
        }, cancellationToken).ConfigureAwait(false);
        PruneBundles();
        return previous;
    }
}

internal static class RuleSetBundleDescriptorComparer
{
    public static bool Same(RuleSetBundleDescriptor? left, RuleSetBundleDescriptor? right)
    {
        if (ReferenceEquals(left, right)) return true;
        if (left is null || right is null) return false;
        if (left.BundleId != right.BundleId || left.BundleVersion != right.BundleVersion || left.ManifestSha256 != right.ManifestSha256
            || left.PublishedAt != right.PublishedAt || left.SetCount != right.SetCount || left.TotalBytes != right.TotalBytes
            || left.TotalRules != right.TotalRules || left.Source != right.Source || left.Channel != right.Channel
            || left.Sets.Count != right.Sets.Count) return false;
        for (int i = 0; i < left.Sets.Count; i++)
        {
            RuleSetBundleSetSummary a = left.Sets[i];
            RuleSetBundleSetSummary? b = right.Sets.FirstOrDefault(s => string.Equals(s.Id, a.Id, StringComparison.Ordinal));
            if (b is null || a.Bytes != b.Bytes || a.Rules != b.Rules || a.Sha256 != b.Sha256) return false;
        }
        return true;
    }
}
