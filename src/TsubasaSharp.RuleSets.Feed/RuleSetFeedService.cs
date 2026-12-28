using TsubasaSharp.RuleSets.Update;

namespace TsubasaSharp.RuleSets.Feed;

/// <summary>
/// Host-driven daily check of the public AirLane GitHub latest release. Verified JSON is converted
/// with the in-repo canonical v5 encoder and handed to the existing Update state machine for
/// validation, version checks, atomic commit and last-good rollback. No timer or daemon is created.
/// </summary>
public sealed class RuleSetFeedService : IDisposable
{
    private const long MaxUpdateManifestBytes = 1024 * 1024;
    private static readonly Uri InMemoryFeedUri = new("https://feed.invalid/manifest.json");
    private static readonly string[] CatalogIds = RuleSetCatalog.SetIds.ToArray();

    private readonly RuleSetBundleStore _store;
    private readonly RuleSetFeedOptions _options;
    private readonly TimeProvider _time;
    private readonly Random _random;
    private readonly RuleSetFeedHttpTransport _transport;
    private readonly RuleSetFeedStateStore _stateStore;
    private readonly Uri _releaseMetadataUri;
    private readonly string _downloadBase;
    private readonly SemaphoreSlim _gate = new(1, 1);
    private bool _disposed;

    public RuleSetFeedService(RuleSetBundleStore store, RuleSetFeedOptions? options = null, TimeProvider? timeProvider = null)
        : this(store, options ?? new RuleSetFeedOptions(), timeProvider ?? TimeProvider.System, Random.Shared, null, null)
    {
    }

    /// <summary>Uses a caller-owned HttpClient. The caller must disable automatic redirects or the final-URI guard rejects them.</summary>
    public RuleSetFeedService(RuleSetBundleStore store, RuleSetFeedOptions options, HttpClient httpClient, TimeProvider? timeProvider = null)
        : this(store, options, timeProvider ?? TimeProvider.System, Random.Shared, httpClient, null)
    {
    }

    internal RuleSetFeedService(RuleSetBundleStore store, RuleSetFeedOptions options, TimeProvider? timeProvider, HttpMessageHandler? handler, Random? random)
        : this(store, options, timeProvider ?? TimeProvider.System, random ?? Random.Shared, null, handler)
    {
    }

    private RuleSetFeedService(RuleSetBundleStore store, RuleSetFeedOptions options, TimeProvider time, Random random, HttpClient? httpClient, HttpMessageHandler? handler)
    {
        ArgumentNullException.ThrowIfNull(store);
        ArgumentNullException.ThrowIfNull(options);
        ArgumentNullException.ThrowIfNull(time);
        ArgumentNullException.ThrowIfNull(random);
        options.Validate();
        if (!Equals(store.Limits, options.RuleSetLimits)) throw new ArgumentException("The store and feed options must use equal RuleSetLimits.", nameof(options));

        _store = store;
        _options = options;
        _time = time;
        _random = random;
        _stateStore = new RuleSetFeedStateStore(store.RootPath);
        _releaseMetadataUri = new Uri("https://api.github.com/repos/" + options.Repository + "/releases/latest");
        _downloadBase = "https://github.com/" + options.Repository + "/releases/download/";
        _transport = handler is not null
            ? new RuleSetFeedHttpTransport(options, time, handler)
            : httpClient is not null
                ? new RuleSetFeedHttpTransport(options, time, httpClient)
                : new RuleSetFeedHttpTransport(options, time);
    }

    /// <summary>Durable scheduling state. It contains no path, URL, response body or credential.</summary>
    public RuleSetFeedState State => _stateStore.State;
    public DateTimeOffset? NextEarliestCheckAt => State.NextEarliestCheckAt;
    internal TimeProvider Clock => _time;

    /// <summary>Returns null when the persisted next-check time has not arrived. The host calls this from its own timer or startup.</summary>
    public Task<RuleSetFeedResult?> CheckIfDueAsync(CancellationToken cancellationToken = default) =>
        RunSerializedAsync(onlyIfDue: true, cancellationToken);

    /// <summary>Runs one check regardless of the daily gate. Only this class writes the feed's own state.</summary>
    public async Task<RuleSetFeedResult> CheckAndApplyAsync(CancellationToken cancellationToken = default)
    {
        RuleSetFeedResult? result = await RunSerializedAsync(onlyIfDue: false, cancellationToken).ConfigureAwait(false);
        return result ?? throw new InvalidOperationException("The feed check did not produce a result.");
    }

    private async Task<RuleSetFeedResult?> RunSerializedAsync(bool onlyIfDue, CancellationToken cancellationToken)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            if (onlyIfDue)
            {
                DateTimeOffset now = _time.GetUtcNow();
                if (_stateStore.State.NextEarliestCheckAt is { } due && now < due) return null;
            }
            return await RunAttemptAsync(cancellationToken).ConfigureAwait(false);
        }
        finally { _gate.Release(); }
    }

    private async Task<RuleSetFeedResult> RunAttemptAsync(CancellationToken cancellationToken)
    {
        DateTimeOffset at = _time.GetUtcNow();
        FeedAttemptOutcome outcome;
        try { outcome = await PerformAsync(at, cancellationToken).ConfigureAwait(false); }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            await RecordCancelledAsync(at).ConfigureAwait(false);
            throw;
        }
        catch (RuleSetFeedException ex) { return await RecordFailureAsync(ex.Reason, ex.Message, at).ConfigureAwait(false); }
        catch (RuleSetUpdateFormatException ex) { return await RecordFailureAsync(RuleSetFeedReasonMap.FromUpdate(ex.Reason), ex.Message, at).ConfigureAwait(false); }
        catch (RuleSetBundleException ex) { return await RecordFailureAsync(RuleSetFeedReasonMap.FromUpdate(ex.Reason), ex.Message, at).ConfigureAwait(false); }
        catch (Exception ex)
        {
            return await RecordFailureAsync(RuleSetFeedReason.InternalError, "Unexpected feed error: " + ex.GetType().Name + ".", at).ConfigureAwait(false);
        }
        return await RecordSuccessAsync(outcome, at).ConfigureAwait(false);
    }

    private async Task<FeedAttemptOutcome> PerformAsync(DateTimeOffset startedAt, CancellationToken cancellationToken)
    {
        RuleSetFeedState state = _stateStore.State;
        FeedHttpGetResult metadata = await _transport.GetAsync(_releaseMetadataUri, state.MetadataETag, _options.MaxMetadataBytes, "release metadata", cancellationToken).ConfigureAwait(false);
        if (metadata.NotModified)
        {
            RuleSetBundleDescriptor? active = _store.State.Current;
            if (state.LastBundleVersion is long lastVersion && active is not null && active.BundleVersion == lastVersion)
            {
                return new FeedAttemptOutcome
                {
                    Status = RuleSetFeedStatus.NoUpdate,
                    Reason = RuleSetFeedReason.NotModified304,
                    Detail = "GitHub release metadata is unchanged.",
                    MetadataETag = state.MetadataETag,
                    ReleaseTag = state.LastReleaseTag,
                    BundleVersion = state.LastBundleVersion ?? active.BundleVersion,
                    SourceManifestSha256 = state.LastSourceManifestSha256,
                    BundleManifestSha256 = active.ManifestSha256,
                    ActiveBundle = active,
                };
            }

            // The stored ETag belongs to a release that is no longer the active bundle (for
            // example after RollbackAsync). Do not turn that 304 into a success or skip
            // Update's rollback/replay check: fetch metadata unconditionally and run the
            // normal candidate pipeline.
            metadata = await _transport.GetAsync(_releaseMetadataUri, null, _options.MaxMetadataBytes, "release metadata", cancellationToken).ConfigureAwait(false);
        }

        byte[] metadataBytes = metadata.Body ?? throw new RuleSetFeedException(RuleSetFeedReason.InvalidRelease, "GitHub returned no release metadata.");
        GitHubRelease release = GitHubReleaseParser.Parse(metadataBytes);
        if (release.Draft || release.Prerelease)
            throw new RuleSetFeedException(RuleSetFeedReason.InvalidRelease, "The latest GitHub release is a draft or prerelease.");
        if (!RuleSetFeedTag.TryParse(release.TagName, out RuleSetFeedTag tag))
            throw new RuleSetFeedException(RuleSetFeedReason.UnsupportedTag, "The latest release tag is not a supported vYYYYMMDD version.");

        DateTimeOffset now = _time.GetUtcNow();
        if (release.PublishedAt > now + _options.MaxPublishedAtSkew)
            throw new RuleSetFeedException(RuleSetFeedReason.PublishedInFuture, "The latest release is published too far in the future.");

        long bundleVersion = tag.BundleVersion;
        RuleSetBundleDescriptor? current = _store.State.Current;
        if (current is not null && bundleVersion < current.BundleVersion)
            throw new RuleSetFeedException(RuleSetFeedReason.VersionDowngrade, "The latest release is older than the active bundle.");

        GitHubReleaseAsset manifestAsset = RequireAsset(release, "manifest.json");
        if (manifestAsset.Sha256 is null)
            throw new RuleSetFeedException(RuleSetFeedReason.InvalidRelease, "The GitHub release manifest asset has no sha256 digest.");
        if (manifestAsset.Size <= 0 || manifestAsset.Size > _options.MaxManifestBytes)
            throw new RuleSetFeedException(RuleSetFeedReason.ResponseTooLarge, "The upstream manifest asset exceeds the configured size limit.");

        var jsonAssets = new Dictionary<string, GitHubReleaseAsset>(StringComparer.Ordinal);
        long declaredSourceBytes = 0;
        try
        {
            foreach (string id in CatalogIds)
            {
                string assetName = id + ".json";
                if (!release.Assets.TryGetValue(assetName, out GitHubReleaseAsset? asset))
                    throw new RuleSetFeedException(RuleSetFeedReason.MissingAsset, "The latest release is missing the JSON asset for " + id + ".");
                if (asset.Sha256 is null)
                    throw new RuleSetFeedException(RuleSetFeedReason.InvalidRelease, "A GitHub release rule set asset has no sha256 digest.");
                if (asset.Size <= 0)
                    throw new RuleSetFeedException(RuleSetFeedReason.InvalidRelease, "A GitHub release rule set asset is empty.");
                if (asset.Size > _options.MaxSourceSetBytes)
                    throw new RuleSetFeedException(RuleSetFeedReason.SetTooLarge, "A source JSON rule set exceeds the configured size limit.");
                declaredSourceBytes = checked(declaredSourceBytes + asset.Size);
                jsonAssets.Add(id, asset);
            }
        }
        catch (OverflowException) { throw new RuleSetFeedException(RuleSetFeedReason.TotalBytesExceeded, "The source rule set sizes overflow."); }
        if (declaredSourceBytes > _options.MaxTotalSourceBytes)
            throw new RuleSetFeedException(RuleSetFeedReason.TotalBytesExceeded, "The source JSON bundle exceeds the configured total size limit.");

        string escapedTag = Uri.EscapeDataString(release.TagName);
        Uri manifestUri = new(_downloadBase + escapedTag + "/manifest.json");
        FeedHttpGetResult manifestFetch = await _transport.GetAsync(manifestUri, null, _options.MaxManifestBytes, "upstream manifest", cancellationToken).ConfigureAwait(false);
        byte[] manifestBytes = manifestFetch.Body ?? throw new RuleSetFeedException(RuleSetFeedReason.InvalidManifest, "GitHub returned no upstream manifest.");
        VerifyAssetBytes(manifestBytes, manifestAsset, "upstream manifest");
        UpstreamRuleSetManifest upstreamManifest = UpstreamRuleSetManifestParser.Parse(manifestBytes);

        var upstreamSets = new Dictionary<string, UpstreamRuleSet>(StringComparer.Ordinal);
        foreach (UpstreamRuleSet set in upstreamManifest.Sets)
        {
            if (!upstreamSets.TryAdd(set.Id, set)) throw new RuleSetFeedException(RuleSetFeedReason.SetCatalogMismatch, "Upstream manifest contains a duplicate rule set id.");
        }
        if (upstreamSets.Count != RuleSetCatalog.ExpectedSetCount)
            throw new RuleSetFeedException(RuleSetFeedReason.SetCatalogMismatch, "Upstream manifest must contain exactly the fixed 16 rule set ids.");

        foreach (string id in CatalogIds)
        {
            if (!upstreamSets.TryGetValue(id, out UpstreamRuleSet? upstreamSet) || !jsonAssets.TryGetValue(id, out GitHubReleaseAsset? jsonAsset))
                throw new RuleSetFeedException(RuleSetFeedReason.SetCatalogMismatch, "Upstream manifest and release assets do not cover the fixed 16-set catalog.");
            if (!string.Equals(upstreamSet.JsonSha256, jsonAsset.Sha256, StringComparison.Ordinal))
                throw new RuleSetFeedException(RuleSetFeedReason.HashMismatch, "The upstream manifest json hash does not match the GitHub release digest for rule set " + id + ".");
        }

        var sources = new Dictionary<string, byte[]>(StringComparer.Ordinal);
        foreach (string id in CatalogIds)
        {
            GitHubReleaseAsset asset = jsonAssets[id];
            Uri sourceUri = new(_downloadBase + escapedTag + "/" + id + ".json");
            FeedHttpGetResult sourceFetch = await _transport.GetAsync(sourceUri, null, _options.MaxSourceSetBytes, "rule set source", cancellationToken).ConfigureAwait(false);
            byte[] source = sourceFetch.Body ?? throw new RuleSetFeedException(RuleSetFeedReason.IncompleteDownload, "GitHub returned no rule set source body.");
            VerifyAssetBytes(source, asset, "rule set source " + id);
            sources.Add(id, source);
        }

        RuleSetFeedConversion conversion = RuleSetFeedConverter.Convert(manifestBytes, upstreamManifest, sources, release.TagName, bundleVersion, release.PublishedAt, _options);
        RuleSetUpdateOptions updateOptions = BuildUpdateOptions();
        using var inMemory = new InMemoryFeedHandler(conversion.UpdateManifestBytes, conversion.Sets);
        using var updateService = new RuleSetUpdateService(_store, updateOptions, _time, inMemory, _random);
        RuleSetUpdateResult updateResult = await updateService.CheckAndApplyAsync(cancellationToken).ConfigureAwait(false);

        if (updateResult.Status == RuleSetUpdateStatus.Cancelled)
        {
            if (cancellationToken.IsCancellationRequested) throw new OperationCanceledException(cancellationToken);
            throw new RuleSetFeedException(RuleSetFeedReason.Cancelled, updateResult.Detail);
        }
        if (updateResult.Status == RuleSetUpdateStatus.Failed)
            throw new RuleSetFeedException(RuleSetFeedReasonMap.FromUpdate(updateResult.Reason), updateResult.Detail);

        RuleSetFeedStatus status = updateResult.Status == RuleSetUpdateStatus.Updated ? RuleSetFeedStatus.Updated : RuleSetFeedStatus.NoUpdate;
        RuleSetFeedReason reason = RuleSetFeedReasonMap.FromUpdate(updateResult.Reason);
        if (reason == RuleSetFeedReason.None)
            reason = status == RuleSetFeedStatus.Updated ? RuleSetFeedReason.Updated : RuleSetFeedReason.AlreadyCurrent;

        return new FeedAttemptOutcome
        {
            Status = status,
            Reason = reason,
            Detail = updateResult.Detail,
            ReleaseTag = release.TagName,
            BundleVersion = bundleVersion,
            SourceManifestSha256 = FeedHex.Sha256(manifestBytes),
            BundleManifestSha256 = conversion.BundleManifestSha256,
            MetadataETag = metadata.ETag,
            UpdateResult = updateResult,
            ActiveBundle = updateResult.ActiveBundle ?? _store.State.Current,
        };
    }

    private RuleSetUpdateOptions BuildUpdateOptions() => new()
    {
        FeedUri = InMemoryFeedUri,
        ExpectedSource = _options.ExpectedSource,
        ExpectedChannel = _options.ExpectedChannel,
        ClientVersion = _options.ClientVersion,
        RequestTimeout = _options.RequestTimeout,
        MaxRedirects = 0,
        MaxManifestBytes = MaxUpdateManifestBytes,
        MaxSetBytes = _options.MaxConvertedSetBytes,
        MaxTotalBytes = _options.MaxTotalConvertedBytes,
        RuleSetLimits = _options.RuleSetLimits,
        Retry = new RuleSetUpdateRetryPolicy { MaxAttempts = 1 },
        Schedule = _options.Schedule,
        PinnedPublisherKeys = Array.Empty<RuleSetPublisherKey>(),
        RequireSignedManifest = false,
        MaxPublishedAtSkew = _options.MaxPublishedAtSkew,
        RuleCountGuard = _options.RuleCountGuard,
    };

    private async Task<RuleSetFeedResult> RecordSuccessAsync(FeedAttemptOutcome outcome, DateTimeOffset at)
    {
        string detail = TrimDetail(outcome.Detail);
        RuleSetFeedState old = _stateStore.State;
        var attempt = new RuleSetFeedAttempt(at, outcome.Status, outcome.Reason, detail, outcome.ReleaseTag, outcome.BundleVersion, outcome.SourceManifestSha256);
        RuleSetFeedState nextState = old with
        {
            MetadataETag = outcome.MetadataETag,
            LastReleaseTag = outcome.ReleaseTag ?? old.LastReleaseTag,
            LastBundleVersion = outcome.BundleVersion ?? old.LastBundleVersion,
            LastSourceManifestSha256 = outcome.SourceManifestSha256 ?? old.LastSourceManifestSha256,
            LastSuccessAt = at,
            ConsecutiveFailures = 0,
            LastAttempt = attempt,
            NextEarliestCheckAt = at + _options.Schedule.ComputeDelay(0, _random),
        };
        var result = new RuleSetFeedResult
        {
            Status = outcome.Status,
            Reason = outcome.Reason,
            Detail = detail,
            ReleaseTag = outcome.ReleaseTag,
            BundleVersion = outcome.BundleVersion,
            SourceManifestSha256 = outcome.SourceManifestSha256,
            BundleManifestSha256 = outcome.BundleManifestSha256 ?? _store.State.Current?.ManifestSha256,
            At = at,
            UpdateResult = outcome.UpdateResult,
            ActiveBundle = outcome.ActiveBundle ?? _store.State.Current,
        };
        try { await _stateStore.SaveAsync(nextState, CancellationToken.None).ConfigureAwait(false); }
        catch (RuleSetFeedException ex) when (ex.Reason == RuleSetFeedReason.StateWriteError)
        {
            return result with { Status = RuleSetFeedStatus.Failed, Reason = RuleSetFeedReason.StateWriteError, Detail = "The feed state could not be persisted after a successful check: " + TrimDetail(ex.Message) };
        }
        return result;
    }

    private async Task<RuleSetFeedResult> RecordFailureAsync(RuleSetFeedReason reason, string detail, DateTimeOffset at)
    {
        string trimmed = TrimDetail(detail);
        RuleSetFeedState old = _stateStore.State;
        int failures = old.ConsecutiveFailures >= 1_000_000 ? 1_000_000 : old.ConsecutiveFailures + 1;
        DateTimeOffset next = at + _options.Schedule.ComputeDelay(failures, _random);
        var attempt = new RuleSetFeedAttempt(at, RuleSetFeedStatus.Failed, reason, trimmed);
        RuleSetFeedState nextState = old with
        {
            ConsecutiveFailures = failures,
            LastAttempt = attempt,
            NextEarliestCheckAt = next,
        };
        var result = new RuleSetFeedResult
        {
            Status = RuleSetFeedStatus.Failed,
            Reason = reason,
            Detail = trimmed,
            At = at,
            ActiveBundle = _store.State.Current,
            BundleVersion = _store.State.Current?.BundleVersion,
            BundleManifestSha256 = _store.State.Current?.ManifestSha256,
        };
        try { await _stateStore.SaveAsync(nextState, CancellationToken.None).ConfigureAwait(false); }
        catch (RuleSetFeedException ex) when (ex.Reason == RuleSetFeedReason.StateWriteError)
        {
            return result with { Reason = RuleSetFeedReason.StateWriteError, Detail = "The feed check failed and its state could not be persisted: " + TrimDetail(ex.Message) };
        }
        return result;
    }

    private async Task RecordCancelledAsync(DateTimeOffset at)
    {
        RuleSetFeedState old = _stateStore.State;
        var attempt = new RuleSetFeedAttempt(at, RuleSetFeedStatus.Cancelled, RuleSetFeedReason.Cancelled, "The feed check was cancelled.");
        try { await _stateStore.SaveAsync(old with { LastAttempt = attempt }, CancellationToken.None).ConfigureAwait(false); }
        catch (RuleSetFeedException) { }
        catch (OperationCanceledException) { }
    }

    private static GitHubReleaseAsset RequireAsset(GitHubRelease release, string name)
    {
        return release.Assets.TryGetValue(name, out GitHubReleaseAsset? asset)
            ? asset
            : throw new RuleSetFeedException(RuleSetFeedReason.MissingAsset, "The latest release is missing a required asset: " + name + ".");
    }

    private static void VerifyAssetBytes(byte[] body, GitHubReleaseAsset asset, string description)
    {
        if (body.LongLength != asset.Size)
            throw new RuleSetFeedException(RuleSetFeedReason.SizeMismatch, "The downloaded " + description + " size does not match the GitHub release asset size.");
        if (asset.Sha256 is null || !string.Equals(FeedHex.Sha256(body), asset.Sha256, StringComparison.Ordinal))
            throw new RuleSetFeedException(RuleSetFeedReason.HashMismatch, "The downloaded " + description + " sha256 does not match the GitHub release asset digest.");
    }

    private static string TrimDetail(string? detail)
    {
        string text = string.IsNullOrWhiteSpace(detail) ? "No detail." : detail.Trim();
        if (text.Length > 500) text = text[..500];
        char[] chars = text.ToCharArray();
        for (int i = 0; i < chars.Length; i++)
        {
            if (char.IsControl(chars[i])) chars[i] = ' ';
        }
        return new string(chars);
    }

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;
        _transport.Dispose();
        _gate.Dispose();
    }

    private sealed record FeedAttemptOutcome
    {
        public required RuleSetFeedStatus Status { get; init; }
        public required RuleSetFeedReason Reason { get; init; }
        public required string Detail { get; init; }
        public string? ReleaseTag { get; init; }
        public long? BundleVersion { get; init; }
        public string? SourceManifestSha256 { get; init; }
        public string? BundleManifestSha256 { get; init; }
        public string? MetadataETag { get; init; }
        public RuleSetUpdateResult? UpdateResult { get; init; }
        public RuleSetBundleDescriptor? ActiveBundle { get; init; }
    }
}
