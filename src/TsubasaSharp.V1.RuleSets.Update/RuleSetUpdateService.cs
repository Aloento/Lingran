using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using TsubasaSharp.V1.RuleSets;

namespace TsubasaSharp.V1.RuleSets.Update;

/// <summary>
/// Client-side update coordinator. Call <see cref="CheckIfDueAsync"/> opportunistically from the
/// host (startup, resume, network change or its own timer) or <see cref="CheckAndApplyAsync"/>
/// directly. This class is NOT a background service and the library does not schedule or run
/// while the process is closed. Persisted state survives restarts and drives due checks/backoff.
/// </summary>
public sealed class RuleSetUpdateService : IDisposable
{
    private readonly RuleSetBundleStore _store;
    private readonly RuleSetUpdateOptions _options;
    private readonly TimeProvider _time;
    private readonly Random _random;
    private readonly UpdateHttpTransport _transport;
    private readonly Dictionary<string, ECDsa> _pinnedKeys;
    private readonly Version _clientVersion;
    private readonly SemaphoreSlim _gate = new(1, 1);
    private bool _disposed;

    /// <summary>Production constructor. TLS always uses platform trust; there is no way to inject a permissive handler here.</summary>
    public RuleSetUpdateService(RuleSetBundleStore store, RuleSetUpdateOptions options, TimeProvider? timeProvider = null)
        : this(store, options, timeProvider, null, null)
    {
    }

    /// <summary>Test seam: only this internal constructor can inject an HTTP handler (and deterministic random).</summary>
    internal RuleSetUpdateService(RuleSetBundleStore store, RuleSetUpdateOptions options, TimeProvider? timeProvider, HttpMessageHandler? testHandler, Random? random)
    {
        ArgumentNullException.ThrowIfNull(store);
        ArgumentNullException.ThrowIfNull(options);
        options.Validate();
        if (!Equals(store.Limits, options.RuleSetLimits)) throw new ArgumentException("The store and update options must use equal RuleSetLimits.", nameof(options));
        if (!RuleSetUpdateVersion.TryParse(options.ClientVersion, out Version clientVersion)) throw new ArgumentException("ClientVersion is invalid.", nameof(options));
        _store = store;
        _options = options;
        _time = timeProvider ?? TimeProvider.System;
        _random = random ?? Random.Shared;
        _clientVersion = clientVersion;
        _transport = new UpdateHttpTransport(options, _time, _random, testHandler);
        _pinnedKeys = new Dictionary<string, ECDsa>(StringComparer.Ordinal);
        try
        {
            foreach (RuleSetPublisherKey ruleSetKey in options.PinnedPublisherKeys)
            {
                _pinnedKeys.Add(ruleSetKey.KeyId, RuleSetUpdateOptions.ImportPinnedKey(ruleSetKey));
            }
        }
        catch
        {
            foreach (ECDsa key in _pinnedKeys.Values) key.Dispose();
            _pinnedKeys.Clear();
            _transport.Dispose();
            _gate.Dispose();
            throw;
        }
    }

    public RuleSetUpdateState State => _store.State;
    public RuleSetPublisherAuthentication PublisherAuthentication => _pinnedKeys.Count > 0 ? RuleSetPublisherAuthentication.PinnedEcdsaP256 : RuleSetPublisherAuthentication.TlsOnly;
    public DateTimeOffset? NextEarliestAttemptAt => _store.State.NextEarliestAttemptAt;

    /// <summary>
    /// Runs a check only when no next-earliest time is recorded or the injected clock has reached it.
    /// Returns null when the attempt is not yet due. Hosts call this from their own lifecycle/timer.
    /// </summary>
    public async Task<RuleSetUpdateResult?> CheckIfDueAsync(CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        RuleSetUpdateState state = _store.State;
        DateTimeOffset now = _time.GetUtcNow();
        if (state.NextEarliestAttemptAt is { } due && now < due) return null;
        return await CheckAndApplyAsync(cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Runs one serialized update attempt. Non-cancellation failures are returned as Failed results.</summary>
    public async Task<RuleSetUpdateResult> CheckAndApplyAsync(CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try { return await RunAttemptAsync(cancellationToken).ConfigureAwait(false); }
        finally { _gate.Release(); }
    }

    private async Task<RuleSetUpdateResult> RunAttemptAsync(CancellationToken cancellationToken)
    {
        DateTimeOffset startedAt = _time.GetUtcNow();
        long? candidateVersion = null;
        string? candidateSha = null;
        int? lastHttpStatus = null;
        try
        {
            cancellationToken.ThrowIfCancellationRequested();
            RuleSetUpdateState before = _store.State;
            HttpFetchResult manifestFetch = await _transport.FetchAsync(
                _options.FeedUri, before.ManifestETag, checked((int)_options.MaxManifestBytes), allowNotModified: true, cancellationToken).ConfigureAwait(false);
            lastHttpStatus = manifestFetch.StatusCode;
            if (!manifestFetch.Succeeded)
                return await FailAsync(manifestFetch.FailureReason, manifestFetch.Detail, manifestFetch.StatusCode, null, null).ConfigureAwait(false);
            if (manifestFetch.NotModified)
            {
                return await RecordNoUpdateAsync(RuleSetUpdateReason.NotModified304,
                    "The feed reported that the manifest is not modified (HTTP 304).", manifestFetch.StatusCode ?? 304,
                    manifestFetch.ETag ?? before.ManifestETag, null, null).ConfigureAwait(false);
            }

            byte[] wire = manifestFetch.Body ?? throw new RuleSetUpdateFormatException(RuleSetUpdateReason.IncompleteDownload, "The manifest response body was missing.");
            byte[] manifestBytes = VerifyManifestEnvelope(wire);
            RuleSetUpdateManifest manifest = RuleSetUpdateManifestParser.Parse(manifestBytes);
            candidateVersion = manifest.BundleVersion;
            string manifestSha = RuleSetBundleValidator.HashHex(manifestBytes);
            candidateSha = manifestSha;

            if (!string.Equals(manifest.Source, _options.ExpectedSource, StringComparison.Ordinal))
                throw new RuleSetUpdateFormatException(RuleSetUpdateReason.SourceMismatch, "Manifest source does not match the configured source.");
            if (!string.Equals(manifest.Channel, _options.ExpectedChannel, StringComparison.Ordinal))
                throw new RuleSetUpdateFormatException(RuleSetUpdateReason.ChannelMismatch, "Manifest channel does not match the configured channel.");
            if (manifest.PublishedAt > startedAt + _options.MaxPublishedAtSkew)
                throw new RuleSetUpdateFormatException(RuleSetUpdateReason.PublishedInFuture, "Manifest publishedAt is too far in the future.");
            if (_clientVersion.CompareTo(manifest.MinClientVersion) < 0)
                throw new RuleSetUpdateFormatException(RuleSetUpdateReason.ClientVersionTooOld, "This client version is below the manifest minClientVersion.");
            if (manifest.TotalBytes > _options.MaxTotalBytes)
                throw new RuleSetUpdateFormatException(RuleSetUpdateReason.TotalBytesExceeded, "Manifest totalBytes exceeds the configured limit.");
            foreach (RuleSetUpdateSet set in manifest.Sets)
            {
                if (set.Bytes > _options.MaxSetBytes)
                    throw new RuleSetUpdateFormatException(RuleSetUpdateReason.SetTooLarge, "Set '" + set.Id + "' exceeds MaxSetBytes.");
            }

            RuleSetBundleDescriptor? current = before.Current;
            if (current is not null && manifest.BundleVersion == current.BundleVersion)
            {
                if (string.Equals(manifestSha, current.ManifestSha256, StringComparison.Ordinal))
                {
                    return await RecordNoUpdateAsync(RuleSetUpdateReason.AlreadyCurrent, "The manifest matches the active bundle exactly.",
                        manifestFetch.StatusCode ?? 200, manifestFetch.ETag, manifest.BundleVersion, manifestSha).ConfigureAwait(false);
                }
                throw new RuleSetUpdateFormatException(RuleSetUpdateReason.SameVersionDifferentPayload, "The same bundleVersion is already installed with different manifest bytes.");
            }
            if (current is not null && manifest.BundleVersion < current.BundleVersion)
                throw new RuleSetUpdateFormatException(RuleSetUpdateReason.VersionDowngrade, "Manifest bundleVersion is lower than the active bundle.");
            if (before.RolledBackFrom is { } rolledBack)
            {
                if (manifest.BundleVersion < rolledBack.BundleVersion)
                    throw new RuleSetUpdateFormatException(RuleSetUpdateReason.VersionDowngrade, "Manifest bundleVersion is lower than a previously rolled-back bundle.");
                if (manifest.BundleVersion == rolledBack.BundleVersion)
                {
                    if (string.Equals(manifestSha, rolledBack.ManifestSha256, StringComparison.Ordinal))
                        throw new RuleSetUpdateFormatException(RuleSetUpdateReason.RolledBackVersionRejected, "This version was manually rolled back and will not be automatically reinstalled.");
                    throw new RuleSetUpdateFormatException(RuleSetUpdateReason.SameVersionDifferentPayload, "The rolled-back bundleVersion cannot be reused with different manifest bytes.");
                }
            }

            if (current is not null)
            {
                if (_options.RuleCountGuard.IsAbnormal(current.TotalRules, manifest.TotalRules))
                    throw new RuleSetUpdateFormatException(RuleSetUpdateReason.RuleCountAnomaly, "The manifest total rule count changed anomalously; update is paused.");
                foreach (RuleSetUpdateSet set in manifest.Sets)
                {
                    RuleSetBundleSetSummary? oldSet = null;
                    foreach (RuleSetBundleSetSummary candidate in current.Sets)
                    {
                        if (string.Equals(candidate.Id, set.Id, StringComparison.Ordinal)) { oldSet = candidate; break; }
                    }
                    if (oldSet is null) throw new RuleSetUpdateFormatException(RuleSetUpdateReason.SetCatalogMismatch, "The active bundle does not cover the fixed catalog.");
                    if (_options.RuleCountGuard.IsAbnormal(oldSet.Rules, set.Rules))
                        throw new RuleSetUpdateFormatException(RuleSetUpdateReason.RuleCountAnomaly, "Set '" + set.Id + "' rule count changed anomalously; update is paused.");
                }
            }

            var downloaded = new Dictionary<string, byte[]>(StringComparer.Ordinal);
            foreach (RuleSetUpdateSet set in manifest.Sets)
            {
                cancellationToken.ThrowIfCancellationRequested();
                Uri setUri = new(_options.FeedUri, set.FileName);
                int readLimit = checked((int)set.Bytes + 1);
                HttpFetchResult setFetch = await _transport.FetchAsync(setUri, null, readLimit, allowNotModified: false, cancellationToken).ConfigureAwait(false);
                lastHttpStatus = setFetch.StatusCode;
                if (!setFetch.Succeeded)
                    return await FailAsync(setFetch.FailureReason, setFetch.Detail, setFetch.StatusCode, candidateVersion, candidateSha).ConfigureAwait(false);
                if (setFetch.NotModified) throw new RuleSetUpdateFormatException(RuleSetUpdateReason.UnexpectedNotModified, "A set request returned HTTP 304 unexpectedly.");
                byte[] body = setFetch.Body ?? throw new RuleSetUpdateFormatException(RuleSetUpdateReason.IncompleteDownload, "A set response body was missing.");
                if (body.LongLength != set.Bytes)
                    throw new RuleSetUpdateFormatException(RuleSetUpdateReason.SizeMismatch, "Set '" + set.Id + "' byte length does not match the manifest.");
                downloaded.Add(set.Id, body);
            }

            cancellationToken.ThrowIfCancellationRequested();
            _ = RuleSetBundleValidator.Validate(manifest, downloaded, _options.RuleSetLimits);
            cancellationToken.ThrowIfCancellationRequested();

            DateTimeOffset commitAt = _time.GetUtcNow();
            RuleSetBundleDescriptor descriptor = await _store.CommitVerifiedAsync(manifest, manifestBytes, downloaded, commitAt, cancellationToken).ConfigureAwait(false);
            DateTimeOffset completedAt = _time.GetUtcNow();
            string detail = "Applied verified bundle v" + descriptor.BundleVersion.ToString(CultureInfo.InvariantCulture) + ".";
            var attempt = new RuleSetUpdateAttempt(completedAt, RuleSetUpdateStatus.Updated, RuleSetUpdateReason.Updated, detail, descriptor.BundleVersion);
            DateTimeOffset nextAt = completedAt + _options.Schedule.ComputeDelay(0, _random);
            try
            {
                await _store.UpdateStateAsync(s => s with
                {
                    LastAttempt = attempt,
                    NextEarliestAttemptAt = nextAt,
                    ManifestETag = manifestFetch.ETag ?? s.ManifestETag,
                }, CancellationToken.None).ConfigureAwait(false);
            }
            catch (Exception ex) when (ex is not OutOfMemoryException)
            {
                // The bundle switch is already durable. The next check will rewrite bookkeeping.
            }
            return new RuleSetUpdateResult
            {
                Status = RuleSetUpdateStatus.Updated,
                Reason = RuleSetUpdateReason.Updated,
                Detail = detail,
                ActiveBundle = _store.State.Current,
                CandidateVersion = descriptor.BundleVersion,
                CandidateManifestSha256 = descriptor.ManifestSha256,
                HttpStatusCode = manifestFetch.StatusCode,
                PublisherAuthentication = PublisherAuthentication,
                At = completedAt,
            };
        }
        catch (RuleSetUpdateFormatException ex)
        {
            return await FailAsync(ex.Reason, ex.Message, lastHttpStatus, candidateVersion, candidateSha).ConfigureAwait(false);
        }
        catch (RuleSetBundleException ex)
        {
            return await FailAsync(ex.Reason, ex.Message, lastHttpStatus, candidateVersion, candidateSha).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            await RecordCancelledAsync(candidateVersion).ConfigureAwait(false);
            throw;
        }
        catch (OperationCanceledException)
        {
            return await FailAsync(RuleSetUpdateReason.Timeout, "The update attempt timed out.", lastHttpStatus, candidateVersion, candidateSha).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            return await FailAsync(RuleSetUpdateReason.InternalError, "Unexpected update error: " + ex.GetType().Name, lastHttpStatus, candidateVersion, candidateSha).ConfigureAwait(false);
        }
    }

    private byte[] VerifyManifestEnvelope(byte[] wire)
    {
        try
        {
            using JsonDocument document = StrictJson.Parse(wire);
            JsonElement root = document.RootElement;
            StrictJson.RequireObject(root, "Update document");
            if (!root.TryGetProperty("schema", out JsonElement schemaElement) || schemaElement.ValueKind != JsonValueKind.String)
                throw new RuleSetUpdateFormatException(RuleSetUpdateReason.InvalidManifest, "Update document schema field is missing or invalid.");
            string schema = schemaElement.GetString()!;
            if (string.Equals(schema, RuleSetUpdateEnvelopeCodec.Schema, StringComparison.Ordinal))
            {
                RuleSetUpdateEnvelope envelope = RuleSetUpdateEnvelopeCodec.Parse(wire);
                if (_pinnedKeys.Count == 0) throw new RuleSetUpdateFormatException(RuleSetUpdateReason.UnknownSigningKey, "A signed manifest was received but no publisher key is pinned.");
                if (!_pinnedKeys.TryGetValue(envelope.KeyId, out ECDsa? key)) throw new RuleSetUpdateFormatException(RuleSetUpdateReason.UnknownSigningKey, "Envelope keyId is not a pinned publisher key.");
                bool verified;
                try { verified = key.VerifyData(envelope.Payload, envelope.Signature, HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation); }
                catch (CryptographicException ex) { throw new RuleSetUpdateFormatException(RuleSetUpdateReason.InvalidSignature, "Envelope signature could not be verified.", ex); }
                if (!verified) throw new RuleSetUpdateFormatException(RuleSetUpdateReason.InvalidSignature, "Envelope signature verification failed.");
                if (envelope.Payload.Length > _options.MaxManifestBytes) throw new RuleSetUpdateFormatException(RuleSetUpdateReason.ResponseTooLarge, "Signed manifest payload exceeds MaxManifestBytes.");
                return envelope.Payload;
            }
            if (string.Equals(schema, RuleSetUpdateManifest.CurrentSchema, StringComparison.Ordinal))
            {
                if (_pinnedKeys.Count > 0) throw new RuleSetUpdateFormatException(RuleSetUpdateReason.MissingSignature, "A publisher key is pinned, so only a signed envelope is accepted.");
                return wire;
            }
            throw new RuleSetUpdateFormatException(RuleSetUpdateReason.UnknownManifestSchema, "Update document schema is not supported.");
        }
        catch (StrictJsonException ex)
        {
            throw new RuleSetUpdateFormatException(RuleSetUpdateReason.InvalidManifest, ex.Message, ex);
        }
    }

    private async Task<RuleSetUpdateResult> RecordNoUpdateAsync(
        RuleSetUpdateReason reason, string detail, int httpStatus, string? etag, long? candidateVersion, string? candidateSha)
    {
        DateTimeOffset at = _time.GetUtcNow();
        string safeDetail = SanitizeDetail(detail);
        await _store.UpdateStateAsync(s => s with
        {
            LastAttempt = new RuleSetUpdateAttempt(at, RuleSetUpdateStatus.NoUpdate, reason, safeDetail, candidateVersion),
            ConsecutiveFailures = 0,
            ManifestETag = etag ?? s.ManifestETag,
            NextEarliestAttemptAt = at + _options.Schedule.ComputeDelay(0, _random),
        }, CancellationToken.None).ConfigureAwait(false);
        return new RuleSetUpdateResult
        {
            Status = RuleSetUpdateStatus.NoUpdate,
            Reason = reason,
            Detail = safeDetail,
            ActiveBundle = _store.State.Current,
            CandidateVersion = candidateVersion,
            CandidateManifestSha256 = candidateSha,
            HttpStatusCode = httpStatus,
            PublisherAuthentication = PublisherAuthentication,
            At = at,
        };
    }

    private async Task<RuleSetUpdateResult> FailAsync(
        RuleSetUpdateReason reason, string detail, int? httpStatus, long? candidateVersion, string? candidateSha)
    {
        DateTimeOffset at = _time.GetUtcNow();
        string safeDetail = SanitizeDetail(detail);
        try
        {
            await _store.UpdateStateAsync(s =>
            {
                int failures = s.ConsecutiveFailures >= 1_000_000 ? s.ConsecutiveFailures : s.ConsecutiveFailures + 1;
                return s with
                {
                    LastAttempt = new RuleSetUpdateAttempt(at, RuleSetUpdateStatus.Failed, reason, safeDetail, candidateVersion),
                    ConsecutiveFailures = failures,
                    NextEarliestAttemptAt = at + _options.Schedule.ComputeDelay(failures, _random),
                };
            }, CancellationToken.None).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            // A bookkeeping failure must not turn the original failure into a thrown exception.
        }
        return new RuleSetUpdateResult
        {
            Status = RuleSetUpdateStatus.Failed,
            Reason = reason,
            Detail = safeDetail,
            ActiveBundle = _store.State.Current,
            CandidateVersion = candidateVersion,
            CandidateManifestSha256 = candidateSha,
            HttpStatusCode = httpStatus,
            PublisherAuthentication = PublisherAuthentication,
            At = at,
        };
    }

    private async Task RecordCancelledAsync(long? candidateVersion)
    {
        try
        {
            DateTimeOffset at = _time.GetUtcNow();
            await _store.UpdateStateAsync(s =>
            {
                int failures = s.ConsecutiveFailures >= 1_000_000 ? s.ConsecutiveFailures : s.ConsecutiveFailures + 1;
                return s with
                {
                    LastAttempt = new RuleSetUpdateAttempt(at, RuleSetUpdateStatus.Cancelled, RuleSetUpdateReason.Cancelled, "Update attempt was cancelled.", candidateVersion),
                    ConsecutiveFailures = failures,
                    NextEarliestAttemptAt = at + _options.Schedule.ComputeDelay(failures, _random),
                };
            }, CancellationToken.None).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is not OutOfMemoryException) { }
    }

    private static string SanitizeDetail(string? detail)
    {
        string text = detail ?? "";
        var builder = new StringBuilder(Math.Min(text.Length, 500));
        foreach (char c in text)
        {
            if (builder.Length == 500) break;
            builder.Append(char.IsControl(c) ? ' ' : c);
        }
        if (builder.Length == 0) builder.Append("Update failed.");
        return builder.ToString();
    }

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;
        _transport.Dispose();
        foreach (ECDsa key in _pinnedKeys.Values) key.Dispose();
        _pinnedKeys.Clear();
        _gate.Dispose();
    }
}
