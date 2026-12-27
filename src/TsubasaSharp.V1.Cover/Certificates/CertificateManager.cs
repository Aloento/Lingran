using System.Globalization;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Microsoft.Extensions.Logging;

namespace TsubasaSharp.V1.Cover.Certificates;

/// <summary>
/// Validates certificate candidates, keeps the last accepted certificate when a reload fails, and
/// swaps snapshots atomically. Existing TLS connections keep using the snapshot they started with;
/// retired snapshots are disposed after a grace period.
/// </summary>
public sealed class CertificateManager : IAsyncDisposable
{
    internal static readonly TimeSpan RetiredSnapshotGracePeriod = TimeSpan.FromMinutes(2);

    internal const string SelfSignedWarningMessage =
        "HIGH RISK: A self-signed certificate is in use. Browsers and active probes can distinguish it from a publicly trusted certificate; it does not count as anti-detection readiness. Clients must explicitly trust this certificate or CA and keep certificate validation enabled.";

    private readonly CoverCertificateOptions _options;
    private readonly ILogger _logger;
    private readonly SemaphoreSlim _gate = new(1, 1);
    private readonly List<(DateTimeOffset RetiredAt, CertificateSnapshot Snapshot)> _retired = [];
    private CertificateSnapshot? _current;
    private CertificateStatus _status;
    private CertificateWarning[] _activeWarnings = [];
    private int _consecutiveFailures;
    private CancellationTokenSource? _watchCancellation;
    private Task? _watchTask;
    private int _watchStarted;
    private int _disposed;

    public CertificateManager(CoverCertificateOptions options, ILogger<CertificateManager>? logger = null)
    {
        ArgumentNullException.ThrowIfNull(options);
        _options = options;
        _logger = (ILogger?)logger ?? Microsoft.Extensions.Logging.Abstractions.NullLogger.Instance;
        _status = BuildStatus(null, [], null, null, 0);
    }

    /// <summary>Current accepted snapshot; null until the first successful load.</summary>
    public CertificateSnapshot? Current => Volatile.Read(ref _current);

    /// <summary>Latest status including persistent warnings and the last reload error.</summary>
    public CertificateStatus Status => _status;

    /// <summary>Loads the initial certificate. Throws no exception for a rejected certificate; inspect <see cref="Status"/>.</summary>
    public Task<CertificateStatus> InitializeAsync(CancellationToken cancellationToken = default)
        => ReloadCoreAsync(cancellationToken);

    /// <summary>Attempts a reload. On failure the previous certificate (if any) stays active.</summary>
    public Task<CertificateStatus> ReloadAsync(CancellationToken cancellationToken = default)
        => ReloadCoreAsync(cancellationToken);

    /// <summary>Starts consuming <see cref="ICertificateSource.WatchAsync"/> and reloading on each signal. Idempotent.</summary>
    public void StartWatching()
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        if (_options.Source is null || Interlocked.Exchange(ref _watchStarted, 1) != 0) return;
        _watchCancellation = new CancellationTokenSource();
        var token = _watchCancellation.Token;
        _watchTask = Task.Run(async () =>
        {
            try
            {
                await foreach (var signal in _options.Source.WatchAsync(token).WithCancellation(token).ConfigureAwait(false))
                {
                    if (token.IsCancellationRequested) break;
                    _logger.LogDebug("Certificate source signalled a reload: {Reason}", signal.Reason);
                    await ReloadAsync(token).ConfigureAwait(false);
                }
            }
            catch (OperationCanceledException) when (token.IsCancellationRequested)
            {
            }
            catch (Exception exception)
            {
                _logger.LogError("The certificate watch loop stopped unexpectedly ({Type}); manual reload remains available.", exception.GetType().Name);
            }
        });
    }

    private async Task<CertificateStatus> ReloadCoreAsync(CancellationToken cancellationToken)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            var now = DateTimeOffset.UtcNow;
            var source = _options.Source;
            if (source is null)
            {
                return RecordFailure("No certificate source is configured. Configure an ACME or manual PEM/PFX certificate, or explicitly select the self-signed mode.", now);
            }

            CertificateLoadResult? load;
            try
            {
                load = await source.LoadAsync(cancellationToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                throw;
            }
            catch (Exception exception)
            {
                return RecordFailure("The certificate source failed while loading (" + exception.GetType().Name + ").", now);
            }
            if (load is null) return RecordFailure("The certificate source returned no result.", now);

            if (!TryAcceptLoad(load, now, out var snapshot, out var warnings, out var error) || snapshot is null)
            {
                return RecordFailure(error ?? "The certificate was rejected.", now);
            }

            var previous = Interlocked.Exchange(ref _current, snapshot);
            _activeWarnings = warnings;
            _consecutiveFailures = 0;
            _status = BuildStatus(snapshot, warnings, null, now, 0);
            if (previous is not null) _retired.Add((now, previous));
            RetireExpired(now);

            _logger.LogInformation("Cover certificate accepted from {Source}: subject {Subject}, expires {Expires:O}, trust {Trust}.", snapshot.SourceName, snapshot.Subject, snapshot.NotAfter, snapshot.TrustLevel);
            foreach (var warning in warnings)
            {
                if (warning.Code == CertificateWarningCode.SelfSignedInUse)
                    _logger.LogWarning("Cover certificate HIGH RISK: {Warning}", warning.Message);
                else
                    _logger.LogWarning("Cover certificate warning: {Warning}", warning.Message);
            }
            return _status;
        }
        finally
        {
            _gate.Release();
        }
    }

    private bool TryAcceptLoad(CertificateLoadResult load, DateTimeOffset now, out CertificateSnapshot? snapshot, out CertificateWarning[] warnings, out string? error)
    {
        snapshot = null;
        warnings = [];
        error = null;
        X509Certificate2? prepared = null;
        var chainTransferred = false;
        var duplicates = new List<X509Certificate2>();
        try
        {
            if (load.Certificate is null)
            {
                error = load.Error ?? "The certificate source returned no certificate.";
                return false;
            }
            if (!load.Certificate.HasPrivateKey)
            {
                error = "The loaded certificate does not include a private key.";
                return false;
            }
            var source = _options.Source;
            if (source is null)
            {
                error = "No certificate source is configured.";
                return false;
            }

            var notBefore = CertificateInspection.AsUtc(load.Certificate.NotBefore);
            var notAfter = CertificateInspection.AsUtc(load.Certificate.NotAfter);
            if (notAfter <= now - _options.ClockSkew)
            {
                error = "The certificate has expired.";
                return false;
            }
            if (notBefore > now + _options.ClockSkew)
            {
                error = "The certificate is not valid yet.";
                return false;
            }

            var chain = new List<X509Certificate2>();
            foreach (var item in load.Chain)
            {
                if (CertificateInspection.RawEquals(item, load.Certificate))
                {
                    duplicates.Add(item);
                    continue;
                }
                if (now > CertificateInspection.AsUtc(item.NotAfter) + _options.ClockSkew)
                {
                    error = "A certificate in the supplied chain has expired.";
                    return false;
                }
                if (now + _options.ClockSkew < CertificateInspection.AsUtc(item.NotBefore))
                {
                    error = "A certificate in the supplied chain is not valid yet.";
                    return false;
                }
                chain.Add(item);
            }
            if (!CertificateInspection.ValidateChainOrder(load.Certificate, chain, out var chainError))
            {
                error = chainError;
                return false;
            }
            if (_options.Domains.Count == 0)
            {
                error = "No published domain is configured, so the certificate cannot be matched to the site.";
                return false;
            }
            var missing = CertificateInspection.FindUncoveredDomains(load.Certificate, _options.Domains);
            if (missing.Count > 0)
            {
                error = "The certificate does not cover the configured site name(s): " + string.Join(", ", missing) + ".";
                return false;
            }

            var selfSigned = CertificateInspection.IsSelfIssued(load.Certificate);
            if (selfSigned && !_options.ExplicitlyAllowSelfSigned)
            {
                error = "Refusing a self-signed certificate. A trusted certificate is required by default; enable ExplicitlyAllowSelfSigned only for an explicit self-signed deployment.";
                return false;
            }
            var systemTrusted = !selfSigned && CertificateInspection.IsTrustedBySystem(load.Certificate, chain);
            var trust = selfSigned ? CertificateTrustLevel.SelfSigned : systemTrusted ? CertificateTrustLevel.PubliclyTrusted : CertificateTrustLevel.UntrustedChain;

            var warningList = new List<CertificateWarning>();
            if (selfSigned)
            {
                warningList.Add(new CertificateWarning(CertificateWarningCode.SelfSignedInUse, SelfSignedWarningMessage));
            }
            else if (!systemTrusted)
            {
                warningList.Add(new CertificateWarning(CertificateWarningCode.UntrustedChain, "The certificate chain is not trusted by the operating system. Browsers and active probes will reject it unless the issuing CA is explicitly trusted. It is not counted as public trust or anti-detection readiness."));
            }
            if (notAfter - now <= _options.ExpiryWarningWindow)
            {
                warningList.Add(new CertificateWarning(CertificateWarningCode.ExpiringSoon, "The certificate expires soon (" + notAfter.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture) + "); replace it before it expires."));
            }

            if (!ServerCertificatePreparation.TryPrepare(load.Certificate, out prepared, out var preparationError) || prepared is null)
            {
                error = preparationError ?? "The certificate could not be prepared for TLS.";
                return false;
            }
            snapshot = new CertificateSnapshot(prepared, chain.ToArray(), source.Name, source.Kind, trust, [.. _options.Domains], now);
            prepared = null;
            chainTransferred = true;
            warnings = [.. warningList];
            return true;
        }
        catch (CryptographicException)
        {
            error = "The certificate material could not be processed as X.509 data.";
            return false;
        }
        finally
        {
            prepared?.Dispose();
            load.Certificate?.Dispose();
            if (!chainTransferred)
            {
                foreach (var item in load.Chain)
                {
                    if (!duplicates.Contains(item)) item.Dispose();
                }
            }
            foreach (var duplicate in duplicates) duplicate.Dispose();
        }
    }

    private CertificateStatus RecordFailure(string message, DateTimeOffset attemptedAt)
    {
        _consecutiveFailures++;
        var current = Volatile.Read(ref _current);
        _status = BuildStatus(current, _activeWarnings, message, attemptedAt, _consecutiveFailures);
        if (current is null)
            _logger.LogError("Cover certificate initial load failed; HTTPS cannot start. Reason: {Reason}", message);
        else
            _logger.LogError("Cover certificate reload failed; the previous certificate remains active. Reason: {Reason}", message);
        return _status;
    }

    private CertificateStatus BuildStatus(CertificateSnapshot? snapshot, IReadOnlyList<CertificateWarning> warnings, string? reloadError, DateTimeOffset? attemptedAt, int consecutiveFailures)
    {
        var list = new List<CertificateWarning>(warnings);
        if (reloadError is not null)
        {
            list.Add(new CertificateWarning(CertificateWarningCode.ReloadFailed, reloadError));
        }
        return new CertificateStatus
        {
            HasActiveCertificate = snapshot is not null,
            LoadedAt = snapshot?.LoadedAt,
            NotBefore = snapshot?.NotBefore,
            NotAfter = snapshot?.NotAfter,
            Subject = snapshot?.Subject,
            Sha256Fingerprint = snapshot?.Sha256Fingerprint,
            SourceName = _options.Source?.Name ?? "(not configured)",
            SourceKind = _options.Source?.Kind ?? CertificateSourceKind.Other,
            TrustLevel = snapshot?.TrustLevel,
            AntiDetectionEligible = snapshot?.AntiDetectionEligible ?? false,
            HighRiskSelfSignedInUse = snapshot?.IsSelfSigned ?? false,
            Warnings = list,
            LastReloadError = reloadError,
            LastReloadAttemptAt = attemptedAt,
            ConsecutiveReloadFailures = consecutiveFailures,
        };
    }

    private void RetireExpired(DateTimeOffset now)
    {
        for (var index = _retired.Count - 1; index >= 0; index--)
        {
            if (now - _retired[index].RetiredAt < RetiredSnapshotGracePeriod) continue;
            _retired[index].Snapshot.Dispose();
            _retired.RemoveAt(index);
        }
    }

    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0) return;
        _watchCancellation?.Cancel();
        if (_watchTask is not null)
        {
            try { await _watchTask.ConfigureAwait(false); }
            catch (OperationCanceledException) { }
        }
        await _gate.WaitAsync().ConfigureAwait(false);
        try
        {
            Interlocked.Exchange(ref _current, null)?.Dispose();
            foreach (var retired in _retired) retired.Snapshot.Dispose();
            _retired.Clear();
            if (_options.Source is not null) await _options.Source.DisposeAsync().ConfigureAwait(false);
        }
        finally
        {
            _gate.Release();
            _gate.Dispose();
        }
        _watchCancellation?.Dispose();
    }
}
