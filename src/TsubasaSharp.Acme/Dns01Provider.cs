using System.Globalization;

namespace TsubasaSharp.Acme;

/// <summary>A DNS zone returned by a provider. Name is lowercase without a trailing dot.</summary>
public sealed record DnsZone(string Id, string Name);

/// <summary>A TXT record returned by a provider. Value is the logical TXT content without surrounding quotes.</summary>
public sealed record DnsTxtRecord(string Id, string ZoneId, string Name, string Value);

/// <summary>
/// Replaceable DNS-01 provider seam: zone lookup, idempotent TXT create/query/delete. Providers must
/// read credentials from a secret source, never from persisted configuration, and must not log them.
/// </summary>
public interface IDns01Provider
{
    string ProviderName { get; }

    /// <summary>Finds the most specific zone that contains the given record name (or host name).</summary>
    ValueTask<DnsZone> FindZoneAsync(string recordName, CancellationToken cancellationToken = default);

    ValueTask<DnsTxtRecord> CreateTxtRecordAsync(DnsZone zone, string recordName, string value, TimeSpan ttl, CancellationToken cancellationToken = default);

    /// <summary>Lists TXT records at the exact record name. Callers must match the full value because apex and wildcard shares a name.</summary>
    ValueTask<IReadOnlyList<DnsTxtRecord>> GetTxtRecordsAsync(DnsZone zone, string recordName, CancellationToken cancellationToken = default);

    /// <summary>Deletes a TXT record by id. Returns false when the record is already absent (idempotent cleanup).</summary>
    ValueTask<bool> DeleteTxtRecordAsync(DnsZone zone, string recordId, CancellationToken cancellationToken = default);
}

/// <summary>Base failure for DNS provider operations, carrying enough context to choose a retry or fix configuration.</summary>
public class DnsProviderException : Exception
{
    public DnsProviderException(string provider, string operation, string message, bool retryable, TimeSpan? retryAfter = null, Exception? innerException = null)
        : base(message, innerException)
    {
        Provider = provider;
        Operation = operation;
        Retryable = retryable;
        RetryAfter = retryAfter;
    }

    public string Provider { get; }

    public string Operation { get; }

    public bool Retryable { get; }

    public TimeSpan? RetryAfter { get; }
}

/// <summary>A provider API returned an error. Diagnostics are bounded, structured strings; they never include credentials.</summary>
public sealed class DnsProviderApiException : DnsProviderException
{
    public DnsProviderApiException(
        string provider,
        string operation,
        int statusCode,
        string? apiErrorCode,
        IReadOnlyList<string> diagnostics,
        bool retryable,
        TimeSpan? retryAfter = null,
        string? requestId = null,
        Exception? innerException = null)
        : base(provider, operation, BuildMessage(provider, operation, statusCode, diagnostics, requestId, retryAfter), retryable, retryAfter, innerException)
    {
        StatusCode = statusCode;
        ApiErrorCode = apiErrorCode;
        Diagnostics = diagnostics;
        RequestId = requestId;
    }

    public int StatusCode { get; }

    public string? ApiErrorCode { get; }

    public IReadOnlyList<string> Diagnostics { get; }

    public string? RequestId { get; }

    private static string BuildMessage(string provider, string operation, int statusCode, IReadOnlyList<string> diagnostics, string? requestId, TimeSpan? retryAfter)
    {
        string detail = diagnostics.Count > 0 ? string.Join("; ", diagnostics) : "no structured error details";
        string request = string.IsNullOrWhiteSpace(requestId) ? string.Empty : $" (request id {requestId})";
        string retry = retryAfter is { } delay ? $"; retry after {delay.TotalSeconds:0.###}s" : string.Empty;
        return $"{provider} {operation} failed with HTTP {statusCode}: {detail}{request}{retry}.";
    }
}

/// <summary>A provider request exceeded the configured timeout or TXT propagation was not visible in time.</summary>
public sealed class DnsProviderTimeoutException : DnsProviderException
{
    public DnsProviderTimeoutException(string provider, string operation, TimeSpan timeout, string message, Exception? innerException = null)
        : base(provider, operation, message, retryable: true, retryAfter: null, innerException)
    {
        Timeout = timeout;
    }

    public TimeSpan Timeout { get; }
}

/// <summary>Missing or unusable DNS provider credentials (for example an unset environment variable).</summary>
public sealed class DnsProviderConfigurationException : Exception
{
    public DnsProviderConfigurationException(string message, Exception? innerException = null)
        : base(message, innerException)
    {
    }
}

internal static class DnsProviderNames
{
    public static string Normalize(string? name, string paramName)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(name, paramName);
        string normalized = name.Trim().TrimEnd('.').ToLowerInvariant();
        if (normalized.Length is 0 or > 253)
        {
            throw new ArgumentException("The DNS name must contain between 1 and 253 characters.", paramName);
        }

        foreach (string label in normalized.Split('.'))
        {
            if (label.Length is 0 or > 63)
            {
                throw new ArgumentException("The DNS name contains an empty or overlong label.", paramName);
            }

            if (label[0] == '-' || label[^1] == '-')
            {
                throw new ArgumentException("A DNS label cannot start or end with a hyphen.", paramName);
            }

            foreach (char c in label)
            {
                if (!char.IsAsciiLetterOrDigit(c) && c != '-' && c != '_')
                {
                    throw new ArgumentException("The DNS name contains an unsupported character.", paramName);
                }
            }
        }

        return normalized;
    }

    public static bool IsWithinZone(string recordName, string zoneName)
    {
        string name = recordName.TrimEnd('.').ToLowerInvariant();
        string zone = zoneName.TrimEnd('.').ToLowerInvariant();
        return name.Equals(zone, StringComparison.Ordinal) || name.EndsWith("." + zone, StringComparison.Ordinal);
    }

    public static bool NameEquals(string left, string right) =>
        left.TrimEnd('.').Equals(right.TrimEnd('.'), StringComparison.OrdinalIgnoreCase);
}

public sealed record Dns01PropagationOptions
{
    /// <summary>When false the solver returns after creating the TXT record without polling the provider.</summary>
    public bool WaitForRecord { get; init; } = true;

    public TimeSpan PollInterval { get; init; } = TimeSpan.FromSeconds(5);

    /// <summary>Total visibility queries before failing; the TXT record is deleted on timeout.</summary>
    public int MaxPolls { get; init; } = 24;

    /// <summary>TTL requested from the provider for short-lived challenge records. Must be 1 (auto) or 60..86400 seconds.</summary>
    public TimeSpan RecordTtl { get; init; } = TimeSpan.FromSeconds(60);
}

/// <summary>
/// Automatic DNS-01 solver for any <see cref="IDns01Provider"/>: finds the zone, creates the TXT
/// record, optionally waits until the provider reports it visible, and always attempts deletion
/// when the provisioning scope ends (success, validation failure or cancellation). Cleanup failures
/// are logged and never mask the original operation failure.
/// </summary>
public sealed class Dns01ProviderChallengeSolver : IAcmeChallengeSolver
{
    private readonly IDns01Provider _provider;
    private readonly IAcmeLogger _logger;
    private readonly IAcmeWaiter _waiter;
    private readonly Dns01PropagationOptions _options;

    public Dns01ProviderChallengeSolver(IDns01Provider provider, Dns01PropagationOptions? options = null, IAcmeLogger? logger = null, IAcmeWaiter? waiter = null)
    {
        ArgumentNullException.ThrowIfNull(provider);
        _provider = provider;
        _options = options ?? new Dns01PropagationOptions();
        _logger = logger ?? NullAcmeLogger.Instance;
        _waiter = waiter ?? SystemAcmeWaiter.Instance;
        if (_options.MaxPolls < 0)
        {
            throw new ArgumentOutOfRangeException(nameof(options), "MaxPolls must be non-negative.");
        }

        if (_options.PollInterval < TimeSpan.Zero)
        {
            throw new ArgumentOutOfRangeException(nameof(options), "PollInterval must be non-negative.");
        }

        ValidateTtl(_options.RecordTtl);
    }

    public bool CanSolve(AcmeChallengeType challengeType, bool wildcard) => challengeType == AcmeChallengeType.Dns01;

    public async ValueTask<IAcmeChallengeProvisioning> ProvisionAsync(AcmeChallengeProvisioningContext context, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(context);
        if (context.Challenge.Type != AcmeChallengeType.Dns01)
        {
            throw new ArgumentException("Dns01ProviderChallengeSolver only handles DNS-01 challenges.", nameof(context));
        }

        Dns01ChallengeRecord record = Dns01ChallengeRecord.Create(context.BaseDomain, context.KeyAuthorization);
        DnsZone zone = await _provider.FindZoneAsync(record.RecordName, cancellationToken).ConfigureAwait(false);
        if (zone is null || string.IsNullOrWhiteSpace(zone.Id) || string.IsNullOrWhiteSpace(zone.Name) || !DnsProviderNames.IsWithinZone(record.RecordName, zone.Name))
        {
            throw new DnsProviderException(_provider.ProviderName, "zone lookup", $"The provider returned a zone that does not contain {record.RecordName}.", retryable: false);
        }

        _logger.Information("acme.dns01.zone_selected", $"{_provider.ProviderName}: zone {zone.Name} selected for {record.RecordName}.");
        DnsTxtRecord created = await _provider.CreateTxtRecordAsync(zone, record.RecordName, record.RecordValue, _options.RecordTtl, cancellationToken).ConfigureAwait(false);
        if (created is null || string.IsNullOrWhiteSpace(created.Id))
        {
            throw new DnsProviderException(_provider.ProviderName, "create TXT", $"The provider did not return a record id for {record.RecordName}.", retryable: false);
        }

        _logger.Information("acme.dns01.txt_created", $"{_provider.ProviderName}: TXT {record.RecordName} created (record {created.Id}).");
        try
        {
            if (_options.WaitForRecord)
            {
                await WaitForVisibilityAsync(zone, record, cancellationToken).ConfigureAwait(false);
            }
        }
        catch
        {
            await TryDeleteAfterFailedProvisioningAsync(zone, created.Id, record.RecordName).ConfigureAwait(false);
            throw;
        }

        return new Provisioning(this, zone, created.Id, record.RecordName);
    }

    private async Task WaitForVisibilityAsync(DnsZone zone, Dns01ChallengeRecord record, CancellationToken cancellationToken)
    {
        for (int poll = 0; poll <= _options.MaxPolls; poll++)
        {
            IReadOnlyList<DnsTxtRecord> records = await _provider.GetTxtRecordsAsync(zone, record.RecordName, cancellationToken).ConfigureAwait(false);
            if (records is not null && records.Any(candidate =>
                    DnsProviderNames.NameEquals(candidate.Name, record.RecordName)
                    && string.Equals(candidate.Value, record.RecordValue, StringComparison.Ordinal)))
            {
                _logger.Information("acme.dns01.txt_visible", $"{_provider.ProviderName}: TXT {record.RecordName} is visible after {poll + 1} queries.");
                return;
            }

            if (poll == _options.MaxPolls)
            {
                break;
            }

            await _waiter.WaitAsync(_options.PollInterval, cancellationToken).ConfigureAwait(false);
        }

        TimeSpan waited = TimeSpan.FromTicks(Math.Min(TimeSpan.MaxValue.Ticks, _options.PollInterval.Ticks * (_options.MaxPolls + 1)));
        throw new DnsProviderTimeoutException(
            _provider.ProviderName,
            "DNS-01 TXT propagation",
            waited,
            $"TXT record {record.RecordName} was not visible at {_provider.ProviderName} after {_options.MaxPolls + 1} queries over {waited.TotalSeconds:0.###}s. Check that the provider is authoritative for the zone, that the API token can list records, and that no conflicting record shadows the new value. The created record will be deleted.");
    }

    private async Task TryDeleteAfterFailedProvisioningAsync(DnsZone zone, string recordId, string recordName)
    {
        try
        {
            bool deleted = await _provider.DeleteTxtRecordAsync(zone, recordId, CancellationToken.None).ConfigureAwait(false);
            _logger.Warning("acme.dns01.cleanup", $"{_provider.ProviderName}: TXT {recordName} cleanup after failed provisioning returned deleted={deleted}.");
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            _logger.Warning("acme.dns01.cleanup_failed", $"{_provider.ProviderName}: TXT {recordName} cleanup after failed provisioning failed: {ex.Message}");
        }
    }

    internal static void ValidateTtl(TimeSpan ttl)
    {
        long seconds = (long)Math.Round(ttl.TotalSeconds);
        bool valid = (seconds == 1 || seconds is >= 60 and <= 86400) && Math.Abs(ttl.TotalSeconds - seconds) < 0.000_001;
        if (!valid)
        {
            throw new ArgumentOutOfRangeException(nameof(ttl), "TXT TTL must be 1 second (automatic) or between 60 and 86400 seconds.");
        }
    }

    private sealed class Provisioning : IAcmeChallengeProvisioning
    {
        private readonly Dns01ProviderChallengeSolver _owner;
        private readonly DnsZone _zone;
        private readonly string _recordId;
        private readonly string _recordName;
        private int _disposed;

        public Provisioning(Dns01ProviderChallengeSolver owner, DnsZone zone, string recordId, string recordName)
        {
            _owner = owner;
            _zone = zone;
            _recordId = recordId;
            _recordName = recordName;
        }

        public string Description => $"{_owner._provider.ProviderName} DNS-01 TXT {_recordName}";

        public async ValueTask DisposeAsync()
        {
            if (Interlocked.Exchange(ref _disposed, 1) != 0)
            {
                return;
            }

            try
            {
                bool deleted = await _owner._provider.DeleteTxtRecordAsync(_zone, _recordId, CancellationToken.None).ConfigureAwait(false);
                _owner._logger.Information("acme.dns01.txt_deleted", $"{_owner._provider.ProviderName}: TXT {_recordName} cleanup returned deleted={deleted}.");
            }
            catch (Exception ex) when (ex is not OutOfMemoryException)
            {
                // Cleanup must not hide the validation result; keep the failure observable in logs.
                _owner._logger.Warning("acme.dns01.cleanup_failed", $"{_owner._provider.ProviderName}: deleting TXT {_recordName} (record {_recordId}) failed: {ex.Message}");
            }
        }
    }
}
