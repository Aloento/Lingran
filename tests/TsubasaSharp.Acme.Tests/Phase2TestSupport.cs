using System.Globalization;
using System.Security.Cryptography.X509Certificates;

namespace TsubasaSharp.Acme.Tests;

internal static class Phase2TestSupport
{
    public static AcmeAccountRegistration Registration => new() { ContactEmail = "admin@example.com", TermsOfServiceAgreed = true };

    /// <summary>Returns a unique, not-yet-existing directory inside the test output (inside the repository worktree).</summary>
    public static string NewStateDirectory(string label)
    {
        return Path.Combine(AppContext.BaseDirectory, "acme-test-state", label + "-" + Guid.NewGuid().ToString("N"));
    }

    public static void DeleteDirectoryIfExists(string directory)
    {
        try
        {
            if (Directory.Exists(directory))
            {
                Directory.Delete(directory, recursive: true);
            }
        }
        catch (IOException)
        {
        }
        catch (UnauthorizedAccessException)
        {
        }
    }

    public static AcmeClient CreateClient(AcmeHarness harness, AcmeAccountKey accountKey)
    {
        return new AcmeClient(new AcmeClientOptions
        {
            DirectoryUrl = MockAcmeServer.DirectoryUrl,
            AccountKey = accountKey,
            Transport = new HttpClientAcmeTransport(harness.Http),
            Waiter = harness.Waiter,
            TimeProvider = harness.Clock,
            Logger = harness.Logger,
            Retry = harness.Options.Retry,
            Polling = harness.Options.Polling,
            JitterSource = () => harness.Options.JitterSample,
        });
    }

    public static AcmeCertificateManager CreateManager(
        AcmeHarness harness,
        IEnumerable<IAcmeChallengeSolver> solvers,
        ITlsCertificateInstaller? installer = null,
        X509Certificate2Collection? trustedRoots = null,
        bool useSystemTrust = false)
    {
        return new AcmeCertificateManager(
            harness.Client,
            Registration,
            solvers,
            installer ?? harness.Holder,
            trustedRoots: useSystemTrust ? null : (trustedRoots ?? harness.Server.CreateTrustRoots()),
            logger: harness.Logger,
            timeProvider: harness.Clock);
    }

    public static async Task<AcmeStoredCertificate> SeedCertificateAsync(AcmeHarness harness, ICertificateStore store, params string[] domains)
    {
        TlsCertificateBundle bundle = await harness.IssueInitialAsync(domains);
        AcmeStoredCertificate stored = AcmeStoredCertificate.FromBundle(bundle, "seed-order", harness.Clock.Now);
        await store.SaveAsync(stored);
        return stored;
    }
}

/// <summary>In-memory IDns01Provider used to exercise the provider-backed DNS-01 solver without any network.</summary>
internal sealed class FakeDns01Provider : IDns01Provider
{
    private readonly object _lock = new();
    private readonly Dictionary<string, DnsZone> _zones = new(StringComparer.OrdinalIgnoreCase)
    {
        ["example.com"] = new DnsZone("zone-example", "example.com"),
    };
    private readonly List<Record> _records = [];
    private int _nextId;
    private int _getsAfterCreate;

    public string ProviderName => "FakeDNS";

    public int PollsBeforeVisible { get; set; }

    public Exception? FindZoneError { get; set; }

    public List<string> Operations { get; } = [];

    public int CreateCalls { get; private set; }

    public int DeleteCalls { get; private set; }

    public int GetCalls { get; private set; }

    public TimeSpan? LastTtl { get; private set; }

    public int RecordCount
    {
        get
        {
            lock (_lock)
            {
                return _records.Count;
            }
        }
    }

    public ValueTask<DnsZone> FindZoneAsync(string recordName, CancellationToken cancellationToken = default)
    {
        Operations.Add("find:" + recordName);
        if (FindZoneError is not null)
        {
            throw FindZoneError;
        }

        DnsZone? best = null;
        foreach (DnsZone zone in _zones.Values)
        {
            if (string.Equals(recordName, zone.Name, StringComparison.OrdinalIgnoreCase)
                || recordName.EndsWith("." + zone.Name, StringComparison.OrdinalIgnoreCase))
            {
                if (best is null || zone.Name.Length > best.Name.Length)
                {
                    best = zone;
                }
            }
        }

        return best is null
            ? throw new DnsProviderApiException(ProviderName, "find zone", 404, "zone_not_found", ["No fake zone matches."], retryable: false)
            : ValueTask.FromResult(best);
    }

    public ValueTask<DnsTxtRecord> CreateTxtRecordAsync(DnsZone zone, string recordName, string value, TimeSpan ttl, CancellationToken cancellationToken = default)
    {
        CreateCalls++;
        LastTtl = ttl;
        Operations.Add("create:" + recordName);
        lock (_lock)
        {
            string id = "rec-" + (++_nextId).ToString(CultureInfo.InvariantCulture);
            _records.Add(new Record(id, zone.Id, recordName, value, PollsBeforeVisible == 0));
            _getsAfterCreate = 0;
            return ValueTask.FromResult(new DnsTxtRecord(id, zone.Id, recordName, value));
        }
    }

    public ValueTask<IReadOnlyList<DnsTxtRecord>> GetTxtRecordsAsync(DnsZone zone, string recordName, CancellationToken cancellationToken = default)
    {
        GetCalls++;
        Operations.Add("get:" + recordName);
        lock (_lock)
        {
            _getsAfterCreate++;
            foreach (Record record in _records)
            {
                if (!record.Visible && _getsAfterCreate > PollsBeforeVisible)
                {
                    record.Visible = true;
                }
            }

            IReadOnlyList<DnsTxtRecord> result = _records
                .Where(record => record.Visible && string.Equals(record.Name, recordName, StringComparison.OrdinalIgnoreCase))
                .Select(record => new DnsTxtRecord(record.Id, record.ZoneId, record.Name, record.Value))
                .ToArray();
            return ValueTask.FromResult(result);
        }
    }

    public ValueTask<bool> DeleteTxtRecordAsync(DnsZone zone, string recordId, CancellationToken cancellationToken = default)
    {
        DeleteCalls++;
        Operations.Add("delete:" + recordId);
        lock (_lock)
        {
            int index = _records.FindIndex(record => record.Id == recordId && record.ZoneId == zone.Id);
            if (index < 0)
            {
                return ValueTask.FromResult(false);
            }

            _records.RemoveAt(index);
            return ValueTask.FromResult(true);
        }
    }

    public bool HasRecord(string recordName, string value)
    {
        lock (_lock)
        {
            return _records.Any(record => record.Visible
                && string.Equals(record.Name, recordName, StringComparison.OrdinalIgnoreCase)
                && string.Equals(record.Value, value, StringComparison.Ordinal));
        }
    }

    public sealed class Record
    {
        public Record(string id, string zoneId, string name, string value, bool visible)
        {
            Id = id;
            ZoneId = zoneId;
            Name = name;
            Value = value;
            Visible = visible;
        }

        public string Id { get; }
        public string ZoneId { get; }
        public string Name { get; }
        public string Value { get; }
        public bool Visible { get; set; }
    }
}
