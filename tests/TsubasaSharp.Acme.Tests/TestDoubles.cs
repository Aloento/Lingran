using System.Collections.Concurrent;
using System.Security.Cryptography.X509Certificates;
using System.Threading.Channels;
using TsubasaSharp.Acme;
using Xunit;

namespace TsubasaSharp.Acme.Tests;

internal sealed class FixedTimeProvider : TimeProvider
{
    public FixedTimeProvider(DateTimeOffset now)
    {
        Now = now;
    }

    public DateTimeOffset Now { get; private set; }

    public override DateTimeOffset GetUtcNow() => Now;

    public void Advance(TimeSpan delta) => Now += delta;

    public void Set(DateTimeOffset now) => Now = now;
}

internal sealed class RecordingWaiter : IAcmeWaiter
{
    private readonly object _sync = new();
    private readonly List<TimeSpan> _delays = [];

    public IReadOnlyList<TimeSpan> Delays
    {
        get
        {
            lock (_sync)
            {
                return _delays.ToArray();
            }
        }
    }

    public Task WaitAsync(TimeSpan delay, CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        lock (_sync)
        {
            _delays.Add(delay);
        }

        return Task.CompletedTask;
    }

    public IReadOnlyList<TimeSpan> TakeDelays()
    {
        lock (_sync)
        {
            TimeSpan[] copy = _delays.ToArray();
            _delays.Clear();
            return copy;
        }
    }
}

internal sealed class RecordingLogger : IAcmeLogger
{
    private readonly object _sync = new();
    private readonly List<(AcmeLogLevel Level, string EventName, string Message)> _entries = [];

    public IReadOnlyList<(AcmeLogLevel Level, string EventName, string Message)> Entries
    {
        get
        {
            lock (_sync)
            {
                return _entries.ToArray();
            }
        }
    }

    public string AllText
    {
        get
        {
            lock (_sync)
            {
                return string.Join("\n", _entries.Select(static entry => $"[{entry.Level}] {entry.EventName}: {entry.Message}"));
            }
        }
    }

    public void Log(AcmeLogLevel level, string eventName, string message)
    {
        lock (_sync)
        {
            _entries.Add((level, eventName, message));
        }
    }

    public bool HasEvent(string eventName) => Entries.Any(entry => entry.EventName == eventName);
}

internal sealed class InMemoryHttp01Solver : IAcmeChallengeSolver
{
    private readonly FakeChallengeStores _stores;

    public InMemoryHttp01Solver(FakeChallengeStores stores)
    {
        _stores = stores;
    }

    public int ProvisionCalls { get; private set; }
    public int CleanupCalls { get; private set; }
    public List<Http01ChallengeResponse> Served { get; } = [];

    public bool CanSolve(AcmeChallengeType challengeType, bool wildcard) => challengeType == AcmeChallengeType.Http01;

    public ValueTask<IAcmeChallengeProvisioning> ProvisionAsync(AcmeChallengeProvisioningContext context, CancellationToken cancellationToken)
    {
        ProvisionCalls++;
        Http01ChallengeResponse response = Http01ChallengeResponse.Create(context.Challenge.Token, context.KeyAuthorization);
        Served.Add(response);
        _stores.SetHttp01(context.Challenge.Token, response.Body);
        return ValueTask.FromResult<IAcmeChallengeProvisioning>(new Provisioning(_stores, context.Challenge.Token, this));
    }

    private sealed class Provisioning : IAcmeChallengeProvisioning
    {
        private readonly FakeChallengeStores _stores;
        private readonly string _token;
        private readonly InMemoryHttp01Solver _owner;

        public Provisioning(FakeChallengeStores stores, string token, InMemoryHttp01Solver owner)
        {
            _stores = stores;
            _token = token;
            _owner = owner;
        }

        public string Description => "In-memory HTTP-01 route";

        public ValueTask DisposeAsync()
        {
            _stores.RemoveHttp01(_token);
            _owner.CleanupCalls++;
            return ValueTask.CompletedTask;
        }
    }
}

internal sealed class InMemoryDns01Solver : IAcmeChallengeSolver
{
    private readonly FakeChallengeStores _stores;

    public InMemoryDns01Solver(FakeChallengeStores stores)
    {
        _stores = stores;
    }

    public int ProvisionCalls { get; private set; }
    public int CleanupCalls { get; private set; }
    public List<Dns01ChallengeRecord> Records { get; } = [];

    public bool CanSolve(AcmeChallengeType challengeType, bool wildcard) => challengeType == AcmeChallengeType.Dns01;

    public ValueTask<IAcmeChallengeProvisioning> ProvisionAsync(AcmeChallengeProvisioningContext context, CancellationToken cancellationToken)
    {
        ProvisionCalls++;
        Dns01ChallengeRecord record = Dns01ChallengeRecord.Create(context.BaseDomain, context.KeyAuthorization);
        Records.Add(record);
        _stores.AddDnsTxt(record.RecordName, record.RecordValue);
        return ValueTask.FromResult<IAcmeChallengeProvisioning>(new Provisioning(_stores, record, this));
    }

    private sealed class Provisioning : IAcmeChallengeProvisioning
    {
        private readonly FakeChallengeStores _stores;
        private readonly Dns01ChallengeRecord _record;
        private readonly InMemoryDns01Solver _owner;

        public Provisioning(FakeChallengeStores stores, Dns01ChallengeRecord record, InMemoryDns01Solver owner)
        {
            _stores = stores;
            _record = record;
            _owner = owner;
        }

        public string Description => "In-memory DNS TXT store";

        public ValueTask DisposeAsync()
        {
            _stores.RemoveDnsTxt(_record.RecordName, _record.RecordValue);
            _owner.CleanupCalls++;
            return ValueTask.CompletedTask;
        }
    }
}

internal sealed class InMemoryTlsAlpn01Solver : IAcmeChallengeSolver
{
    private readonly FakeChallengeStores _stores;

    public InMemoryTlsAlpn01Solver(FakeChallengeStores stores)
    {
        _stores = stores;
    }

    public int ProvisionCalls { get; private set; }
    public int CleanupCalls { get; private set; }

    public bool CanSolve(AcmeChallengeType challengeType, bool wildcard) => challengeType == AcmeChallengeType.TlsAlpn01 && !wildcard;

    public ValueTask<IAcmeChallengeProvisioning> ProvisionAsync(AcmeChallengeProvisioningContext context, CancellationToken cancellationToken)
    {
        ProvisionCalls++;
        using X509Certificate2 certificate = AcmeTlsAlpn01.CreateValidationCertificate(context.BaseDomain, context.KeyAuthorization);
        byte[] der = certificate.Export(X509ContentType.Cert);
        _stores.SetTlsAlpn(context.BaseDomain, der);
        return ValueTask.FromResult<IAcmeChallengeProvisioning>(new Provisioning(_stores, context.BaseDomain, this));
    }

    private sealed class Provisioning : IAcmeChallengeProvisioning
    {
        private readonly FakeChallengeStores _stores;
        private readonly string _domain;
        private readonly InMemoryTlsAlpn01Solver _owner;

        public Provisioning(FakeChallengeStores stores, string domain, InMemoryTlsAlpn01Solver owner)
        {
            _stores = stores;
            _domain = domain;
            _owner = owner;
        }

        public string Description => "In-memory TLS-ALPN-01 certificate store";

        public ValueTask DisposeAsync()
        {
            _stores.RemoveTlsAlpn(_domain);
            _owner.CleanupCalls++;
            return ValueTask.CompletedTask;
        }
    }
}

/// <summary>
/// Simulates an operator at a terminal/UI: each prompt becomes a readable request; the test adds
/// the TXT record to the simulated DNS store and calls Continue, or Decline to cancel.
/// </summary>
internal sealed class FakeManualDnsPrompt : IManualDnsPrompt
{
    private readonly Channel<ManualDnsTxtRequest> _requests = Channel.CreateUnbounded<ManualDnsTxtRequest>();
    private readonly Channel<ManualDnsTxtCleanup> _cleanups = Channel.CreateUnbounded<ManualDnsTxtCleanup>();
    private readonly ConcurrentDictionary<string, TaskCompletionSource<bool>> _decisions = new(StringComparer.Ordinal);

    public int WaitCalls { get; private set; }

    public async ValueTask<bool> WaitForTxtRecordAsync(ManualDnsTxtRequest request, CancellationToken cancellationToken)
    {
        WaitCalls++;
        TaskCompletionSource<bool> decision = new(TaskCreationOptions.RunContinuationsAsynchronously);
        _decisions[request.RecordValue] = decision;
        await _requests.Writer.WriteAsync(request, cancellationToken);
        return await decision.Task.WaitAsync(cancellationToken);
    }

    public async ValueTask TxtRecordCanBeRemovedAsync(ManualDnsTxtCleanup request, CancellationToken cancellationToken)
    {
        await _cleanups.Writer.WriteAsync(request, cancellationToken);
    }

    public ValueTask<ManualDnsTxtRequest> ReadNextRequestAsync(CancellationToken cancellationToken = default) => _requests.Reader.ReadAsync(cancellationToken);

    public ValueTask<ManualDnsTxtCleanup> ReadNextCleanupAsync(CancellationToken cancellationToken = default) => _cleanups.Reader.ReadAsync(cancellationToken);

    public bool HasPendingRequest => _requests.Reader.Count > 0;

    public bool HasPendingCleanup => _cleanups.Reader.Count > 0;

    public void Continue(ManualDnsTxtRequest request) => _decisions[request.RecordValue].TrySetResult(true);

    public void Decline(ManualDnsTxtRequest request) => _decisions[request.RecordValue].TrySetResult(false);
}

internal sealed class AcmeHarnessOptions
{
    public IReadOnlyList<AcmeChallengeType> AllowedTypes { get; set; } = [AcmeChallengeType.Http01, AcmeChallengeType.Dns01, AcmeChallengeType.TlsAlpn01];
    public AcmeRetryOptions Retry { get; set; } = new();
    public AcmePollingOptions Polling { get; set; } = new();
    public double JitterSample { get; set; } = 0.5;
    public bool TermsAgreed { get; set; } = true;
    public bool PinTestRoot { get; set; } = true;
    public bool AutoDns01Solver { get; set; } = true;
    public bool ManualDns01Solver { get; set; } = true;
    public bool Http01Solver { get; set; } = true;
    public bool TlsAlpn01Solver { get; set; } = true;
}

/// <summary>Wires a mock CA to the ACME client, challenge solvers, holder and recording seams.</summary>
internal sealed class AcmeHarness : IDisposable
{
    public AcmeHarness(Action<AcmeHarnessOptions>? configure = null)
    {
        AcmeHarnessOptions options = new();
        configure?.Invoke(options);
        Options = options;

        Server = new MockAcmeServer();
        Clock = new FixedTimeProvider(DateTimeOffset.UtcNow);
        Server.TimeProvider = Clock;
        AccountKey = AcmeAccountKey.Generate();
        Http = new HttpClient(Server, disposeHandler: false);
        Waiter = new RecordingWaiter();
        Logger = new RecordingLogger();
        Client = new AcmeClient(new AcmeClientOptions
        {
            DirectoryUrl = MockAcmeServer.DirectoryUrl,
            AccountKey = AccountKey,
            Transport = new HttpClientAcmeTransport(Http),
            Waiter = Waiter,
            TimeProvider = Clock,
            Logger = Logger,
            Retry = options.Retry,
            Polling = options.Polling,
            JitterSource = () => options.JitterSample,
        });
        Holder = new TlsCertificateHolder();
        ManualPrompt = new FakeManualDnsPrompt();
        Http01Solver = new InMemoryHttp01Solver(Server.Stores);
        Dns01Solver = new InMemoryDns01Solver(Server.Stores);
        TlsAlpn01Solver = new InMemoryTlsAlpn01Solver(Server.Stores);

        List<IAcmeChallengeSolver> solvers = [];
        if (options.Http01Solver)
        {
            solvers.Add(Http01Solver);
        }

        if (options.AutoDns01Solver)
        {
            solvers.Add(Dns01Solver);
        }

        if (options.TlsAlpn01Solver)
        {
            solvers.Add(TlsAlpn01Solver);
        }

        if (options.ManualDns01Solver)
        {
            solvers.Add(new ManualDns01ChallengeSolver(ManualPrompt));
        }

        Solvers = solvers;
        Manager = new AcmeCertificateManager(
            Client,
            new AcmeAccountRegistration { ContactEmail = "admin@example.com", TermsOfServiceAgreed = options.TermsAgreed },
            solvers,
            Holder,
            trustedRoots: options.PinTestRoot ? Server.CreateTrustRoots() : null,
            logger: Logger,
            timeProvider: Clock);
    }

    public AcmeHarnessOptions Options { get; }
    public MockAcmeServer Server { get; }
    public FakeChallengeStores Stores => Server.Stores;
    public FixedTimeProvider Clock { get; }
    public AcmeAccountKey AccountKey { get; }
    public HttpClient Http { get; }
    public RecordingWaiter Waiter { get; }
    public RecordingLogger Logger { get; }
    public AcmeClient Client { get; }
    public TlsCertificateHolder Holder { get; }
    public FakeManualDnsPrompt ManualPrompt { get; }
    public InMemoryHttp01Solver Http01Solver { get; }
    public InMemoryDns01Solver Dns01Solver { get; }
    public InMemoryTlsAlpn01Solver TlsAlpn01Solver { get; }
    public AcmeCertificateManager Manager { get; }
    public IReadOnlyList<IAcmeChallengeSolver> Solvers { get; }

    public Task<AcmeObtainResult> ObtainAsync(params string[] domains) => Manager.ObtainAsync(domains, Options.AllowedTypes);

    public async Task<TlsCertificateBundle> IssueInitialAsync(params string[] domains)
    {
        AcmeObtainResult result = await ObtainAsync(domains.Length == 0 ? ["example.com"] : domains);
        Assert.True(result.Succeeded, result.Failure is null ? "obtain failed" : $"{result.Failure.Stage}/{result.Failure.Code}: {result.Failure.Message}");
        TlsCertificateBundle bundle = result.Certificate!;
        Assert.Same(bundle, Holder.Current);
        return bundle;
    }

    public void Dispose()
    {
        Http.Dispose();
        Holder.Dispose();
        AccountKey.Dispose();
        Server.Dispose();
    }
}
