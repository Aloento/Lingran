using System.Collections.Concurrent;
using System.Net;
using System.Net.Security;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Connections.Features;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.AspNetCore.Hosting.Server.Features;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Server.Kestrel.Core;
using Microsoft.AspNetCore.Server.Kestrel.Https;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using TsubasaSharp.Auth;
using TsubasaSharp.Session;
using TsubasaSharp.TS1;
using TsubasaSharp.HttpLane.Bond;

namespace TsubasaSharp.HttpLane.Hosting.Tests;

/// <summary>Wire facts recorded without retaining credential or group-capability values.</summary>
internal sealed record TlsBondRequestObservation(
    string ConnectionId,
    string HttpProtocol,
    SslProtocols? TlsProtocol,
    bool HasAuthorizationHeader,
    bool HasGroupHeaders);

/// <summary>
/// Real loopback Kestrel HTTPS host restricted to TLS 1.3 and HTTP/2. It composes only public production APIs:
/// public <see cref="HttpLaneBondSessionServer"/> (no injected session factory) and an owned-handler
/// <see cref="HttpLaneCarrierFactory"/> with root trust on the client side. No h2c or unverified-test seam is used.
/// </summary>
internal sealed class TlsBondHostingTestHost : IAsyncDisposable
{
    private readonly WebApplication _application;
    private readonly IssuedBearerToken _issued;
    private readonly X509Certificate2 _root;
    private readonly X509Certificate2 _leaf;
    private readonly ConcurrentQueue<TlsBondRequestObservation> _observations;
    private readonly ConcurrentQueue<string> _logLines;
    private int _disposed;

    public HttpLaneBondSessionServer Server { get; }
    public InMemoryBearerTokenStore Store { get; }
    public BearerTokenService Tokens { get; }
    public Uri Endpoint { get; }
    public string Token { get; }
    public Guid TokenId { get; }
    public Guid DeviceId { get; }
    public int LaneCount { get; }
    public X509Certificate2 TrustRoot => _root;
    public IReadOnlyList<TlsBondRequestObservation> Observations => _observations.ToArray();
    public string LogText => string.Join('\n', _logLines.ToArray());

    private TlsBondHostingTestHost(
        WebApplication application,
        IssuedBearerToken issued,
        X509Certificate2 root,
        X509Certificate2 leaf,
        HttpLaneBondSessionServer server,
        Uri endpoint,
        InMemoryBearerTokenStore store,
        BearerTokenService tokens,
        int laneCount,
        ConcurrentQueue<TlsBondRequestObservation> observations,
        ConcurrentQueue<string> logLines)
    {
        _application = application;
        _issued = issued;
        _root = root;
        _leaf = leaf;
        _observations = observations;
        _logLines = logLines;
        Server = server;
        Endpoint = endpoint;
        Store = store;
        Tokens = tokens;
        Token = issued.RevealSecret();
        TokenId = issued.TokenId;
        DeviceId = issued.DeviceId;
        LaneCount = laneCount;
    }

    public static async Task<TlsBondHostingTestHost> StartAsync(
        HttpLaneSessionHandler handler,
        int laneCount,
        TimeSpan? formationTimeout = null,
        int maxPendingGroups = 16,
        BondCarrierOptions? bondOptions = null)
    {
        ArgumentNullException.ThrowIfNull(handler);
        (X509Certificate2 root, X509Certificate2 leaf) = CreateCertificates();
        var logLines = new ConcurrentQueue<string>();
        var observations = new ConcurrentQueue<TlsBondRequestObservation>();
        var builder = WebApplication.CreateSlimBuilder();
        builder.Logging.ClearProviders();
        builder.Logging.SetMinimumLevel(LogLevel.Information);
        builder.Logging.AddProvider(new RecordingLoggerProvider(logLines));
        builder.WebHost.ConfigureKestrel(options =>
        {
            options.AddServerHeader = false;
            options.Listen(IPAddress.Loopback, 0, listen =>
            {
                listen.Protocols = HttpProtocols.Http2;
                listen.UseHttps(https =>
                {
                    https.ServerCertificate = leaf;
                    https.SslProtocols = SslProtocols.Tls13;
                    https.ClientCertificateMode = ClientCertificateMode.NoCertificate;
                });
            });
        });

        var store = new InMemoryBearerTokenStore();
        var tokens = new BearerTokenService(store);
        builder.Services.AddSingleton<IBearerTokenStore>(store);
        builder.Services.AddOpaqueBearerToken();
        var options = new HttpLaneServerOptions
        {
            Path = "/api/stream",
            MaxPacketSize = 16384,
            OutboundQueueCapacity = 32,
            MaxConcurrentLanes = Math.Max(16, laneCount * 4),
            RequireHttps = true,
            AllowGroupedLanes = true,
            TokenRevalidationInterval = TimeSpan.FromSeconds(1),
        };
        bondOptions ??= new BondCarrierOptions { LaneCount = laneCount, InboundWindowPackets = 64 };
        if (bondOptions.LaneCount != laneCount)
            throw new ArgumentException("The supplied bond policy must match laneCount.", nameof(bondOptions));
        var server = new HttpLaneBondSessionServer(options, bondOptions, handler, formationTimeout, maxPendingGroups);
        IssuedBearerToken issued = await tokens.IssueAsync("real tls13 grouped hosting integration test").ConfigureAwait(false);
        WebApplication? application = null;
        try
        {
            application = builder.Build();
            application.Use(async (context, next) =>
            {
                bool hasGroupHeaders = context.Request.Headers.ContainsKey(HttpLaneGroupAdmission.GroupIdHeader)
                    || context.Request.Headers.ContainsKey(HttpLaneGroupAdmission.CapabilityHeader)
                    || context.Request.Headers.ContainsKey(HttpLaneGroupAdmission.LaneIndexHeader)
                    || context.Request.Headers.ContainsKey(HttpLaneGroupAdmission.LaneCountHeader);
                observations.Enqueue(new TlsBondRequestObservation(
                    context.Connection.Id,
                    context.Request.Protocol,
                    context.Features.Get<ITlsHandshakeFeature>()?.Protocol,
                    context.Request.Headers.ContainsKey("Authorization"),
                    hasGroupHeaders));
                await next(context).ConfigureAwait(false);
            });
            application.Run(async context =>
            {
                if (!await server.Lane.TryHandleAsync(context).ConfigureAwait(false))
                {
                    context.Response.StatusCode = StatusCodes.Status404NotFound;
                    await context.Response.WriteAsync("not a lane path").ConfigureAwait(false);
                }
            });
            await application.StartAsync().ConfigureAwait(false);
            string address = application.Services.GetRequiredService<IServer>().Features
                .Get<IServerAddressesFeature>()!.Addresses.Single();
            var baseUri = new Uri(address, UriKind.Absolute);
            var endpoint = new UriBuilder(Uri.UriSchemeHttps, IPAddress.Loopback.ToString(), baseUri.Port, "/api/stream").Uri;
            return new TlsBondHostingTestHost(application, issued, root, leaf, server, endpoint, store, tokens, laneCount, observations, logLines);
        }
        catch
        {
            issued.Dispose();
            await server.DisposeAsync().ConfigureAwait(false);
            if (application is not null) await application.DisposeAsync().ConfigureAwait(false);
            leaf.Dispose();
            root.Dispose();
            throw;
        }
    }

    /// <summary>Owns a single public HTTP-lane carrier with root trust and explicit TLS 1.3 on its handler.</summary>
    public async Task<HttpLaneClient> ConnectSingleLaneAsync(HttpLaneGroupAdmission group, string? token = null)
    {
        var options = new HttpLaneClientOptions
        {
            Endpoint = Endpoint,
            BearerToken = token ?? Token,
            TrustRoots = [TrustRoot],
            MaxPacketSize = 16384,
            OutboundQueueCapacity = 32,
            Group = group,
        };
        return await HttpLaneClient.ConnectAsync(options).AsTask().WaitAsync(TimeSpan.FromSeconds(10)).ConfigureAwait(false);
    }

    /// <summary>Test-only TLS 1.3 client with exact certificate fingerprint pinning for raw protocol requests.</summary>
    public HttpClient CreateRawTls13HttpClient()
    {
        string fingerprint = Convert.ToHexStringLower(SHA256.HashData(_leaf.RawData));
        var handler = new SocketsHttpHandler
        {
            EnableMultipleHttp2Connections = true,
            AllowAutoRedirect = false,
            AutomaticDecompression = DecompressionMethods.None,
            UseCookies = false,
            ConnectTimeout = TimeSpan.FromSeconds(5),
            SslOptions = new SslClientAuthenticationOptions
            {
                EnabledSslProtocols = SslProtocols.Tls13,
                CertificateRevocationCheckMode = X509RevocationMode.NoCheck,
                RemoteCertificateValidationCallback = (_, certificate, _, errors) =>
                {
                    if (errors != SslPolicyErrors.None
                        && (errors & ~(SslPolicyErrors.RemoteCertificateChainErrors | SslPolicyErrors.RemoteCertificateNameMismatch)) != 0)
                    {
                        return false;
                    }
                    return certificate is not null
                        && string.Equals(
                            Convert.ToHexStringLower(SHA256.HashData(certificate.GetRawCertData())),
                            fingerprint,
                            StringComparison.Ordinal);
                },
            },
        };
        return new HttpClient(handler) { Timeout = Timeout.InfiniteTimeSpan };
    }

    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0) return;
        try
        {
            await Server.DisposeAsync().ConfigureAwait(false);
        }
        finally
        {
            try
            {
                await _application.StopAsync().WaitAsync(TimeSpan.FromSeconds(10)).ConfigureAwait(false);
            }
            finally
            {
                await _application.DisposeAsync().ConfigureAwait(false);
                _issued.Dispose();
                _leaf.Dispose();
                _root.Dispose();
            }
        }
    }

    private static (X509Certificate2 Root, X509Certificate2 Leaf) CreateCertificates()
    {
        X509Certificate2? root = null;
        X509Certificate2? leaf = null;
        try
        {
            using ECDsa rootKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            var rootRequest = new CertificateRequest("CN=T1 Bond Test Root", rootKey, HashAlgorithmName.SHA256);
            rootRequest.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
            rootRequest.CertificateExtensions.Add(new X509KeyUsageExtension(
                X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign | X509KeyUsageFlags.DigitalSignature, true));
            rootRequest.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(rootRequest.PublicKey, false));
            using X509Certificate2 rootWithKey = rootRequest.CreateSelfSigned(
                DateTimeOffset.UtcNow.AddMinutes(-5), DateTimeOffset.UtcNow.AddDays(2));

            using ECDsa leafKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            var leafRequest = new CertificateRequest("CN=localhost", leafKey, HashAlgorithmName.SHA256);
            leafRequest.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
            leafRequest.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));
            leafRequest.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(
                new OidCollection { new Oid("1.3.6.1.5.5.7.3.1") }, false));
            var names = new SubjectAlternativeNameBuilder();
            names.AddDnsName("localhost");
            names.AddIpAddress(IPAddress.Loopback);
            leafRequest.CertificateExtensions.Add(names.Build());
            leafRequest.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(leafRequest.PublicKey, false));
            byte[] serial = RandomNumberGenerator.GetBytes(16);
            serial[0] = (byte)((serial[0] & 0x7F) | 0x01);
            using X509Certificate2 issued = leafRequest.Create(
                rootWithKey, DateTimeOffset.UtcNow.AddMinutes(-5), DateTimeOffset.UtcNow.AddDays(1), serial);
            using X509Certificate2 leafWithKey = issued.CopyWithPrivateKey(leafKey);
            leaf = X509CertificateLoader.LoadPkcs12(
                leafWithKey.Export(X509ContentType.Pkcs12, string.Empty),
                string.Empty,
                X509KeyStorageFlags.Exportable);
            root = X509CertificateLoader.LoadCertificate(rootWithKey.RawData);
            return (root, leaf);
        }
        catch
        {
            leaf?.Dispose();
            root?.Dispose();
            throw;
        }
    }

    private sealed class RecordingLoggerProvider : ILoggerProvider
    {
        private readonly ConcurrentQueue<string> _lines;

        public RecordingLoggerProvider(ConcurrentQueue<string> lines) => _lines = lines;

        public ILogger CreateLogger(string categoryName) => new RecordingLogger(categoryName, _lines);
        public void Dispose() { }
    }

    private sealed class RecordingLogger : ILogger
    {
        private readonly string _category;
        private readonly ConcurrentQueue<string> _lines;

        public RecordingLogger(string category, ConcurrentQueue<string> lines)
        {
            _category = category;
            _lines = lines;
        }

        public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;
        public bool IsEnabled(LogLevel logLevel) => logLevel != LogLevel.None && logLevel >= LogLevel.Information;

        public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception, Func<TState, Exception?, string> formatter)
        {
            if (!IsEnabled(logLevel)) return;
            _lines.Enqueue($"{logLevel}:{_category}:{formatter(state, exception)}:{exception}");
        }
    }
}

/// <summary>Public production client composition over owned TLS 1.3 handler carriers and one Ts1Session.</summary>
internal sealed class TlsBondedClient : IAsyncDisposable
{
    private int _disposed;

    public BondCarrierConnection Connection { get; }
    public Ts1Session Session { get; }
    public HttpLaneGroupAdmission PrimaryGroup { get; }

    private TlsBondedClient(BondCarrierConnection connection, Ts1Session session, HttpLaneGroupAdmission primaryGroup)
    {
        Connection = connection;
        Session = session;
        PrimaryGroup = primaryGroup;
    }

    public static async Task<TlsBondedClient> ConnectAsync(TlsBondHostingTestHost host, int laneCount, BondCarrierOptions? bondOptions = null)
    {
        ArgumentNullException.ThrowIfNull(host);
        string groupId = HttpLaneGroupAdmission.NewGroupId();
        string capability = HttpLaneGroupAdmission.NewCapability();
        var children = new ITs1CarrierFactory[laneCount];
        HttpLaneGroupAdmission? primary = null;
        for (int index = 0; index < laneCount; index++)
        {
            HttpLaneGroupAdmission group = HttpLaneGroupAdmission.Create(groupId, capability, index, laneCount);
            primary ??= group;
            var options = new HttpLaneClientOptions
            {
                Endpoint = host.Endpoint,
                BearerToken = host.Token,
                TrustRoots = [host.TrustRoot],
                MaxPacketSize = 16384,
                OutboundQueueCapacity = 32,
                Group = group,
            };
            children[index] = new HttpLaneCarrierFactory(options);
        }
        bondOptions ??= new BondCarrierOptions { LaneCount = laneCount, InboundWindowPackets = 64 };
        var factory = new BondCarrierFactory(children, bondOptions);
        ITs1CarrierConnection opened = await factory.ConnectAsync(new Ts1CarrierConnectContext(Generation: 1, AttemptNumber: 1))
            .AsTask().WaitAsync(TimeSpan.FromSeconds(25)).ConfigureAwait(false);
        BondCarrierConnection bond = opened as BondCarrierConnection
            ?? throw new InvalidOperationException("The bonded factory did not return a BondCarrierConnection.");
        Ts1Session? session = null;
        try
        {
            session = new Ts1Session(
                bond,
                new Ts1SessionOptions { PingIdleMs = 600_000, PingTimeoutMs = 600_000 },
                tickIntervalMs: 10);
            return new TlsBondedClient(bond, session, primary!);
        }
        catch
        {
            if (session is not null) await session.DisposeAsync().ConfigureAwait(false);
            await bond.DisposeAsync().ConfigureAwait(false);
            throw;
        }
    }

    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0) return;
        try
        {
            await Session.DisposeAsync().AsTask().WaitAsync(TimeSpan.FromSeconds(5)).ConfigureAwait(false);
        }
        finally
        {
            await Connection.DisposeAsync().AsTask().WaitAsync(TimeSpan.FromSeconds(5)).ConfigureAwait(false);
        }
    }
}
