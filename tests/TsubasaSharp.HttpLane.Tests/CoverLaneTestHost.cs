using System.Net;
using System.Net.Security;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Microsoft.Extensions.DependencyInjection;
using TsubasaSharp.Auth;
using TsubasaSharp.Cover;
using TsubasaSharp.Cover.Certificates;

namespace TsubasaSharp.HttpLane.Tests;

/// <summary>
/// Real CoverServer public HTTPS listener composed with the authenticated lane solely through the supported
/// preprocessor and service-registration hooks. The test supplies an in-memory bearer store so it can issue and
/// revoke tokens. On this Windows 10 host the Cover listener negotiates TLS 1.2; this is a functional composition
/// test, not evidence for the TLS 1.3 gate.
/// </summary>
internal sealed class CoverLaneTestHost : IAsyncDisposable
{
    private readonly IssuedBearerToken _issued;
    private readonly string _certificateFingerprint;

    public HttpLaneServer Lane { get; }
    public CoverServer Cover { get; }
    public IBearerTokenStore Store { get; }
    public BearerTokenService Tokens { get; }
    public string Token { get; }
    public Guid TokenId => _issued.TokenId;
    public Guid DeviceId => _issued.DeviceId;
    public string DeviceLabel => _issued.Label;
    public Uri BaseAddress { get; }
    public Uri Endpoint { get; }
    public SslProtocols TestTlsProtocols { get; }

    public CoverLaneTestHost(
        HttpLaneServer lane,
        SslProtocols testTlsProtocols,
        IBearerTokenStore? tokenStore = null,
        TimeProvider? timeProvider = null)
    {
        Lane = lane;
        TestTlsProtocols = testTlsProtocols;
        Store = tokenStore ?? new InMemoryBearerTokenStore();
        Tokens = new BearerTokenService(Store, timeProvider);
        _issued = Tokens.IssueAsync("cover public-port integration test").AsTask().GetAwaiter().GetResult();
        Token = _issued.RevealSecret();
        Cover = new CoverServer(new CoverServerOptions
        {
            Mode = CoverSiteMode.Welcome,
            ListenAddress = IPAddress.Loopback,
            ListenPort = 0,
            EnableHttp1 = false,
            EnableHttp2 = true,
            TlsProtocols = testTlsProtocols,
            Certificates = new CoverCertificateOptions
            {
                Source = SelfSignedCertificateSource.Create(["127.0.0.1"]),
                Domains = ["127.0.0.1"],
                ExplicitlyAllowSelfSigned = true,
            },
            Preprocessor = lane.TryHandleAsync,
            EnableHttpLaneHttp2Tuning = true,
            ConfigureServices = services =>
            {
                services.AddSingleton<IBearerTokenStore>(Store);
                if (timeProvider is not null) services.AddSingleton<TimeProvider>(timeProvider);
                services.AddOpaqueBearerToken();
                // The lane challenges explicitly; Cover's minimal host has no routing services,
                // so AddAuthorization() cannot be activated there.
            },
        });
        try
        {
            Cover.StartAsync().GetAwaiter().GetResult();
            // Trust exactly the self-signed leaf that Cover itself validated; the test client below still rejects
            // host-name and other TLS validation errors.
            _certificateFingerprint = Cover.CertificateStatus.Sha256Fingerprint ?? throw new InvalidOperationException("Cover did not report its certificate fingerprint.");
            BaseAddress = new Uri("https://127.0.0.1:" + Cover.BoundPort + "/", UriKind.Absolute);
            Endpoint = new Uri(BaseAddress, "api/stream");
        }
        catch
        {
            Cover.DisposeAsync().AsTask().GetAwaiter().GetResult();
            _issued.Dispose();
            throw;
        }
    }

    /// <summary>
    /// Creates a standard HttpClient HTTP/2 client that pins this test server's self-signed leaf only when the
    /// only validation error is an untrusted chain. Host-name mismatches and other errors are never accepted.
    /// </summary>
    public HttpClient CreateTrustedClient()
    {
        var handler = new SocketsHttpHandler
        {
            EnableMultipleHttp2Connections = false,
            AllowAutoRedirect = false,
            AutomaticDecompression = DecompressionMethods.None,
            UseCookies = false,
            SslOptions = new SslClientAuthenticationOptions
            {
                EnabledSslProtocols = TestTlsProtocols,
                RemoteCertificateValidationCallback = (_, certificate, _, errors) =>
                {
                    if (errors == SslPolicyErrors.None)
                    {
                        return true;
                    }

                    return errors == SslPolicyErrors.RemoteCertificateChainErrors
                        && certificate is not null
                        && string.Equals(Convert.ToHexStringLower(SHA256.HashData(certificate.GetRawCertData())), _certificateFingerprint, StringComparison.Ordinal);
                },
            },
        };
        return new HttpClient(handler) { Timeout = Timeout.InfiniteTimeSpan };
    }

    public async ValueTask DisposeAsync()
    {
        try
        {
            await Cover.DisposeAsync().ConfigureAwait(false);
        }
        finally
        {
            _issued.Dispose();
        }
    }
}
