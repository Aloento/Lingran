using System.Collections.Concurrent;
using System.Net;
using System.Net.Http;
using System.Net.Security;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.AspNetCore.Hosting.Server.Features;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

namespace TsubasaSharp.V1.RuleSets.Update.Tests.TestSupport;

internal sealed record RecordedRequest(string Method, string PathAndQuery, IReadOnlyDictionary<string, string> Headers)
{
    public string? Header(string name) => Headers.TryGetValue(name, out string? value) ? value : null;
}

/// <summary>
/// Real loopback HTTPS endpoint backed by Kestrel with an ephemeral test-only certificate.
/// Production code never sees this certificate: the service's internal constructor accepts a
/// handler whose TLS callback pins this specific test certificate. No test root enters state,
/// options, feed data, product defaults or the user's trust store.
/// </summary>
internal sealed class LoopbackHttpsServer : IAsyncDisposable
{
    private readonly WebApplication _app;
    private readonly X509Certificate2 _certificate;
    private readonly ConcurrentQueue<RecordedRequest> _requests = new();
    private bool _disposed;

    private LoopbackHttpsServer(WebApplication app, X509Certificate2 certificate, Uri baseUri, Func<HttpContext, Task> handler)
    {
        _app = app;
        _certificate = certificate;
        BaseUri = baseUri;
        Handler = handler;
    }

    public Uri BaseUri { get; }
    public string CertificateThumbprint => _certificate.Thumbprint;
    public Func<HttpContext, Task> Handler { get; set; }
    public IReadOnlyList<RecordedRequest> Requests => _requests.ToArray();

    public static async Task<LoopbackHttpsServer> StartAsync(Func<HttpContext, Task> handler)
    {
        X509Certificate2 certificate = CreateCertificate();
        WebApplicationBuilder builder = WebApplication.CreateBuilder(new WebApplicationOptions
        {
            EnvironmentName = Environments.Production,
            ApplicationName = "TsubasaSharp.V1.RuleSets.Update.Tests",
        });
        builder.Logging.ClearProviders();
        builder.WebHost.ConfigureKestrel(options => options.Listen(IPAddress.Loopback, 0, listen =>
            listen.UseHttps(https => https.ServerCertificate = certificate)));
        WebApplication app = builder.Build();
        string baseUrl = "";
        LoopbackHttpsServer? server = null;
        app.Run(async context =>
        {
            LoopbackHttpsServer current = server ?? throw new InvalidOperationException("Server was not initialized.");
            Dictionary<string, string> headers = new(StringComparer.OrdinalIgnoreCase);
            foreach (KeyValuePair<string, Microsoft.Extensions.Primitives.StringValues> header in context.Request.Headers)
                headers[header.Key] = header.Value.ToString();
            current._requests.Enqueue(new RecordedRequest(context.Request.Method, context.Request.Path + context.Request.QueryString, headers));
            await current.Handler(context).ConfigureAwait(false);
        });
        await app.StartAsync().ConfigureAwait(false);
        string? address = app.Services.GetRequiredService<IServer>().Features.Get<IServerAddressesFeature>()?.Addresses.Single();
        baseUrl = address ?? throw new InvalidOperationException("The loopback Kestrel server did not publish its address.");
        server = new LoopbackHttpsServer(app, certificate, new Uri(baseUrl + "/"), handler);
        return server;
    }

    /// <summary>Test-only trust: accepts the exact ephemeral server leaf, not any certificate.</summary>
    public HttpMessageHandler CreateTrustingHandler()
    {
        string thumbprint = _certificate.Thumbprint;
        return new SocketsHttpHandler
        {
            AllowAutoRedirect = false,
            UseCookies = false,
            AutomaticDecompression = DecompressionMethods.None,
            SslOptions = new SslClientAuthenticationOptions
            {
                RemoteCertificateValidationCallback = (_, certificate, _, _) =>
                    certificate is not null && string.Equals(certificate.GetCertHashString(), thumbprint, StringComparison.OrdinalIgnoreCase),
            },
        };
    }

    private static X509Certificate2 CreateCertificate()
    {
        using ECDsa key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        CertificateRequest request = new("CN=localhost", key, HashAlgorithmName.SHA256);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, false));
        request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, false));
        request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(new OidCollection { new("1.3.6.1.5.5.7.3.1") }, false));
        SubjectAlternativeNameBuilder names = new();
        names.AddDnsName("localhost");
        names.AddIpAddress(IPAddress.Loopback);
        request.CertificateExtensions.Add(names.Build());
        using X509Certificate2 ephemeral = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(1));
        byte[] pfx = ephemeral.Export(X509ContentType.Pfx);
        return X509CertificateLoader.LoadPkcs12(pfx, null, X509KeyStorageFlags.Exportable);
    }

    public async ValueTask DisposeAsync()
    {
        if (_disposed) return;
        _disposed = true;
        try { await _app.StopAsync().ConfigureAwait(false); }
        catch (Exception) { }
        await _app.DisposeAsync().ConfigureAwait(false);
        _certificate.Dispose();
    }
}
