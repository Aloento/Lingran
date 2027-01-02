using System.Net;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Net.Security;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;

namespace Lingran.FastTcp.Appearance;

/// <summary>Short-lived bootstrap credential returned by the cover front door's HTTPS endpoint.</summary>
public sealed record FakeTcpBootstrapLease(string Token, DateTimeOffset ExpiresAt, int TargetPort)
{
    public override string ToString() => $"BootstrapLease(targetPort={TargetPort}, expiresAt={ExpiresAt:O}, token=<redacted>)";
}

/// <summary>Raised when the bootstrap endpoint refuses or returns an invalid response.</summary>
public sealed class FakeTcpBootstrapHttpException : Exception
{
    public FakeTcpBootstrapHttpException(string message, HttpStatusCode? statusCode = null) : base(message) => StatusCode = statusCode;
    public HttpStatusCode? StatusCode { get; }
}

/// <summary>
/// Fetches a FastTCP bootstrap token over the standard HTTPS cover surface using a Bearer credential. The default
/// handler requires TLS 1.3, system certificate validation (or caller-supplied explicit trust roots), no redirects, no cookies and no compression. The
/// short-lived FastTCP token returned in the JSON body is distinct from the Bearer credential used for the call.
/// </summary>
public sealed class FakeTcpBootstrapHttpClient : IDisposable
{
    public const string DefaultPath = "/api/fasttcp/bootstrap";
    public const int MaxTrustRoots = 64;
    private const int MaximumResponseBytes = 4096;
    private readonly HttpClient _http;
    private readonly Uri _bootstrapUri;
    private readonly string _bearerToken;
    private readonly int _expectedTargetPort;
    private int _disposed;

    public FakeTcpBootstrapHttpClient(Uri coverBaseUri, string bearerToken, int expectedTargetPort,
        HttpMessageHandler? handler = null, string bootstrapPath = DefaultPath, IReadOnlyList<X509Certificate2>? trustRoots = null)
    {
        ArgumentNullException.ThrowIfNull(coverBaseUri);
        if (!coverBaseUri.IsAbsoluteUri || coverBaseUri.Scheme != Uri.UriSchemeHttps)
            throw new ArgumentException("The bootstrap endpoint must be an absolute HTTPS URI.", nameof(coverBaseUri));
        ArgumentException.ThrowIfNullOrWhiteSpace(bearerToken);
        if (expectedTargetPort is < 1 or > 65535) throw new ArgumentOutOfRangeException(nameof(expectedTargetPort));
        if (bootstrapPath is null || !bootstrapPath.StartsWith('/')) throw new ArgumentException("bootstrapPath must be absolute.", nameof(bootstrapPath));
        _bootstrapUri = new Uri(coverBaseUri, bootstrapPath);
        if (!_bootstrapUri.IsAbsoluteUri || _bootstrapUri.Scheme != Uri.UriSchemeHttps)
            throw new ArgumentException("The resolved bootstrap URI must use HTTPS.", nameof(bootstrapPath));
        _bearerToken = bearerToken;
        _expectedTargetPort = expectedTargetPort;
        if (trustRoots is not null)
        {
            if (trustRoots.Count > MaxTrustRoots) throw new ArgumentOutOfRangeException(nameof(trustRoots), "At most " + MaxTrustRoots + " trust roots are supported.");
            foreach (X509Certificate2? root in trustRoots)
            {
                if (root is null) throw new ArgumentException("TrustRoots must not contain null entries.", nameof(trustRoots));
            }
        }
        if (handler is not null && trustRoots is { Count: > 0 })
            throw new ArgumentException("TrustRoots applies only to the built-in TLS handler; configure certificate validation on the injected handler instead.", nameof(trustRoots));
        if (handler is null)
        {
            var sslOptions = new SslClientAuthenticationOptions
            {
                EnabledSslProtocols = SslProtocols.Tls13,
            };
            if (trustRoots is { Count: > 0 })
            {
                string expectedHost = coverBaseUri.HostNameType == UriHostNameType.IPv6
                    ? coverBaseUri.Host.Trim('[', ']')
                    : coverBaseUri.DnsSafeHost;
                var validator = new FakeTcpBootstrapCertificateValidator(trustRoots, expectedHost);
                sslOptions.RemoteCertificateValidationCallback = validator.Validate;
            }
            handler = new SocketsHttpHandler
            {
                AllowAutoRedirect = false,
                UseCookies = false,
                AutomaticDecompression = DecompressionMethods.None,
                PooledConnectionLifetime = TimeSpan.FromMinutes(2),
                SslOptions = sslOptions,
            };
        }
        _http = new HttpClient(handler, disposeHandler: true);
    }

    /// <summary>Requests a new FastTCP bootstrap token. The Bearer credential is never placed in the returned lease object.</summary>
    public async ValueTask<FakeTcpBootstrapLease> FetchAsync(CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        using var request = new HttpRequestMessage(HttpMethod.Post, _bootstrapUri);
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", _bearerToken);
        request.Headers.Accept.ParseAdd("application/json");
        using HttpResponseMessage response = await _http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, cancellationToken).ConfigureAwait(false);
        if (response.StatusCode != HttpStatusCode.OK)
            throw new FakeTcpBootstrapHttpException($"The bootstrap endpoint returned HTTP {(int)response.StatusCode}.", response.StatusCode);
        if (response.Content.Headers.ContentLength is > MaximumResponseBytes)
            throw new FakeTcpBootstrapHttpException("The bootstrap response is too large.", response.StatusCode);
        await using Stream body = await response.Content.ReadAsStreamAsync(cancellationToken).ConfigureAwait(false);
        byte[] buffer = new byte[MaximumResponseBytes + 1];
        int total = 0;
        while (total < buffer.Length)
        {
            int read = await body.ReadAsync(buffer.AsMemory(total), cancellationToken).ConfigureAwait(false);
            if (read == 0) break;
            total += read;
        }
        if (total > MaximumResponseBytes) throw new FakeTcpBootstrapHttpException("The bootstrap response is too large.", response.StatusCode);
        return Parse(buffer.AsSpan(0, total));
    }

    private FakeTcpBootstrapLease Parse(ReadOnlySpan<byte> payload)
    {
        try
        {
            using JsonDocument document = JsonDocument.Parse(payload.ToArray());
            JsonElement root = document.RootElement;
            if (root.ValueKind != JsonValueKind.Object) throw new FormatException();
            string? token = root.TryGetProperty("token", out JsonElement tokenElement) && tokenElement.ValueKind == JsonValueKind.String ? tokenElement.GetString() : null;
            if (!FakeTcpBootstrapWire.IsValidEncodedToken(token)) throw new FormatException();
            if (!root.TryGetProperty("expiresAt", out JsonElement expiresElement) || !expiresElement.TryGetDateTimeOffset(out DateTimeOffset expiresAt)) throw new FormatException();
            if (!root.TryGetProperty("targetPort", out JsonElement portElement) || !portElement.TryGetInt32(out int targetPort)) throw new FormatException();
            if (targetPort != _expectedTargetPort) throw new FakeTcpBootstrapHttpException("The bootstrap response is bound to a different target port.");
            return new FakeTcpBootstrapLease(token!, expiresAt, targetPort);
        }
        catch (JsonException exception)
        {
            throw new FakeTcpBootstrapHttpException("The bootstrap response is not valid JSON: " + exception.Message);
        }
        catch (FormatException)
        {
            throw new FakeTcpBootstrapHttpException("The bootstrap response is missing a valid token, expiry or target port.");
        }
    }

    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0) return;
        _http.Dispose();
    }
}
