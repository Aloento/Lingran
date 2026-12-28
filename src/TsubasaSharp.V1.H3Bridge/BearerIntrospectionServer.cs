using System.Buffers;
using System.Net;
using System.Runtime.ExceptionServices;
using System.Security.Claims;
using System.Text.Json;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.AspNetCore.Hosting.Server.Features;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Server.Kestrel.Core;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using TsubasaSharp.V1.Auth;

namespace TsubasaSharp.V1.H3Bridge;

/// <summary>Hosts a loopback-only, authenticated h2c POST endpoint that introspects existing bearer tokens.</summary>
/// <remarks>
/// A keyed preflight challenge is verified before the Authorization field is sent. The endpoint
/// delegates token validation to <see cref="BearerTokenService"/> through the existing <c>Bearer</c>
/// authentication handler. Initial authentication returns a signed JSON response carrying a single-use
/// fabric capability; the signed <c>revalidate</c> phase rechecks an already-open lane without issuing
/// another capability.
/// Local proof failures get an empty 400; every rejected token gets the same empty 401 response.
/// The channel is authenticated, not encrypted. The server does not log request headers.
/// </remarks>
public sealed class BearerIntrospectionServer : IAsyncDisposable
{
    private readonly BearerTokenService _tokens;
    private readonly H3LocalTrust _trust;
    private readonly BearerIntrospectionServerOptions _options;
    private readonly object _sync = new();
    private WebApplication? _app;
    private EndpointState _state;
    private bool _disposed;
    private Uri? _endpoint;
    private int _boundPort;

    /// <summary>Creates a server that has not yet bound a port.</summary>
    /// <param name="tokens">The existing bearer token service used for all token validation.</param>
    /// <param name="trust">The per-launch local trust state shared with the edge and fabric listener.</param>
    /// <param name="options">Optional listener and path settings; defaults are used when omitted.</param>
    public BearerIntrospectionServer(BearerTokenService tokens, H3LocalTrust trust, BearerIntrospectionServerOptions? options = null)
    {
        ArgumentNullException.ThrowIfNull(tokens);
        ArgumentNullException.ThrowIfNull(trust);
        _tokens = tokens;
        _trust = trust;
        _options = options ?? new BearerIntrospectionServerOptions();
        ValidateOptions(_options);
    }

    /// <summary>The full loopback endpoint URI after a successful start, otherwise null. It remains readable after stop.</summary>
    public Uri? Endpoint
    {
        get
        {
            lock (_sync)
            {
                return _endpoint;
            }
        }
    }

    /// <summary>The bound loopback TCP port after a successful start; zero before start. It remains readable after stop.</summary>
    public int BoundPort
    {
        get
        {
            lock (_sync)
            {
                return _boundPort;
            }
        }
    }

    /// <summary>Starts the h2c listener on IPv4 loopback. May be called only once.</summary>
    /// <param name="cancellationToken">Cancels startup; a failed startup cannot be restarted.</param>
    /// <exception cref="InvalidOperationException">The server was already started or stopped.</exception>
    /// <exception cref="ObjectDisposedException">The server has been disposed.</exception>
    public async Task StartAsync(CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        lock (_sync)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            if (_state != EndpointState.Created)
            {
                throw new InvalidOperationException("The introspection server can only be started once.");
            }

            _state = EndpointState.Starting;
        }

        WebApplication? app = null;
        try
        {
            app = BuildApplication();
            await app.StartAsync(cancellationToken).ConfigureAwait(false);
            IEnumerable<string> reportedAddresses = app.Services.GetRequiredService<IServer>().Features.Get<IServerAddressesFeature>()?.Addresses ?? [];
            int boundPort = _options.Port != 0 ? _options.Port : FindBoundPort(reportedAddresses) ?? 0;
            if (boundPort == 0)
            {
                throw new InvalidOperationException("Kestrel did not report the bound HTTP port for the ephemeral introspection listener.");
            }

            var endpoint = new Uri(FormattableString.Invariant($"http://127.0.0.1:{boundPort}{_options.Path}"));
            lock (_sync)
            {
                _app = app;
                _boundPort = boundPort;
                _endpoint = endpoint;
                _state = EndpointState.Running;
            }

            app = null;
        }
        catch
        {
            if (app is not null)
            {
                try
                {
                    await app.StopAsync(CancellationToken.None).ConfigureAwait(false);
                }
                catch (Exception)
                {
                }

                try
                {
                    await app.DisposeAsync().ConfigureAwait(false);
                }
                catch (Exception)
                {
                }
            }

            lock (_sync)
            {
                _state = EndpointState.Stopped;
            }

            throw;
        }
    }

    /// <summary>Stops and disposes the Kestrel host. Safe to call more than once and before start.</summary>
    /// <param name="cancellationToken">Cancels waiting for shutdown; cleanup is still attempted.</param>
    /// <exception cref="InvalidOperationException">The server is currently starting.</exception>
    public async Task StopAsync(CancellationToken cancellationToken = default)
    {
        WebApplication? app;
        lock (_sync)
        {
            if (_state == EndpointState.Starting)
            {
                throw new InvalidOperationException("The introspection server cannot be stopped while it is starting.");
            }

            if (_state is EndpointState.Stopped or EndpointState.Created)
            {
                _state = EndpointState.Stopped;
                return;
            }

            app = _app;
            _app = null;
            _state = EndpointState.Stopped;
        }

        if (app is null)
        {
            return;
        }

        Exception? firstFailure = null;
        try
        {
            await app.StopAsync(cancellationToken).ConfigureAwait(false);
        }
        catch (Exception exception)
        {
            firstFailure = exception;
        }

        try
        {
            await app.DisposeAsync().ConfigureAwait(false);
        }
        catch (Exception exception)
        {
            firstFailure ??= exception;
        }

        if (firstFailure is not null)
        {
            ExceptionDispatchInfo.Capture(firstFailure).Throw();
        }
    }

    /// <summary>Stops the server (if running) and prevents any future start.</summary>
    /// <returns>A task that completes after shutdown cleanup.</returns>
    public async ValueTask DisposeAsync()
    {
        lock (_sync)
        {
            _disposed = true;
        }

        await StopAsync().ConfigureAwait(false);
    }

    private WebApplication BuildApplication()
    {
        var builder = WebApplication.CreateEmptyBuilder(new WebApplicationOptions
        {
            EnvironmentName = Environments.Production,
            ApplicationName = "TsubasaSharp.V1.H3Bridge.BearerIntrospection",
        });
        builder.WebHost.UseKestrelCore();
        builder.Services.AddLogging();
        builder.Services.AddSingleton(_tokens);
        builder.Services
            .AddAuthentication(BearerTokenDefaults.AuthenticationScheme)
            .AddOpaqueBearerToken(options => options.PropagateStoreFailures = true);
        builder.WebHost.ConfigureKestrel(kestrel =>
        {
            kestrel.AddServerHeader = false;
            kestrel.Limits.MaxRequestBodySize = 0;
            kestrel.Limits.MaxRequestHeadersTotalSize = 16 * 1024;
            kestrel.Limits.MaxRequestHeaderCount = 32;
            kestrel.Limits.RequestHeadersTimeout = _options.RequestHeadersTimeout;
            kestrel.Limits.KeepAliveTimeout = _options.KeepAliveTimeout;
            kestrel.Limits.MaxConcurrentConnections = _options.MaxConcurrentConnections;
            kestrel.Limits.Http2.MaxStreamsPerConnection = _options.MaxConcurrentStreams;
            kestrel.Listen(IPAddress.Loopback, _options.Port, listen =>
            {
                listen.Protocols = HttpProtocols.Http2;
            });
        });
        WebApplication app = builder.Build();
        // A scheme registration normally makes WebApplication insert authentication middleware ahead of
        // the terminal handler. Suppress that insertion: this handler owns the authentication call so
        // that a token-service failure is caught and mapped to an empty fail-closed response.
        ((IApplicationBuilder)app).Properties["__AuthenticationMiddlewareSet"] = true;
        app.Run(HandleRequestAsync);
        return app;
    }

    private async Task HandleRequestAsync(HttpContext context)
    {
        try
        {
            string expectedPath = _options.Path;
            IPAddress? remote = context.Connection.RemoteIpAddress;
            if (remote is null || !IPAddress.IsLoopback(remote)
                || !string.Equals(context.Request.Path.Value, expectedPath, StringComparison.Ordinal))
            {
                await WriteEmptyAsync(context, StatusCodes.Status404NotFound).ConfigureAwait(false);
                return;
            }

            if (!HttpMethods.IsPost(context.Request.Method))
            {
                await WriteEmptyAsync(context, StatusCodes.Status400BadRequest).ConfigureAwait(false);
                return;
            }

            if (!TrySingleHeader(context.Request, H3LocalTrust.PhaseHeader, out string phase)
                || string.IsNullOrEmpty(context.Connection.Id))
            {
                await WriteEmptyAsync(context, StatusCodes.Status400BadRequest).ConfigureAwait(false);
                return;
            }

            byte[] clientNonce = [];
            byte[] proof = [];
            byte[] serverNonce = [];
            byte[] authNonce = [];
            bool hasProof = TrySingleHeader(context.Request, H3LocalTrust.ProofHeader, out string proofText)
                && H3LocalTrust.TryDecodeBase64Url32(proofText, out proof);
            if (string.Equals(phase, H3LocalTrust.ChallengePhase, StringComparison.Ordinal))
            {
                bool hasClientNonce = TrySingleHeader(context.Request, H3LocalTrust.NonceHeader, out string clientNonceText)
                    && H3LocalTrust.TryDecodeBase64Url32(clientNonceText, out clientNonce);
                if (!hasClientNonce || !hasProof
                    || context.Request.Headers.ContainsKey("Authorization")
                    || !_trust.VerifyIntrospectChallengeRequest(expectedPath, clientNonce, proof))
                {
                    await WriteEmptyAsync(context, StatusCodes.Status400BadRequest).ConfigureAwait(false);
                    return;
                }

                (byte[] challengeNonce, byte[] challengeProof) = _trust.BeginIntrospectChallenge(context.Connection.Id, expectedPath, clientNonce);
                context.Response.StatusCode = StatusCodes.Status200OK;
                context.Response.ContentLength = 0;
                context.Response.Headers.CacheControl = "no-store";
                context.Response.Headers[H3LocalTrust.ServerNonceHeader] = H3LocalTrust.EncodeBase64Url(challengeNonce);
                context.Response.Headers[H3LocalTrust.ProofHeader] = H3LocalTrust.EncodeBase64Url(challengeProof);
                return;
            }

            bool revalidate = string.Equals(phase, H3LocalTrust.RevalidatePhase, StringComparison.Ordinal);
            if (!revalidate && !string.Equals(phase, H3LocalTrust.AuthenticatePhase, StringComparison.Ordinal))
            {
                await WriteEmptyAsync(context, StatusCodes.Status400BadRequest).ConfigureAwait(false);
                return;
            }

            bool hasServerNonce = TrySingleHeader(context.Request, H3LocalTrust.ServerNonceHeader, out string serverNonceText)
                && H3LocalTrust.TryDecodeBase64Url32(serverNonceText, out serverNonce);
            bool hasAuthNonce = TrySingleHeader(context.Request, H3LocalTrust.NonceHeader, out string authNonceText)
                && H3LocalTrust.TryDecodeBase64Url32(authNonceText, out authNonce);
            if (!TrySingleHeader(context.Request, "Authorization", out string authorization)
                || !hasProof || !hasServerNonce || !hasAuthNonce)
            {
                await WriteEmptyAsync(context, StatusCodes.Status400BadRequest).ConfigureAwait(false);
                return;
            }

            bool localProofValid = revalidate
                ? _trust.VerifyIntrospectRevalidate(
                    context.Connection.Id, expectedPath, serverNonce, authNonce, authorization, proof, out clientNonce)
                : _trust.VerifyIntrospectAuthenticate(
                    context.Connection.Id, expectedPath, serverNonce, authNonce, authorization, proof, out clientNonce);
            if (!localProofValid)
            {
                await WriteEmptyAsync(context, StatusCodes.Status400BadRequest).ConfigureAwait(false);
                return;
            }

            AuthenticateResult result;
            try
            {
                result = await context.AuthenticateAsync(BearerTokenDefaults.AuthenticationScheme).ConfigureAwait(false);
            }
            catch (Exception)
            {
                await WriteEmptyAsync(context, StatusCodes.Status503ServiceUnavailable).ConfigureAwait(false);
                return;
            }

            ClaimsPrincipal? principal = result.Principal;
            if (!result.Succeeded || principal is null)
            {
                await WriteEmptyAsync(context, StatusCodes.Status401Unauthorized).ConfigureAwait(false);
                return;
            }

            string? subject = principal.FindFirst(BearerTokenClaimTypes.DeviceId)?.Value;
            string? tokenId = principal.FindFirst(BearerTokenClaimTypes.TokenId)?.Value;
            if (!IsValidIdentityClaim(subject) || !IsValidIdentityClaim(tokenId))
            {
                await WriteEmptyAsync(context, StatusCodes.Status503ServiceUnavailable).ConfigureAwait(false);
                return;
            }

            byte[] body;
            byte[] responseProof;
            if (revalidate)
            {
                // Revalidation checks liveness only. It must not consume the bounded
                // single-use capability table or return a reusable fabric credential.
                body = CreateActiveIdentityPayload(subject!, tokenId!);
                responseProof = _trust.IntrospectRevalidateResponseProof(expectedPath, clientNonce, serverNonce, authNonce, body);
            }
            else
            {
                if (!_trust.TryIssueCapability(subject!, tokenId!, out string capability))
                {
                    await WriteEmptyAsync(context, StatusCodes.Status503ServiceUnavailable).ConfigureAwait(false);
                    return;
                }

                body = CreateActivePayload(subject!, tokenId!, capability);
                responseProof = _trust.IntrospectResponseProof(expectedPath, clientNonce, serverNonce, authNonce, body);
            }

            context.Response.StatusCode = StatusCodes.Status200OK;
            context.Response.ContentType = "application/json";
            context.Response.ContentLength = body.Length;
            context.Response.Headers.CacheControl = "no-store";
            context.Response.Headers[H3LocalTrust.ProofHeader] = H3LocalTrust.EncodeBase64Url(responseProof);
            await context.Response.Body.WriteAsync(body, context.RequestAborted).ConfigureAwait(false);
        }
        catch (Exception) when (!context.Response.HasStarted)
        {
            try
            {
                context.Response.Clear();
                context.Response.StatusCode = StatusCodes.Status503ServiceUnavailable;
                context.Response.ContentLength = 0;
                context.Response.Headers.CacheControl = "no-store";
            }
            catch (Exception)
            {
                context.Abort();
            }
        }
        catch (Exception)
        {
            context.Abort();
        }
    }

    private static Task WriteEmptyAsync(HttpContext context, int statusCode)
    {
        context.Response.StatusCode = statusCode;
        context.Response.ContentLength = 0;
        context.Response.Headers.CacheControl = "no-store";
        return Task.CompletedTask;
    }

    private static bool TrySingleHeader(HttpRequest request, string name, out string value)
    {
        value = string.Empty;
        if (!request.Headers.TryGetValue(name, out Microsoft.Extensions.Primitives.StringValues values) || values.Count != 1)
        {
            return false;
        }

        value = values[0] ?? string.Empty;
        return true;
    }

    private static byte[] CreateActivePayload(string subject, string tokenId, string capability)
    {
        var buffer = new ArrayBufferWriter<byte>(128);
        using (var writer = new Utf8JsonWriter(buffer))
        {
            writer.WriteStartObject();
            writer.WriteBoolean("active", true);
            writer.WriteString("sub", subject);
            writer.WriteString("jti", tokenId);
            writer.WriteString(H3LocalTrust.CapabilityProperty, capability);
            writer.WriteEndObject();
        }

        return buffer.WrittenSpan.ToArray();
    }

    private static byte[] CreateActiveIdentityPayload(string subject, string tokenId)
    {
        var buffer = new ArrayBufferWriter<byte>(96);
        using (var writer = new Utf8JsonWriter(buffer))
        {
            writer.WriteStartObject();
            writer.WriteBoolean("active", true);
            writer.WriteString("sub", subject);
            writer.WriteString("jti", tokenId);
            writer.WriteEndObject();
        }

        return buffer.WrittenSpan.ToArray();
    }

    private static bool IsValidIdentityClaim(string? value)
    {
        return value is { Length: >= 1 and <= 128 } && value.All(character => character is >= (char)0x21 and <= (char)0x7e);
    }

    private static int? FindBoundPort(IEnumerable<string> addresses)
    {
        foreach (string address in addresses)
        {
            if (Uri.TryCreate(address, UriKind.Absolute, out Uri? uri)
                && string.Equals(uri.Scheme, Uri.UriSchemeHttp, StringComparison.OrdinalIgnoreCase)
                && uri.Port > 0)
            {
                return uri.Port;
            }
        }

        return null;
    }

    private static void ValidateOptions(BearerIntrospectionServerOptions options)
    {
        if (options.Port is < 0 or > 65535)
        {
            throw new ArgumentOutOfRangeException(nameof(options), "Port must be between 0 and 65535.");
        }

        if (options.MaxConcurrentConnections is < 1 or > 4096)
        {
            throw new ArgumentOutOfRangeException(nameof(options), "MaxConcurrentConnections must be between 1 and 4096.");
        }

        if (options.MaxConcurrentStreams is < 1 or > 4096)
        {
            throw new ArgumentOutOfRangeException(nameof(options), "MaxConcurrentStreams must be between 1 and 4096.");
        }

        if (options.RequestHeadersTimeout < TimeSpan.FromMilliseconds(1) || options.RequestHeadersTimeout > TimeSpan.FromHours(24))
        {
            throw new ArgumentOutOfRangeException(nameof(options), "RequestHeadersTimeout must be between 1 millisecond and 24 hours.");
        }

        if (options.KeepAliveTimeout < TimeSpan.FromMilliseconds(1) || options.KeepAliveTimeout > TimeSpan.FromHours(24))
        {
            throw new ArgumentOutOfRangeException(nameof(options), "KeepAliveTimeout must be between 1 millisecond and 24 hours.");
        }

        string? path = options.Path;
        if (string.IsNullOrEmpty(path) || path.Length > 256 || path[0] != '/')
        {
            throw new ArgumentException("Path must be an absolute path of at most 256 characters starting with /.", nameof(options));
        }

        foreach (char character in path)
        {
            bool allowed = character == '/'
                || character is >= 'a' and <= 'z'
                || character is >= 'A' and <= 'Z'
                || character is >= '0' and <= '9'
                || character is '-' or '.' or '_' or '~';
            if (!allowed)
            {
                throw new ArgumentException("Path may contain only ASCII letters, digits, /, -, ., _ and ~.", nameof(options));
            }
        }
    }

    private enum EndpointState
    {
        Created,
        Starting,
        Running,
        Stopped,
    }

}
