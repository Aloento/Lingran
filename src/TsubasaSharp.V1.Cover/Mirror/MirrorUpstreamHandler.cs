using System.Net;
using System.Net.Http.Headers;
using System.Security.Authentication;

namespace TsubasaSharp.V1.Cover;

/// <summary>
/// Transport boundary below YARP: validates and pins every hop, follows only same-origin redirects,
/// applies header allowlists and bounds response size before bytes reach YARP's stream copier.
/// </summary>
internal sealed class MirrorUpstreamHandler : DelegatingHandler
{
    private static readonly string[] HopRequestHeaders =
    [
        "Accept", "Accept-Language", "Range", "If-None-Match", "If-Modified-Since",
    ];

    private static readonly string[] HopWebSocketHeaders =
    [
        "Connection", "Upgrade", "Sec-WebSocket-Version", "Sec-WebSocket-Key", "Sec-WebSocket-Protocol", "Sec-WebSocket-Extensions",
    ];

    private readonly MirrorSiteOptions _options;

    public MirrorUpstreamHandler(MirrorSiteOptions options, HttpMessageHandler inner) : base(inner)
    {
        _options = options;
    }

    protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(request);
        if (request.RequestUri is null || !request.Options.TryGetValue(MirrorRequestState.RequestOption, out var state))
            throw new MirrorPolicyException("The mirror request state is missing.");

        var currentUri = request.RequestUri;
        while (true)
        {
            HttpResponseMessage? response = null;
            CancellationTokenSource? headerTimeout = null;
            try
            {
                MirrorTargetPolicy.ValidateTargetUri(currentUri);
                headerTimeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
                headerTimeout.CancelAfter(_options.RequestTimeout);
                await MirrorTargetPolicy.ResolveAndValidateAsync(_options, currentUri.IdnHost, headerTimeout.Token).ConfigureAwait(false);
                using var hopRequest = BuildHopRequest(request, state, currentUri);
                response = await base.SendAsync(hopRequest, headerTimeout.Token).ConfigureAwait(false);
                headerTimeout.Dispose();
                headerTimeout = null;

                var nextUri = GetRedirectTarget(response, currentUri, state);
                if (nextUri is not null)
                {
                    response.Dispose();
                    response = null;
                    currentUri = nextUri;
                    continue;
                }

                if (response.StatusCode == HttpStatusCode.SwitchingProtocols)
                {
                    if (!state.IsWebSocket) throw new MirrorPolicyException("The upstream attempted an unexpected protocol upgrade.");
                    if (!MirrorProxyHandler.IsValidWebSocketUpgradeResponse(response, hopRequest))
                        throw new MirrorPolicyException("The upstream WebSocket handshake was invalid.");
                    state.Upgraded = true;
                    return await WrapResponseContentAsync(response, state, limitBody: false, cancellationToken).ConfigureAwait(false);
                }

                var declaredLength = response.Content.Headers.ContentLength;
                if (declaredLength is not null && declaredLength.Value > _options.MaxResponseBodyBytes)
                {
                    state.Fail(MirrorFailure.ResponseTooLarge);
                    throw new MirrorPolicyException("The upstream response exceeds the configured size limit.");
                }
                return await WrapResponseContentAsync(response, state, limitBody: true, cancellationToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (headerTimeout is not null && headerTimeout.IsCancellationRequested && !cancellationToken.IsCancellationRequested)
            {
                headerTimeout.Dispose();
                response?.Dispose();
                state.Fail(MirrorFailure.Timeout);
                throw new MirrorTimeoutException();
            }
            catch (OperationCanceledException)
            {
                headerTimeout?.Dispose();
                response?.Dispose();
                throw;
            }
            catch (HttpRequestException exception) when (exception.InnerException is MirrorPolicyException)
            {
                headerTimeout?.Dispose();
                response?.Dispose();
                state.Fail(MirrorFailure.Policy);
                throw new MirrorPolicyException("The upstream connection was rejected by the public-target policy.");
            }
            catch (HttpRequestException exception) when (exception.InnerException is MirrorTimeoutException)
            {
                headerTimeout?.Dispose();
                response?.Dispose();
                state.Fail(MirrorFailure.Timeout);
                throw new MirrorTimeoutException();
            }
            catch (MirrorPolicyException)
            {
                headerTimeout?.Dispose();
                response?.Dispose();
                state.Fail(MirrorFailure.Policy);
                throw;
            }
            catch (MirrorTimeoutException)
            {
                headerTimeout?.Dispose();
                response?.Dispose();
                state.Fail(MirrorFailure.Timeout);
                throw;
            }
            catch (HttpRequestException)
            {
                headerTimeout?.Dispose();
                response?.Dispose();
                state.Fail(MirrorFailure.Unreachable);
                throw;
            }
            catch (AuthenticationException)
            {
                headerTimeout?.Dispose();
                response?.Dispose();
                state.Fail(MirrorFailure.Unreachable);
                throw;
            }
            catch (IOException)
            {
                headerTimeout?.Dispose();
                response?.Dispose();
                state.Fail(MirrorFailure.Unreachable);
                throw;
            }
        }
    }

    private Uri? GetRedirectTarget(HttpResponseMessage response, Uri currentUri, MirrorRequestState state)
    {
        if (!IsRedirectStatus(response.StatusCode)) return null;
        if (!_options.FollowRedirects || state.IsWebSocket || state.RedirectCount >= _options.MaxRedirects)
            throw new MirrorPolicyException("The upstream redirect cannot be followed within the configured limit.");
        Uri? location;
        try
        {
            location = response.Headers.Location;
        }
        catch (FormatException)
        {
            throw new MirrorPolicyException("The upstream redirect target is malformed.");
        }
        if (location is null) throw new MirrorPolicyException("The upstream redirect has no valid location.");
        Uri candidate;
        try
        {
            candidate = location.IsAbsoluteUri ? location : new Uri(currentUri, location);
            candidate = new Uri(candidate.GetLeftPart(UriPartial.Query), UriKind.Absolute);
        }
        catch (UriFormatException)
        {
            throw new MirrorPolicyException("The upstream redirect target is malformed.");
        }
        MirrorTargetPolicy.ValidateTargetUri(candidate);
        if (!SameOrigin(currentUri, candidate))
            throw new MirrorPolicyException("The upstream redirect leaves the configured origin.");
        if (!state.VisitedTargets.Add(candidate.AbsoluteUri))
            throw new MirrorPolicyException("The upstream redirect loops.");
        state.RedirectCount++;
        return candidate;
    }

    private static bool SameOrigin(Uri left, Uri right)
        => string.Equals(left.Scheme, right.Scheme, StringComparison.OrdinalIgnoreCase)
            && string.Equals(left.IdnHost, right.IdnHost, StringComparison.OrdinalIgnoreCase)
            && left.Port == right.Port;

    private static bool IsRedirectStatus(HttpStatusCode statusCode)
        => statusCode is HttpStatusCode.MovedPermanently or HttpStatusCode.Found or HttpStatusCode.SeeOther
            or HttpStatusCode.TemporaryRedirect or HttpStatusCode.PermanentRedirect;

    private HttpRequestMessage BuildHopRequest(HttpRequestMessage yarpRequest, MirrorRequestState state, Uri uri)
    {
        var hopRequest = new HttpRequestMessage(new HttpMethod(state.Method), uri)
        {
            Version = HttpVersion.Version11,
            VersionPolicy = HttpVersionPolicy.RequestVersionOrLower,
        };
        hopRequest.Headers.Host = uri.Authority;
        hopRequest.Headers.TryAddWithoutValidation("User-Agent", _options.UserAgent);
        foreach (var name in HopRequestHeaders) CopyJoinedHeader(yarpRequest.Headers, hopRequest.Headers, name);
        if (state.IsWebSocket)
        {
            foreach (var name in HopWebSocketHeaders) CopyJoinedHeader(yarpRequest.Headers, hopRequest.Headers, name);
        }
        return hopRequest;
    }

    private static void CopyJoinedHeader(HttpRequestHeaders source, HttpRequestHeaders destination, string name)
    {
        if (!source.TryGetValues(name, out var values)) return;
        var joined = string.Join(", ", values);
        if (joined.Length is 0 or > 4096 || joined.Contains('\r') || joined.Contains('\n')) return;
        destination.TryAddWithoutValidation(name, joined);
    }

    private async ValueTask<HttpResponseMessage> WrapResponseContentAsync(HttpResponseMessage response, MirrorRequestState state, bool limitBody, CancellationToken cancellationToken)
    {
        var original = response.Content;
        Stream originalStream;
        try
        {
            originalStream = await original.ReadAsStreamAsync(cancellationToken).ConfigureAwait(false);
        }
        catch
        {
            original.Dispose();
            response.Dispose();
            throw;
        }
        Stream body = new OwnedContentStream(originalStream, original);
        try
        {
            if (limitBody) body = new MaxBytesReadStream(body, _options.MaxResponseBodyBytes, state);
            var replacement = new StreamContent(body);
            foreach (var header in original.Headers.NonValidated)
            {
                foreach (var value in header.Value) replacement.Headers.TryAddWithoutValidation(header.Key, value);
            }
            response.Content = replacement;
            return response;
        }
        catch
        {
            body.Dispose();
            response.Dispose();
            throw;
        }
    }
}
