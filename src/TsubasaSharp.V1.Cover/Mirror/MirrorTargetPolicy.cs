using System.Net;
using System.Net.Sockets;

namespace TsubasaSharp.V1.Cover;

/// <summary>Validates every upstream target and pins the connection to a checked public address.</summary>
internal static class MirrorTargetPolicy
{
    internal static void ValidateTargetUri(Uri uri)
    {
        if (!uri.IsAbsoluteUri) throw new MirrorPolicyException("The upstream target must be absolute.");
        if (uri.Scheme != Uri.UriSchemeHttp && uri.Scheme != Uri.UriSchemeHttps) throw new MirrorPolicyException("Only HTTP and HTTPS upstreams are supported.");
        if (!string.IsNullOrEmpty(uri.UserInfo)) throw new MirrorPolicyException("Credentials in upstream URLs are not allowed.");
        if (uri.Port is < 1 or > 65535) throw new MirrorPolicyException("The upstream port is not valid.");
        if (!string.IsNullOrEmpty(uri.Fragment)) throw new MirrorPolicyException("Upstream targets must not include a fragment.");
        if (string.IsNullOrEmpty(uri.Host)) throw new MirrorPolicyException("The upstream target has no host.");
        var host = NormalizeHost(uri.IdnHost);
        if (IPAddress.TryParse(host, out var literal))
        {
            if (!PublicAddressPolicy.IsPublicAddress(literal)) throw new MirrorPolicyException("The upstream target address is not public.");
            return;
        }
        if (!IsPlausiblePublicHostName(host)) throw new MirrorPolicyException("The upstream target host name is not a plausible public DNS name.");
    }

    internal static string NormalizeHost(string host) => host.Trim().Trim('[', ']').TrimEnd('.').ToLowerInvariant();

    internal static bool IsPlausiblePublicHostName(string host)
    {
        if (host.Length is 0 or > 253 || !host.Contains('.')) return false;
        if (host.Equals("localhost", StringComparison.Ordinal) || host.EndsWith(".localhost", StringComparison.Ordinal)) return false;
        foreach (var label in host.Split('.'))
        {
            if (label.Length is 0 or > 63) return false;
            if (label[0] == '-' || label[^1] == '-') return false;
            foreach (var character in label)
            {
                if (!(char.IsAsciiLetterOrDigit(character) || character == '-')) return false;
            }
        }
        return true;
    }

    internal static async ValueTask<IPAddress[]> ResolveAndValidateAsync(MirrorSiteOptions options, string host, CancellationToken cancellationToken)
    {
        host = NormalizeHost(host);
        if (IPAddress.TryParse(host, out var literal))
        {
            if (!PublicAddressPolicy.IsPublicAddress(literal)) throw new MirrorPolicyException("The upstream target address is not public.");
            return [literal];
        }
        if (!IsPlausiblePublicHostName(host)) throw new MirrorPolicyException("The upstream target host name is not a plausible public DNS name.");

        IPAddress[] addresses;
        try
        {
            addresses = options.TestDnsResolver is not null
                ? await options.TestDnsResolver(host, cancellationToken).ConfigureAwait(false)
                : await Dns.GetHostAddressesAsync(host, cancellationToken).WaitAsync(cancellationToken).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            throw;
        }
        catch (Exception exception) when (exception is SocketException or TimeoutException)
        {
            throw new MirrorPolicyException("The upstream host name could not be resolved.");
        }
        if (addresses is null || addresses.Length == 0) throw new MirrorPolicyException("The upstream host name did not resolve to any address.");
        foreach (var address in addresses)
        {
            if (!PublicAddressPolicy.IsPublicAddress(address)) throw new MirrorPolicyException("The upstream host resolves to a non-public address.");
        }
        return addresses;
    }

    internal static async ValueTask<Stream> ConnectAsync(MirrorSiteOptions options, string host, int port, CancellationToken cancellationToken)
    {
        using var connectTimeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        connectTimeout.CancelAfter(options.ConnectTimeout);
        try
        {
            var addresses = await ResolveAndValidateAsync(options, host, connectTimeout.Token).ConfigureAwait(false);
            var address = addresses[0];
            if (options.TestStreamConnector is not null)
            {
                return await options.TestStreamConnector(address, port, connectTimeout.Token).ConfigureAwait(false);
            }
            var socket = new Socket(SocketType.Stream, ProtocolType.Tcp) { NoDelay = true };
            try
            {
                await socket.ConnectAsync(new IPEndPoint(address, port), connectTimeout.Token).ConfigureAwait(false);
                return new NetworkStream(socket, ownsSocket: true);
            }
            catch
            {
                socket.Dispose();
                throw;
            }
        }
        catch (OperationCanceledException) when (connectTimeout.IsCancellationRequested && !cancellationToken.IsCancellationRequested)
        {
            throw new MirrorTimeoutException();
        }
    }
}

internal sealed class MirrorPolicyException : Exception
{
    public MirrorPolicyException(string message) : base(message) { }
}

internal sealed class MirrorNotFoundException : Exception
{
}

internal sealed class MirrorTimeoutException : Exception
{
}

internal sealed class MirrorBodyLimitException : IOException
{
    public MirrorBodyLimitException() : base("The upstream response exceeds the configured size limit.") { }
}

internal enum MirrorFailure { None, Policy, Timeout, ResponseTooLarge, Unreachable }

internal sealed class MirrorRequestState
{
    public static readonly HttpRequestOptionsKey<MirrorRequestState> RequestOption = new("TsubasaSharp.V1.Cover.Mirror.State");

    private int _failure;
    public MirrorRequestState(Uri initialUri, string method, bool isWebSocket, CancellationToken clientToken, CancellationToken deadlineToken)
    {
        InitialUri = initialUri;
        Method = method;
        IsWebSocket = isWebSocket;
        ClientToken = clientToken;
        DeadlineToken = deadlineToken;
        VisitedTargets.Add(initialUri.AbsoluteUri);
    }

    public Uri InitialUri { get; }
    public string Method { get; }
    public bool IsWebSocket { get; }
    public bool Upgraded { get; set; }
    public CancellationToken ClientToken { get; }
    public CancellationToken DeadlineToken { get; }
    public List<(string Name, string Value)> ForwardedHeaders { get; } = [];
    public List<(string Name, string Value)> WebSocketHeaders { get; } = [];
    public HashSet<string> VisitedTargets { get; } = new(StringComparer.Ordinal);
    public int RedirectCount { get; set; }
    public CancellationTokenRegistration ActivityRegistration { get; private set; }
    public bool HasActivityRegistration { get; private set; }

    public MirrorFailure Failure => (MirrorFailure)Volatile.Read(ref _failure);

    public void Fail(MirrorFailure failure) => Interlocked.CompareExchange(ref _failure, (int)failure, (int)MirrorFailure.None);

    public void EnsureActivityRegistration(CancellationToken activityToken)
    {
        if (HasActivityRegistration) return;
        HasActivityRegistration = true;
        ActivityRegistration = activityToken.Register(static state =>
        {
            var requestState = (MirrorRequestState)state!;
            if (!requestState.ClientToken.IsCancellationRequested && !requestState.DeadlineToken.IsCancellationRequested)
                requestState.Fail(MirrorFailure.Timeout);
        }, this);
    }

    public void DisposeRegistrations() => ActivityRegistration.Dispose();
}
