using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Text;

namespace TsubasaSharp.V1.Dns;

/// <summary>DNS over HTTPS (RFC 8484) using HTTPS POST with application/dns-message.</summary>
public sealed class DohDnsUpstream : IDnsUpstream
{
    private readonly DnsUpstreamOptions _options;

    public DohDnsUpstream(Uri endpoint, DnsBootstrapResolver bootstrap, DnsUpstreamOptions? options = null)
    {
        ArgumentNullException.ThrowIfNull(endpoint);
        ArgumentNullException.ThrowIfNull(bootstrap);
        if (!endpoint.IsAbsoluteUri || !string.Equals(endpoint.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase))
        {
            throw new ArgumentException("The DoH endpoint must be an absolute https URI.", nameof(endpoint));
        }

        if (string.IsNullOrEmpty(endpoint.Host))
        {
            throw new ArgumentException("The DoH endpoint must include a host name.", nameof(endpoint));
        }

        if (endpoint.Port is < 1 or > 65535)
        {
            throw new ArgumentException("The DoH endpoint must use a port between 1 and 65535.", nameof(endpoint));
        }

        if (endpoint.UserInfo.Length != 0 || endpoint.Fragment.Length != 0)
        {
            throw new ArgumentException("The DoH endpoint must not contain user information or a fragment.", nameof(endpoint));
        }

        DnsUpstreamOptions resolvedOptions = options ?? new DnsUpstreamOptions();
        resolvedOptions.Validate();
        Endpoint = endpoint;
        Bootstrap = bootstrap;
        _options = resolvedOptions;
    }

    public Uri Endpoint { get; }

    public DnsBootstrapResolver Bootstrap { get; }

    public async ValueTask<DnsMessage> QueryAsync(DnsMessage query, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(query);
        if (!query.IsQuery || query.Questions.Count != 1)
        {
            throw new ArgumentException("An upstream query must have QR=0 and exactly one question.", nameof(query));
        }

        byte[] wire;
        try
        {
            wire = DnsWireCodec.Encode(query);
        }
        catch (Exception ex) when (ex is DnsFormatException or InvalidOperationException)
        {
            throw new ArgumentException("The query cannot be encoded as DNS wire format.", nameof(query), ex);
        }

        using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeoutCts.CancelAfter(_options.Timeout);
        CancellationToken token = timeoutCts.Token;
        try
        {
            await using DnsTlsConnection connection = await DnsTlsConnection.ConnectAsync(
                BootstrapHost, Endpoint.Port, Bootstrap, _options,
                applicationProtocol: SslApplicationProtocol.Http11, token).ConfigureAwait(false);

            string requestTarget = Endpoint.PathAndQuery;
            if (requestTarget.Length == 0)
            {
                requestTarget = "/";
            }

            string headerHost = Endpoint.HostNameType == UriHostNameType.IPv6 ? $"[{BootstrapHost}]" : BootstrapHost;
            string hostHeader = Endpoint.IsDefaultPort ? headerHost : $"{headerHost}:{Endpoint.Port}";
            string requestHead =
                $"POST {requestTarget} HTTP/1.1\r\nHost: {hostHeader}\r\nAccept: application/dns-message\r\nContent-Type: application/dns-message\r\nContent-Length: {wire.Length}\r\nConnection: close\r\n\r\n";
            byte[] headBytes = Encoding.ASCII.GetBytes(requestHead);
            byte[] requestBytes = new byte[headBytes.Length + wire.Length];
            headBytes.CopyTo(requestBytes, 0);
            wire.CopyTo(requestBytes, headBytes.Length);
            await connection.Stream.WriteAsync(requestBytes, token).ConfigureAwait(false);
            await connection.Stream.FlushAsync(token).ConfigureAwait(false);

            byte[] responseWire = await DohHttpResponseReader.ReadAsync(
                connection.Stream, _options.MaxHttpHeaderBytes, _options.MaxResponseBytes, token).ConfigureAwait(false);
            DnsMessage response;
            try
            {
                response = DnsWireCodec.Decode(responseWire);
            }
            catch (DnsFormatException ex)
            {
                throw new DnsUpstreamException(DnsUpstreamFailure.Protocol, $"The DoH server returned malformed DNS wire data: {ex.Message}", ex);
            }

            DnsResponseValidator.Validate(query, response);
            return response;
        }
        catch (OperationCanceledException ex) when (!cancellationToken.IsCancellationRequested)
        {
            throw new DnsUpstreamException(DnsUpstreamFailure.Timeout, $"The DoH query to '{Endpoint}' timed out after {_options.Timeout}.", ex);
        }
        catch (DnsUpstreamException)
        {
            throw;
        }
        catch (OperationCanceledException)
        {
            throw;
        }
        catch (Exception ex) when (ex is IOException or SocketException or ObjectDisposedException)
        {
            throw new DnsUpstreamException(DnsUpstreamFailure.Io, $"The DoH exchange with '{Endpoint}' failed: {ex.Message}", ex);
        }
    }

    private string BootstrapHost => Endpoint.HostNameType == UriHostNameType.IPv6
        ? Endpoint.DnsSafeHost.Trim('[', ']')
        : Endpoint.IdnHost;
}
