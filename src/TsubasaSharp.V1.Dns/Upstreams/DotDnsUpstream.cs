using System.Buffers.Binary;
using System.Net.Sockets;

namespace TsubasaSharp.V1.Dns;

/// <summary>DNS over TLS (RFC 7858): one authenticated TLS connection carries one framed query.</summary>
public sealed class DotDnsUpstream : IDnsUpstream
{
    public const int DefaultPort = 853;

    private readonly DnsUpstreamOptions _options;

    public DotDnsUpstream(string host, DnsBootstrapResolver bootstrap, DnsUpstreamOptions? options = null)
        : this(host, DefaultPort, bootstrap, options)
    {
    }

    public DotDnsUpstream(string host, int port, DnsBootstrapResolver bootstrap, DnsUpstreamOptions? options = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(host);
        ArgumentNullException.ThrowIfNull(bootstrap);
        if (port is < 1 or > 65535)
        {
            throw new ArgumentOutOfRangeException(nameof(port));
        }

        DnsUpstreamOptions resolvedOptions = options ?? new DnsUpstreamOptions();
        resolvedOptions.Validate();
        Host = host.Trim();
        Port = port;
        Bootstrap = bootstrap;
        _options = resolvedOptions;
    }

    public string Host { get; }

    public int Port { get; }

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
                Host, Port, Bootstrap, _options, applicationProtocol: null, token).ConfigureAwait(false);

            byte[] framed = new byte[wire.Length + 2];
            BinaryPrimitives.WriteUInt16BigEndian(framed, (ushort)wire.Length);
            wire.CopyTo(framed, 2);
            await connection.Stream.WriteAsync(framed, token).ConfigureAwait(false);
            await connection.Stream.FlushAsync(token).ConfigureAwait(false);

            byte[] lengthBuffer = new byte[2];
            await connection.Stream.ReadExactlyAsync(lengthBuffer, token).ConfigureAwait(false);
            int length = BinaryPrimitives.ReadUInt16BigEndian(lengthBuffer);
            if (length < 12)
            {
                throw new DnsUpstreamException(DnsUpstreamFailure.Protocol, "The DoT server sent a response shorter than a DNS header.");
            }

            if (length > _options.MaxResponseBytes)
            {
                throw new DnsUpstreamException(DnsUpstreamFailure.ResponseTooLarge, $"The DoT response length {length} exceeds MaxResponseBytes ({_options.MaxResponseBytes}).");
            }

            byte[] responseWire = new byte[length];
            await connection.Stream.ReadExactlyAsync(responseWire, token).ConfigureAwait(false);
            DnsMessage response;
            try
            {
                response = DnsWireCodec.Decode(responseWire);
            }
            catch (DnsFormatException ex)
            {
                throw new DnsUpstreamException(DnsUpstreamFailure.Protocol, $"The DoT server returned malformed DNS wire data: {ex.Message}", ex);
            }

            DnsResponseValidator.Validate(query, response);
            return response;
        }
        catch (OperationCanceledException ex) when (!cancellationToken.IsCancellationRequested)
        {
            throw new DnsUpstreamException(DnsUpstreamFailure.Timeout, $"The DoT query to '{Host}:{Port}' timed out after {_options.Timeout}.", ex);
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
            throw new DnsUpstreamException(DnsUpstreamFailure.Io, $"The DoT exchange with '{Host}:{Port}' failed: {ex.Message}", ex);
        }
    }
}
