using System.Buffers;
using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;

namespace TsubasaSharp.V1.Dns;

/// <summary>
/// Sends one RFC 1035 length-prefixed DNS query over a fresh TCP connection and performs no retry.
/// </summary>
public sealed class TcpDnsUpstream : IDnsUpstream
{
    /// <summary>The standard DNS port.</summary>
    public const int DefaultPort = 53;

    private readonly DnsUpstreamOptions _options;

    /// <summary>Creates an explicit TCP DNS upstream.</summary>
    /// <param name="address">A unicast IPv4 or IPv6 destination. Hostnames are intentionally not accepted.</param>
    /// <param name="port">The destination port.</param>
    /// <param name="options">Timeout and response size limits.</param>
    public TcpDnsUpstream(IPAddress address, int port = DefaultPort, DnsUpstreamOptions? options = null)
    {
        PlainDnsUpstreamSupport.ValidateDestination(address, port);
        DnsUpstreamOptions resolved = options ?? new DnsUpstreamOptions();
        resolved.Validate();
        Address = address;
        Port = port;
        _options = resolved;
    }

    /// <summary>Gets the explicit destination address.</summary>
    public IPAddress Address { get; }

    /// <summary>Gets the explicit destination port.</summary>
    public int Port { get; }

    /// <inheritdoc />
    public async ValueTask<DnsMessage> QueryAsync(DnsMessage query, CancellationToken cancellationToken)
    {
        byte[] request = PlainDnsUpstreamSupport.EncodeQuery(query);
        if (request.Length > ushort.MaxValue)
        {
            throw new DnsUpstreamException(
                DnsUpstreamFailure.Protocol,
                "The TCP DNS query is too large for its two-byte length prefix.");
        }

        using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeoutCts.CancelAfter(_options.Timeout);
        CancellationToken token = timeoutCts.Token;
        string destination = $"{Address}:{Port}";
        try
        {
            using var socket = new Socket(Address.AddressFamily, SocketType.Stream, ProtocolType.Tcp);
            socket.NoDelay = true;
            await socket.ConnectAsync(new IPEndPoint(Address, Port), token).ConfigureAwait(false);
            await using var stream = new NetworkStream(socket, ownsSocket: false);
            byte[] frame = new byte[2 + request.Length];
            BinaryPrimitives.WriteUInt16BigEndian(frame, (ushort)request.Length);
            Buffer.BlockCopy(request, 0, frame, 2, request.Length);
            await stream.WriteAsync(frame.AsMemory(), token).ConfigureAwait(false);
            await stream.FlushAsync(token).ConfigureAwait(false);

            byte[] lengthBuffer = new byte[2];
            await stream.ReadExactlyAsync(lengthBuffer.AsMemory(), token).ConfigureAwait(false);
            int length = BinaryPrimitives.ReadUInt16BigEndian(lengthBuffer);
            if (length < 12)
            {
                throw new DnsUpstreamException(
                    DnsUpstreamFailure.Protocol,
                    $"The TCP server at {destination} returned a response shorter than a DNS header.");
            }

            if (length > _options.MaxResponseBytes)
            {
                throw new DnsUpstreamException(
                    DnsUpstreamFailure.ResponseTooLarge,
                    $"The TCP response from {destination} declares {length} bytes, exceeding the limit of {_options.MaxResponseBytes}.");
            }

            byte[] responseBuffer = ArrayPool<byte>.Shared.Rent(length);
            try
            {
                await stream.ReadExactlyAsync(responseBuffer.AsMemory(0, length), token).ConfigureAwait(false);
                return PlainDnsUpstreamSupport.DecodeResponse(
                    query,
                    responseBuffer.AsSpan(0, length),
                    _options.MaxResponseBytes,
                    "TCP");
            }
            finally
            {
                ArrayPool<byte>.Shared.Return(responseBuffer);
            }
        }
        catch (DnsUpstreamException)
        {
            throw;
        }
        catch (OperationCanceledException ex) when (!cancellationToken.IsCancellationRequested)
        {
            throw new DnsUpstreamException(
                DnsUpstreamFailure.Timeout,
                $"The TCP DNS query to {destination} timed out after {_options.Timeout}.",
                ex);
        }
        catch (OperationCanceledException)
        {
            throw;
        }
        catch (Exception ex) when (ex is SocketException or IOException or ObjectDisposedException)
        {
            if (PlainDnsUpstreamSupport.IsTimeout(token, cancellationToken))
            {
                throw new DnsUpstreamException(
                    DnsUpstreamFailure.Timeout,
                    $"The TCP DNS query to {destination} timed out after {_options.Timeout}.",
                    ex);
            }

            throw new DnsUpstreamException(
                DnsUpstreamFailure.Io,
                $"The TCP DNS query to {destination} failed.",
                ex);
        }
    }
}
