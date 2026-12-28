using System.Buffers;
using System.Net;
using System.Net.Sockets;

namespace TsubasaSharp.V1.Dns;

/// <summary>
/// Sends one DNS query to an explicitly configured DNS-over-UDP destination and performs no retry or
/// automatic upgrade to TCP. A truncated response is rejected as a protocol failure.
/// </summary>
public sealed class UdpDnsUpstream : IDnsUpstream
{
    /// <summary>The standard DNS port.</summary>
    public const int DefaultPort = 53;

    private readonly DnsUpstreamOptions _options;

    /// <summary>Creates an explicit UDP DNS upstream.</summary>
    /// <param name="address">A unicast IPv4 or IPv6 destination. Hostnames are intentionally not accepted.</param>
    /// <param name="port">The destination port.</param>
    /// <param name="options">Timeout and response size limits.</param>
    public UdpDnsUpstream(IPAddress address, int port = DefaultPort, DnsUpstreamOptions? options = null)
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
        using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeoutCts.CancelAfter(_options.Timeout);
        CancellationToken token = timeoutCts.Token;
        string destination = $"{Address}:{Port}";
        byte[] receiveBuffer = ArrayPool<byte>.Shared.Rent(_options.MaxResponseBytes + 1);
        try
        {
            using var socket = new Socket(Address.AddressFamily, SocketType.Dgram, ProtocolType.Udp);
            await socket.ConnectAsync(new IPEndPoint(Address, Port), token).ConfigureAwait(false);
            int sent = await socket.SendAsync(request.AsMemory(), SocketFlags.None, token).ConfigureAwait(false);
            if (sent != request.Length)
            {
                throw new DnsUpstreamException(
                    DnsUpstreamFailure.Io,
                    $"The UDP DNS query to {destination} was sent incompletely.");
            }

            int receivedBytes = await socket
                .ReceiveAsync(receiveBuffer.AsMemory(0, _options.MaxResponseBytes + 1), SocketFlags.None, token)
                .ConfigureAwait(false);
            if (receivedBytes > _options.MaxResponseBytes)
            {
                throw new DnsUpstreamException(
                    DnsUpstreamFailure.ResponseTooLarge,
                    $"The UDP response from {destination} exceeds the configured limit of {_options.MaxResponseBytes} bytes.");
            }

            return PlainDnsUpstreamSupport.DecodeResponse(
                query,
                receiveBuffer.AsSpan(0, receivedBytes),
                _options.MaxResponseBytes,
                "UDP");
        }
        catch (DnsUpstreamException)
        {
            throw;
        }
        catch (OperationCanceledException ex) when (!cancellationToken.IsCancellationRequested)
        {
            throw new DnsUpstreamException(
                DnsUpstreamFailure.Timeout,
                $"The UDP DNS query to {destination} timed out after {_options.Timeout}.",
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
                    $"The UDP DNS query to {destination} timed out after {_options.Timeout}.",
                    ex);
            }

            throw new DnsUpstreamException(
                DnsUpstreamFailure.Io,
                $"The UDP DNS query to {destination} failed.",
                ex);
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(receiveBuffer);
        }
    }
}
