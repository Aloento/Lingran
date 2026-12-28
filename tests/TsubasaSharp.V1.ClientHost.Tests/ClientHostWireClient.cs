using System.Net;
using System.Net.Sockets;
using System.Text;

namespace TsubasaSharp.V1.ClientHost.Tests;

/// <summary>Test-only wire helpers. These speak directly to the loopback EntryServer.</summary>
internal static class ClientHostWireClient
{
    public static async Task<(TcpClient Client, byte Reply)> Socks5Async(
        int proxyPort,
        IPAddress? address = null,
        string? domain = null,
        int destinationPort = ClientHostTestData.TestDestinationPort,
        byte command = 1,
        CancellationToken cancellationToken = default)
    {
        TcpClient? client = null;
        try
        {
            client = await ConnectSocks5Async(proxyPort, cancellationToken);
            NetworkStream stream = client.GetStream();
            await stream.WriteAsync(BuildSocks5Request(command, address, domain, destinationPort), cancellationToken);
            byte reply = await ReadSocks5ReplyAsync(stream, cancellationToken);
            return (client, reply);
        }
        catch
        {
            client?.Dispose();
            throw;
        }
    }

    public static async Task<TcpClient> ConnectSocks5Async(int proxyPort, CancellationToken cancellationToken = default)
    {
        TcpClient? client = null;
        try
        {
            client = await ConnectAsync(proxyPort, cancellationToken);
            NetworkStream stream = client.GetStream();
            byte[] greeting = [5, 1, 0];
            await stream.WriteAsync(greeting, cancellationToken);
            byte[] selected = new byte[2];
            await ReadExactlyAsync(stream, selected, cancellationToken);
            if (selected[0] != 5 || selected[1] != 0)
                throw new InvalidDataException($"Unexpected SOCKS5 greeting: {selected[0]}, {selected[1]}.");
            return client;
        }
        catch
        {
            client?.Dispose();
            throw;
        }
    }

    public static async Task<byte> ReadSocks5ReplyAsync(NetworkStream stream, CancellationToken cancellationToken = default)
    {
        byte[] head = new byte[4];
        await ReadExactlyAsync(stream, head, cancellationToken);
        if (head[0] != 5)
            throw new InvalidDataException($"Unexpected SOCKS5 reply version: {head[0]}.");
        byte[] trailer = head[3] switch
        {
            1 => new byte[6],
            4 => new byte[18],
            3 => await ReadDomainTrailerAsync(stream, cancellationToken),
            _ => throw new InvalidDataException($"Unexpected SOCKS5 address type: {head[3]}."),
        };
        await ReadExactlyAsync(stream, trailer, cancellationToken);
        return head[1];
    }

    public static async Task<(TcpClient Client, string Header)> HttpConnectAsync(
        int proxyPort, string authority, CancellationToken cancellationToken = default)
    {
        TcpClient? client = null;
        try
        {
            client = await ConnectAsync(proxyPort, cancellationToken);
            NetworkStream stream = client.GetStream();
            byte[] request = Encoding.ASCII.GetBytes("CONNECT " + authority + " HTTP/1.1\r\nHost: " + authority + "\r\n\r\n");
            await stream.WriteAsync(request, cancellationToken);
            string header = await ReadHttpHeaderAsync(stream, cancellationToken);
            return (client, header);
        }
        catch
        {
            client?.Dispose();
            throw;
        }
    }

    public static async Task ReadExactlyAsync(NetworkStream stream, Memory<byte> buffer, CancellationToken cancellationToken)
    {
        int offset = 0;
        while (offset < buffer.Length)
        {
            int read = await stream.ReadAsync(buffer[offset..], cancellationToken);
            if (read == 0)
                throw new EndOfStreamException("The loopback connection closed before the expected bytes arrived.");
            offset += read;
        }
    }

    public static async Task<byte[]> ReadToEndAsync(NetworkStream stream, CancellationToken cancellationToken)
    {
        using var received = new MemoryStream();
        byte[] buffer = new byte[4096];
        while (true)
        {
            int read = await stream.ReadAsync(buffer, cancellationToken);
            if (read == 0)
                return received.ToArray();
            received.Write(buffer, 0, read);
        }
    }

    public static byte[] CreatePayload(int length)
    {
        byte[] payload = new byte[length];
        for (int i = 0; i < payload.Length; i++)
            payload[i] = (byte)((i * 31 + 7) % 251);
        return payload;
    }

    private static async Task<TcpClient> ConnectAsync(int proxyPort, CancellationToken cancellationToken)
    {
        var client = new TcpClient(AddressFamily.InterNetwork);
        try
        {
            await client.ConnectAsync(IPAddress.Loopback, proxyPort, cancellationToken);
            return client;
        }
        catch
        {
            client.Dispose();
            throw;
        }
    }

    public static byte[] BuildSocks5Request(byte command, IPAddress? address, string? domain, int destinationPort)
    {
        if ((address is null) == (domain is null))
            throw new ArgumentException("Exactly one of address or domain is required.");
        if (destinationPort is < 0 or > 65535)
            throw new ArgumentOutOfRangeException(nameof(destinationPort));

        using var request = new MemoryStream();
        request.WriteByte(5);
        request.WriteByte(command);
        request.WriteByte(0);
        if (address is not null)
        {
            request.WriteByte(address.AddressFamily switch
            {
                AddressFamily.InterNetwork => (byte)1,
                AddressFamily.InterNetworkV6 => (byte)4,
                _ => throw new ArgumentException("Unsupported test address family.", nameof(address)),
            });
            request.Write(address.GetAddressBytes());
        }
        else
        {
            byte[] name = Encoding.ASCII.GetBytes(domain!);
            if (name.Length is 0 or > 255)
                throw new ArgumentException("The test domain must be 1 to 255 ASCII bytes.", nameof(domain));
            request.WriteByte(3);
            request.WriteByte((byte)name.Length);
            request.Write(name);
        }
        request.WriteByte((byte)(destinationPort >> 8));
        request.WriteByte((byte)destinationPort);
        return request.ToArray();
    }

    private static async Task<byte[]> ReadDomainTrailerAsync(NetworkStream stream, CancellationToken cancellationToken)
    {
        byte[] length = new byte[1];
        await ReadExactlyAsync(stream, length, cancellationToken);
        byte[] trailer = new byte[length[0] + 2];
        await ReadExactlyAsync(stream, trailer, cancellationToken);
        return trailer;
    }

    private static async Task<string> ReadHttpHeaderAsync(NetworkStream stream, CancellationToken cancellationToken)
    {
        var header = new StringBuilder();
        byte[] one = new byte[1];
        while (true)
        {
            await ReadExactlyAsync(stream, one, cancellationToken);
            header.Append((char)one[0]);
            if (header.Length >= 4 && header.ToString().EndsWith("\r\n\r\n", StringComparison.Ordinal))
                return header.ToString();
            if (header.Length > 16 * 1024)
                throw new InvalidDataException("The HTTP CONNECT response header exceeded the test bound.");
        }
    }
}
