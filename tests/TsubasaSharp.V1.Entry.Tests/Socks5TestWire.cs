using System.Net;
using System.Net.Sockets;
using System.Text;

namespace TsubasaSharp.V1.Entry.Tests;

internal readonly record struct Socks5Reply(byte Reply, byte AddressType, byte[] Address, int Port);

internal static class Socks5TestWire
{
    public static readonly byte[] NoAuthGreeting = [5, 1, 0];

    public static byte[] BuildRequest(byte command, EntryTargetKind kind, string host, int port)
    {
        var request = new List<byte> { 5, command, 0 };
        switch (kind)
        {
            case EntryTargetKind.Domain:
                byte[] name = Encoding.UTF8.GetBytes(host);
                request.Add(3);
                request.Add((byte)name.Length);
                request.AddRange(name);
                break;
            case EntryTargetKind.IPv4:
                request.Add(1);
                request.AddRange(IPAddress.Parse(host).GetAddressBytes());
                break;
            case EntryTargetKind.IPv6:
                request.Add(4);
                request.AddRange(IPAddress.Parse(host).GetAddressBytes());
                break;
            default:
                throw new ArgumentOutOfRangeException(nameof(kind));
        }

        request.Add((byte)(port >> 8));
        request.Add((byte)port);
        return [.. request];
    }

    public static byte[] UserProofMessage(ReadOnlySpan<byte> offeredUser, ReadOnlySpan<byte> offeredProof)
    {
        if (offeredUser.Length > 255 || offeredProof.Length > 255)
            throw new ArgumentException("SOCKS5 user/pass fields cannot exceed 255 bytes.");
        var message = new List<byte> { 1, (byte)offeredUser.Length };
        message.AddRange(offeredUser.ToArray());
        message.Add((byte)offeredProof.Length);
        message.AddRange(offeredProof.ToArray());
        return [.. message];
    }

    public static async Task<byte[]> NegotiateNoAuthAsync(Stream stream)
    {
        await TestIo.WriteAsync(stream, NoAuthGreeting);
        return await TestIo.ReadExactAsync(stream, 2);
    }

    public static async Task<byte[]> SendUserProofAsync(Stream stream, byte[] offeredUser, byte[] offeredProof)
    {
        await TestIo.WriteAsync(stream, UserProofMessage(offeredUser, offeredProof));
        return await TestIo.ReadExactAsync(stream, 2);
    }

    public static async Task<Socks5Reply> ReadReplyAsync(Stream stream)
    {
        byte[] head = await TestIo.ReadExactAsync(stream, 4);
        if (head[0] != 5)
            throw new InvalidDataException("The SOCKS5 reply did not start with version 5.");

        byte[] address = head[3] switch
        {
            1 => await TestIo.ReadExactAsync(stream, 4),
            4 => await TestIo.ReadExactAsync(stream, 16),
            3 => await ReadDomainAddressAsync(stream),
            _ => throw new InvalidDataException("Unknown SOCKS5 reply address type."),
        };
        byte[] port = await TestIo.ReadExactAsync(stream, 2);
        return new Socks5Reply(head[1], head[3], address, (port[0] << 8) | port[1]);
    }

    public static IPEndPoint ToEndPoint(Socks5Reply reply)
    {
        if (reply.AddressType is not (1 or 4))
            throw new InvalidDataException("The reply address is not an IP literal.");
        return new IPEndPoint(new IPAddress(reply.Address), reply.Port);
    }

    private static async Task<byte[]> ReadDomainAddressAsync(Stream stream)
    {
        byte[] length = await TestIo.ReadExactAsync(stream, 1);
        return await TestIo.ReadExactAsync(stream, length[0]);
    }
}
