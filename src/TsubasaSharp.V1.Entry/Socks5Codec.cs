using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Text;

namespace TsubasaSharp.V1.Entry;

internal sealed record Socks5Address(EntryTargetKind Kind, string Host, IPAddress? Address, int Port)
{
    public EntryDestination ToDestination()
        => Address is null ? EntryDestination.FromDomain(Host, Port) : EntryDestination.FromAddress(Address, Port);
}

internal readonly record struct Socks5AddressResult(Socks5Address? Address, byte ErrorReply)
{
    public bool IsSuccess => ErrorReply == 0;

    public static Socks5AddressResult Success(Socks5Address address) => new(address, 0);

    public static Socks5AddressResult Error(byte reply) => new(null, reply);
}

/// <summary>Wire constants and parsers for the RFC 1928 and RFC 1929 framing.</summary>
internal static class Socks5Codec
{
    public const byte Version = 0x05;
    public const byte AuthenticationVersion = 0x01;
    public const byte MethodNoAuthentication = 0x00;
    public const byte MethodUsernamePassword = 0x02;
    public const byte MethodNoAcceptable = 0xFF;
    public const byte CommandConnect = 0x01;
    public const byte CommandUdpAssociate = 0x03;
    public const byte AddressTypeIPv4 = 0x01;
    public const byte AddressTypeDomain = 0x03;
    public const byte AddressTypeIPv6 = 0x04;
    public const byte ReplySucceeded = 0x00;
    public const byte ReplyGeneralFailure = 0x01;
    public const byte ReplyNotAllowed = 0x02;
    public const byte ReplyNetworkUnreachable = 0x03;
    public const byte ReplyCommandNotSupported = 0x07;
    public const byte ReplyAddressTypeNotSupported = 0x08;

    private static readonly UTF8Encoding StrictUtf8 = new(false, true);

    public static byte[] BuildReply(byte reply, IPEndPoint? boundEndPoint)
    {
        IPAddress? address = boundEndPoint is null ? null : EntrySourceAcl.Normalize(boundEndPoint.Address);
        if (address?.AddressFamily == AddressFamily.InterNetwork)
        {
            byte[] result = new byte[10];
            result[0] = Version;
            result[1] = reply;
            result[3] = AddressTypeIPv4;
            address.GetAddressBytes().CopyTo(result, 4);
            WritePort(result.AsSpan(8), boundEndPoint!.Port);
            return result;
        }

        if (address?.AddressFamily == AddressFamily.InterNetworkV6)
        {
            byte[] result = new byte[22];
            result[0] = Version;
            result[1] = reply;
            result[3] = AddressTypeIPv6;
            address.GetAddressBytes().CopyTo(result, 4);
            WritePort(result.AsSpan(20), boundEndPoint!.Port);
            return result;
        }

        // Every failure reply has the same fixed all-zero IPv4 binding.
        return [Version, reply, 0, AddressTypeIPv4, 0, 0, 0, 0, 0, 0];
    }

    public static byte[] BuildUdpHeader(EntryDestination destination)
    {
        byte[] hostBytes = destination.Kind == EntryTargetKind.Domain
            ? StrictUtf8.GetBytes(destination.Host)
            : destination.Address!.GetAddressBytes();
        int copyOffset = destination.Kind switch
        {
            EntryTargetKind.Domain => 5,
            EntryTargetKind.IPv4 => 4,
            EntryTargetKind.IPv6 => 4,
            _ => throw new ArgumentOutOfRangeException(nameof(destination)),
        };
        byte addressType = destination.Kind switch
        {
            EntryTargetKind.Domain => AddressTypeDomain,
            EntryTargetKind.IPv4 => AddressTypeIPv4,
            EntryTargetKind.IPv6 => AddressTypeIPv6,
            _ => throw new ArgumentOutOfRangeException(nameof(destination)),
        };
        byte[] header = new byte[copyOffset + hostBytes.Length + 2];
        header[3] = addressType;
        hostBytes.CopyTo(header, copyOffset);
        if (destination.Kind == EntryTargetKind.Domain)
            header[4] = checked((byte)hostBytes.Length);
        WritePort(header.AsSpan(header.Length - 2), destination.Port);
        return header;
    }

    public static async ValueTask<Socks5AddressResult> ReadAddressAsync(
        EntryBufferedReader reader,
        byte addressType,
        bool allowZeroPort,
        CancellationToken cancellationToken)
    {
        switch (addressType)
        {
            case AddressTypeIPv4:
            {
                byte[] bytes = new byte[4];
                await ReadRequiredAsync(reader, bytes, cancellationToken).ConfigureAwait(false);
                int port = await ReadPortAsync(reader, cancellationToken).ConfigureAwait(false);
                var address = new IPAddress(bytes);
                return Success(new Socks5Address(EntryTargetKind.IPv4, address.ToString(), address, port), allowZeroPort);
            }
            case AddressTypeIPv6:
            {
                byte[] bytes = new byte[16];
                await ReadRequiredAsync(reader, bytes, cancellationToken).ConfigureAwait(false);
                int port = await ReadPortAsync(reader, cancellationToken).ConfigureAwait(false);
                var address = new IPAddress(bytes);
                return Success(new Socks5Address(EntryTargetKind.IPv6, address.ToString(), address, port), allowZeroPort);
            }
            case AddressTypeDomain:
            {
                int length = await reader.ReadByteAsync(cancellationToken).ConfigureAwait(false);
                if (length < 0)
                    throw new EndOfStreamException("The connection closed in the middle of a SOCKS5 address.");
                if (length == 0)
                    return Socks5AddressResult.Error(ReplyAddressTypeNotSupported);
                byte[] bytes = new byte[length];
                await ReadRequiredAsync(reader, bytes, cancellationToken).ConfigureAwait(false);
                int port = await ReadPortAsync(reader, cancellationToken).ConfigureAwait(false);
                string host;
                try
                {
                    host = StrictUtf8.GetString(bytes);
                }
                catch (DecoderFallbackException)
                {
                    return Socks5AddressResult.Error(ReplyAddressTypeNotSupported);
                }

                if (!allowZeroPort && port == 0)
                    return Socks5AddressResult.Error(ReplyGeneralFailure);
                try
                {
                    _ = EntryDestination.FromDomain(host, port == 0 ? 1 : port);
                }
                catch (ArgumentException)
                {
                    return Socks5AddressResult.Error(ReplyAddressTypeNotSupported);
                }

                return Socks5AddressResult.Success(new Socks5Address(EntryTargetKind.Domain, host, null, port));
            }
            default:
                return Socks5AddressResult.Error(ReplyAddressTypeNotSupported);
        }
    }

    /// <summary>Parses the RFC 1928 UDP request header and extracts one destination.</summary>
    public static bool TryParseUdpDatagram(
        ReadOnlySpan<byte> packet,
        out EntryDestination? destination,
        out int payloadOffset)
    {
        destination = null;
        payloadOffset = 0;
        if (packet.Length < 4 || packet[0] != 0 || packet[1] != 0 || packet[2] != 0)
            return false;

        byte addressType = packet[3];
        int offset = 4;
        string host;
        IPAddress? address = null;
        if (addressType == AddressTypeIPv4)
        {
            if (packet.Length < offset + 4 + 2)
                return false;
            address = new IPAddress(packet.Slice(offset, 4));
            host = address.ToString();
            offset += 4;
        }
        else if (addressType == AddressTypeIPv6)
        {
            if (packet.Length < offset + 16 + 2)
                return false;
            address = new IPAddress(packet.Slice(offset, 16));
            host = address.ToString();
            offset += 16;
        }
        else if (addressType == AddressTypeDomain)
        {
            if (packet.Length < offset + 1)
                return false;
            int length = packet[offset];
            offset++;
            if (length == 0 || packet.Length < offset + length + 2)
                return false;
            try
            {
                host = StrictUtf8.GetString(packet.Slice(offset, length));
            }
            catch (DecoderFallbackException)
            {
                return false;
            }

            offset += length;
        }
        else
        {
            return false;
        }

        int port = (packet[offset] << 8) | packet[offset + 1];
        offset += 2;
        if (port == 0)
            return false;

        try
        {
            destination = address is not null ? EntryDestination.FromAddress(address, port) : EntryDestination.FromDomain(host, port);
        }
        catch (ArgumentException)
        {
            return false;
        }

        payloadOffset = offset;
        return true;
    }

    private static Socks5AddressResult Success(Socks5Address address, bool allowZeroPort)
    {
        if (!allowZeroPort && address.Port == 0)
            return Socks5AddressResult.Error(ReplyGeneralFailure);
        return Socks5AddressResult.Success(address);
    }

    private static async ValueTask ReadRequiredAsync(EntryBufferedReader reader, Memory<byte> destination, CancellationToken cancellationToken)
    {
        if (!await reader.ReadExactAsync(destination, cancellationToken).ConfigureAwait(false))
            throw new EndOfStreamException("The connection closed in the middle of a SOCKS5 message.");
    }

    private static async ValueTask<int> ReadPortAsync(EntryBufferedReader reader, CancellationToken cancellationToken)
    {
        byte[] bytes = new byte[2];
        await ReadRequiredAsync(reader, bytes, cancellationToken).ConfigureAwait(false);
        return (bytes[0] << 8) | bytes[1];
    }

    private static void WritePort(Span<byte> destination, int port)
    {
        destination[0] = (byte)(port >> 8);
        destination[1] = (byte)port;
    }
}
