using System.Net;
using System.Net.Sockets;

namespace TsubasaSharp.V1.Exit;

/// <summary>Machine-readable failure from the UdpExit application datagram codec.</summary>
public enum UdpExitProtocolError
{
    /// <summary>The datagram is valid.</summary>
    None = 0,
    /// <summary>The datagram ended before its fixed header or declared address bytes were complete.</summary>
    Truncated,
    /// <summary>The datagram is larger than the largest UdpExit message.</summary>
    Oversized,
    /// <summary>Bytes remain after the exact length required by the kind or address family.</summary>
    TrailingData,
    /// <summary>The version byte is not the supported UdpExit version.</summary>
    UnsupportedVersion,
    /// <summary>The kind byte is not valid for this direction, or is unknown.</summary>
    InvalidKind,
    /// <summary>The address family is not IPv4 (4) or IPv6 (6).</summary>
    UnsupportedAddressFamily,
    /// <summary>The UDP destination port is zero.</summary>
    InvalidPort,
    /// <summary>The address is an IPv4 wildcard/multicast/reserved/broadcast destination or an IPv6 unspecified/multicast/link-local destination, or is IPv4-mapped or scoped. This is syntax filtering, not an access decision.</summary>
    InvalidDestination,
    /// <summary>The status byte is not a defined <see cref="UdpExitStatus"/> value.</summary>
    UnknownStatus,
}

/// <summary>Result reported by the UDP exit for one association.</summary>
public enum UdpExitStatus : byte
{
    /// <summary>The association is open; DATA datagrams may now flow in both directions.</summary>
    Success = 0,
    /// <summary>The injected authorizer denied the destination, failed or timed out.</summary>
    Denied = 1,
    /// <summary>The connector could not create or connect the upstream UDP socket.</summary>
    ConnectFailed = 2,
    /// <summary>Opening, idle use or the maximum flow lifetime exceeded a server-side deadline.</summary>
    Timeout = 3,
    /// <summary>A DATA message or a destination datagram exceeded the configured payload bound.</summary>
    LimitExceeded = 4,
    /// <summary>The client sent a malformed datagram or an invalid message for the current phase.</summary>
    InvalidRequest = 5,
    /// <summary>The upstream socket reported an ICMP unreachable or a connection-refused error.</summary>
    Unreachable = 6,
    /// <summary>The upstream socket failed for another fatal reason and the association was closed.</summary>
    SocketFailed = 7,
}

/// <summary>An exact numeric UDP destination requested by an admitted TS1 unreliable-messages flow.</summary>
public sealed record UdpExitRequest
{
    /// <summary>Creates a validated numeric UDP destination.</summary>
    /// <param name="destinationAddress">An exact IPv4 or IPv6 unicast address.</param>
    /// <param name="destinationPort">A UDP port in the range 1 through 65535.</param>
    public UdpExitRequest(IPAddress destinationAddress, int destinationPort)
    {
        ArgumentNullException.ThrowIfNull(destinationAddress);
        if (destinationPort is < 1 or > 65535)
            throw new ArgumentOutOfRangeException(nameof(destinationPort));
        if (UdpExitProtocol.ValidateDestinationAddress(destinationAddress) != UdpExitProtocolError.None)
            throw new ArgumentException("The destination must be an exact non-wildcard unicast IPv4 or IPv6 address.", nameof(destinationAddress));
        DestinationAddress = destinationAddress;
        DestinationPort = destinationPort;
    }

    /// <summary>The validated numeric destination address.</summary>
    public IPAddress DestinationAddress { get; }

    /// <summary>The validated UDP destination port.</summary>
    public int DestinationPort { get; }
}

/// <summary>One strictly decoded message sent by the flow owner to the UDP exit.</summary>
public abstract record UdpExitClientMessage
{
    private UdpExitClientMessage()
    {
    }

    /// <summary>Requests opening one numeric UDP association (phase: none or denied).</summary>
    /// <param name="Request">The validated destination.</param>
    public sealed record Open(UdpExitRequest Request) : UdpExitClientMessage;

    /// <summary>Carries one opaque datagram payload after an association is open.</summary>
    /// <param name="Payload">The exact payload bytes; zero length is a valid datagram.</param>
    public sealed record Data(ReadOnlyMemory<byte> Payload) : UdpExitClientMessage;

    /// <summary>Requests an orderly end of the association.</summary>
    public sealed record Close : UdpExitClientMessage;
}

/// <summary>One strictly decoded message sent by the UDP exit to the flow owner.</summary>
public abstract record UdpExitServerMessage
{
    private UdpExitServerMessage()
    {
    }

    /// <summary>Carries one opaque datagram payload received from the destination.</summary>
    /// <param name="Payload">The exact payload bytes; zero length is a valid datagram.</param>
    public sealed record Data(ReadOnlyMemory<byte> Payload) : UdpExitServerMessage;

    /// <summary>Reports an opening acknowledgement or a terminal status.</summary>
    /// <param name="Status">The status value; non-Success values are terminal.</param>
    public sealed record StatusMessage(UdpExitStatus Status) : UdpExitServerMessage;
}

/// <summary>
/// Strict codec for the small application datagrams carried as TS1 UnreliableMessages.
/// The wire is [version=1][kind] plus a kind-specific body. It is not a handshake, a retransmission layer
/// or a cryptography layer: the authenticated TS1 session supplies authentication and unreliability is preserved.
/// </summary>
public static class UdpExitProtocol
{
    /// <summary>The only supported application version.</summary>
    public const byte Version = 1;

    /// <summary>Client to server: open one numeric UDP destination (body: family, port, address).</summary>
    public const byte OpenKind = 1;

    /// <summary>Direction-neutral DATA kind: [1][2][payload], with the payload returned byte-for-byte.</summary>
    public const byte DataKind = 2;

    /// <summary>Client to server: close the association; the complete message is exactly two bytes.</summary>
    public const byte CloseKind = 3;

    /// <summary>Server to client: one terminal or acknowledgement status, [1][0x81][UdpExitStatus].</summary>
    public const byte StatusKind = 0x81;

    /// <summary>The fixed version and kind prefix length of every message.</summary>
    public const int MessageHeaderLength = 2;

    /// <summary>The encoded length of an IPv4 OPEN message: two prefix bytes, one family byte, two port bytes and four address bytes.</summary>
    public const int MinOpenMessageLength = 9;

    /// <summary>The encoded length of an IPv6 OPEN message: two prefix bytes, one family byte, two port bytes and sixteen address bytes.</summary>
    public const int MaxOpenMessageLength = 21;

    /// <summary>The encoded length of a CLOSE message.</summary>
    public const int CloseMessageLength = 2;

    /// <summary>The encoded length of a STATUS message: version, kind and one status byte.</summary>
    public const int StatusMessageLength = 3;

    /// <summary>The hard UDP payload bound (65507 bytes, the IPv4 UDP maximum; it is also valid for IPv6).</summary>
    public const int MaxDatagramPayloadBytes = 65507;

    /// <summary>The largest DATA message: two prefix bytes plus <see cref="MaxDatagramPayloadBytes"/>.</summary>
    public const int MaxDataMessageLength = MessageHeaderLength + MaxDatagramPayloadBytes;

    /// <summary>Encodes a validated OPEN message with its exact address-family length.</summary>
    /// <param name="request">The destination to encode.</param>
    /// <returns>A new 9-byte IPv4 or 21-byte IPv6 message.</returns>
    public static byte[] EncodeOpen(UdpExitRequest request)
    {
        ArgumentNullException.ThrowIfNull(request);
        if (ValidateDestinationAddress(request.DestinationAddress) != UdpExitProtocolError.None)
            throw new ArgumentException("The destination must be an exact non-wildcard unicast IPv4 or IPv6 address.", nameof(request));
        byte[] addressBytes = request.DestinationAddress.GetAddressBytes();
        byte family = addressBytes.Length == 4 ? (byte)4 : (byte)6;
        byte[] encoded = new byte[5 + addressBytes.Length];
        encoded[0] = Version;
        encoded[1] = OpenKind;
        encoded[2] = family;
        encoded[3] = (byte)(request.DestinationPort >> 8);
        encoded[4] = (byte)request.DestinationPort;
        addressBytes.CopyTo(encoded, 5);
        return encoded;
    }

    /// <summary>Encodes one DATA message in either direction; the payload is copied without alteration.</summary>
    /// <param name="payload">Zero to <see cref="MaxDatagramPayloadBytes"/> opaque bytes.</param>
    /// <returns>A new message array with the exact payload boundaries.</returns>
    public static byte[] EncodeData(ReadOnlySpan<byte> payload)
    {
        if (payload.Length > MaxDatagramPayloadBytes)
            throw new ArgumentOutOfRangeException(nameof(payload), "A DATA payload cannot exceed 65507 bytes.");
        byte[] encoded = new byte[MessageHeaderLength + payload.Length];
        encoded[0] = Version;
        encoded[1] = DataKind;
        payload.CopyTo(encoded.AsSpan(MessageHeaderLength));
        return encoded;
    }

    /// <summary>Encodes the exact two-byte client CLOSE message.</summary>
    /// <returns>A new [1][3] array.</returns>
    public static byte[] EncodeClose() => [Version, CloseKind];

    /// <summary>Encodes one server STATUS message.</summary>
    /// <param name="status">A defined <see cref="UdpExitStatus"/> value.</param>
    /// <returns>A new three-byte [1][0x81][status] array.</returns>
    public static byte[] EncodeStatus(UdpExitStatus status)
    {
        if (!Enum.IsDefined(status))
            throw new ArgumentOutOfRangeException(nameof(status));
        return [Version, StatusKind, (byte)status];
    }

    /// <summary>Decodes exactly one complete client message, rejecting missing, extra and invalid data.</summary>
    /// <param name="datagram">The complete candidate TS1 UnreliableMessages payload.</param>
    /// <param name="message">The decoded message when the method returns true; otherwise null.</param>
    /// <param name="error">The codec failure, or <see cref="UdpExitProtocolError.None"/> on success.</param>
    /// <returns>True when the bytes are exactly one valid client message.</returns>
    public static bool TryDecodeClientMessage(ReadOnlySpan<byte> datagram, out UdpExitClientMessage? message, out UdpExitProtocolError error)
    {
        message = null;
        if (datagram.Length == 0)
        {
            error = UdpExitProtocolError.Truncated;
            return false;
        }
        if (datagram[0] != Version)
        {
            error = UdpExitProtocolError.UnsupportedVersion;
            return false;
        }
        if (datagram.Length < MessageHeaderLength)
        {
            error = UdpExitProtocolError.Truncated;
            return false;
        }
        if (datagram.Length > MaxDataMessageLength)
        {
            error = UdpExitProtocolError.Oversized;
            return false;
        }
        switch (datagram[1])
        {
            case OpenKind:
                if (!TryDecodeOpenBody(datagram, out UdpExitRequest? request, out error))
                    return false;
                message = new UdpExitClientMessage.Open(request!);
                return true;
            case DataKind:
                message = new UdpExitClientMessage.Data(datagram.Slice(MessageHeaderLength).ToArray());
                error = UdpExitProtocolError.None;
                return true;
            case CloseKind:
                if (datagram.Length > CloseMessageLength)
                {
                    error = UdpExitProtocolError.TrailingData;
                    return false;
                }
                message = new UdpExitClientMessage.Close();
                error = UdpExitProtocolError.None;
                return true;
            default:
                error = UdpExitProtocolError.InvalidKind;
                return false;
        }
    }

    /// <summary>Decodes exactly one complete server message, rejecting missing, extra and invalid data.</summary>
    /// <param name="datagram">The complete candidate server message.</param>
    /// <param name="message">The decoded message when the method returns true; otherwise null.</param>
    /// <param name="error">The codec failure, or <see cref="UdpExitProtocolError.None"/> on success.</param>
    /// <returns>True when the bytes are exactly one valid server message.</returns>
    public static bool TryDecodeServerMessage(ReadOnlySpan<byte> datagram, out UdpExitServerMessage? message, out UdpExitProtocolError error)
    {
        message = null;
        if (datagram.Length == 0)
        {
            error = UdpExitProtocolError.Truncated;
            return false;
        }
        if (datagram[0] != Version)
        {
            error = UdpExitProtocolError.UnsupportedVersion;
            return false;
        }
        if (datagram.Length < MessageHeaderLength)
        {
            error = UdpExitProtocolError.Truncated;
            return false;
        }
        if (datagram.Length > MaxDataMessageLength)
        {
            error = UdpExitProtocolError.Oversized;
            return false;
        }
        switch (datagram[1])
        {
            case DataKind:
                message = new UdpExitServerMessage.Data(datagram.Slice(MessageHeaderLength).ToArray());
                error = UdpExitProtocolError.None;
                return true;
            case StatusKind:
                if (datagram.Length < StatusMessageLength)
                {
                    error = UdpExitProtocolError.Truncated;
                    return false;
                }
                if (datagram.Length > StatusMessageLength)
                {
                    error = UdpExitProtocolError.TrailingData;
                    return false;
                }
                UdpExitStatus status = (UdpExitStatus)datagram[2];
                if (!Enum.IsDefined(status))
                {
                    error = UdpExitProtocolError.UnknownStatus;
                    return false;
                }
                message = new UdpExitServerMessage.StatusMessage(status);
                error = UdpExitProtocolError.None;
                return true;
            default:
                error = UdpExitProtocolError.InvalidKind;
                return false;
        }
    }

    /// <summary>Returns the codec error if the address is not an exact permitted numeric unicast destination.</summary>
    /// <param name="address">The candidate address.</param>
    /// <returns><see cref="UdpExitProtocolError.None"/> when the address is allowed, otherwise <see cref="UdpExitProtocolError.InvalidDestination"/>.</returns>
    public static UdpExitProtocolError ValidateDestinationAddress(IPAddress address)
    {
        ArgumentNullException.ThrowIfNull(address);
        if (address.AddressFamily == AddressFamily.InterNetwork)
        {
            byte[] bytes = address.GetAddressBytes();
            if (bytes[0] == 0 || bytes[0] >= 0xE0)
                return UdpExitProtocolError.InvalidDestination;
            return UdpExitProtocolError.None;
        }
        if (address.AddressFamily == AddressFamily.InterNetworkV6)
        {
            if (address.IsIPv4MappedToIPv6 || address.ScopeId != 0)
                return UdpExitProtocolError.InvalidDestination;
            if (address.Equals(IPAddress.IPv6Any) || address.IsIPv6Multicast || address.IsIPv6LinkLocal)
                return UdpExitProtocolError.InvalidDestination;
            return UdpExitProtocolError.None;
        }
        return UdpExitProtocolError.InvalidDestination;
    }

    private static bool TryDecodeOpenBody(ReadOnlySpan<byte> encoded, out UdpExitRequest? request, out UdpExitProtocolError error)
    {
        request = null;
        if (encoded.Length < 3)
        {
            error = UdpExitProtocolError.Truncated;
            return false;
        }
        int expectedLength = encoded[2] switch
        {
            4 => MinOpenMessageLength,
            6 => MaxOpenMessageLength,
            _ => 0,
        };
        if (expectedLength == 0)
        {
            error = UdpExitProtocolError.UnsupportedAddressFamily;
            return false;
        }
        if (encoded.Length < expectedLength)
        {
            error = UdpExitProtocolError.Truncated;
            return false;
        }
        if (encoded.Length > expectedLength)
        {
            error = UdpExitProtocolError.TrailingData;
            return false;
        }
        int port = (encoded[3] << 8) | encoded[4];
        if (port == 0)
        {
            error = UdpExitProtocolError.InvalidPort;
            return false;
        }
        IPAddress address = encoded[2] == 4
            ? new IPAddress(encoded.Slice(5, 4))
            : new IPAddress(encoded.Slice(5, 16));
        if (ValidateDestinationAddress(address) != UdpExitProtocolError.None)
        {
            error = UdpExitProtocolError.InvalidDestination;
            return false;
        }
        request = new UdpExitRequest(address, port);
        error = UdpExitProtocolError.None;
        return true;
    }
}
