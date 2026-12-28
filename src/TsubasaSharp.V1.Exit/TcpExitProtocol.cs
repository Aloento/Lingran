using System.Net;
using System.Net.Sockets;

namespace TsubasaSharp.V1.Exit;

/// <summary>Machine-readable failure from the TcpExit application header codec.</summary>
public enum TcpExitProtocolError
{
    /// <summary>The header is valid.</summary>
    None = 0,
    /// <summary>The header ended before its fixed or address bytes were complete.</summary>
    Truncated,
    /// <summary>The header is longer than the largest TcpExit request or response.</summary>
    Oversized,
    /// <summary>Bytes remain after the exact header for its declared length.</summary>
    TrailingData,
    /// <summary>The version byte is not the supported TcpExit header version.</summary>
    UnsupportedVersion,
    /// <summary>The kind byte is not a TCP connect request.</summary>
    InvalidKind,
    /// <summary>The address family is not IPv4 or IPv6.</summary>
    UnsupportedAddressFamily,
    /// <summary>The TCP port is zero.</summary>
    InvalidPort,
    /// <summary>The address is a wildcard, multicast, broadcast or otherwise ambiguous destination.</summary>
    InvalidDestination,
    /// <summary>The response status is not a defined <see cref="TcpExitStatus"/> value.</summary>
    UnknownStatus,
}

/// <summary>Result reported by a TcpExit server before any destination payload.</summary>
public enum TcpExitStatus : byte
{
    /// <summary>The destination connection is established and the flow may now carry payload.</summary>
    Success = 0,
    /// <summary>The injected authorizer denied the destination.</summary>
    Denied = 1,
    /// <summary>The connector reported that the destination refused the connection.</summary>
    ConnectionRefused = 2,
    /// <summary>The header or connect attempt exceeded its server-side deadline.</summary>
    Timeout = 3,
    /// <summary>The connector could not reach the destination for another reason.</summary>
    ConnectFailed = 4,
    /// <summary>The exit could not admit the request within its configured bounds.</summary>
    LimitExceeded = 5,
    /// <summary>The request header was malformed, unknown or not a TCP connect request.</summary>
    InvalidRequest = 6,
    /// <summary>The exit cannot service requests at this time.</summary>
    Unavailable = 7,
}

/// <summary>An exact numeric destination requested inside an admitted TS1 reliable-bytes flow.</summary>
public sealed record TcpExitRequest
{
    /// <summary>Creates a validated numeric TCP destination.</summary>
    /// <param name="destinationAddress">An exact IPv4 or IPv6 unicast address.</param>
    /// <param name="destinationPort">A TCP port in the range 1 through 65535.</param>
    public TcpExitRequest(IPAddress destinationAddress, int destinationPort)
    {
        ArgumentNullException.ThrowIfNull(destinationAddress);
        if (destinationPort is < 1 or > 65535)
            throw new ArgumentOutOfRangeException(nameof(destinationPort));
        if (TcpExitProtocol.ValidateDestinationAddress(destinationAddress) != TcpExitProtocolError.None)
            throw new ArgumentException("The destination must be an exact non-wildcard unicast IPv4 or IPv6 address.", nameof(destinationAddress));
        DestinationAddress = destinationAddress;
        DestinationPort = destinationPort;
    }

    /// <summary>The validated numeric destination address.</summary>
    public IPAddress DestinationAddress { get; }

    /// <summary>The validated destination TCP port.</summary>
    public int DestinationPort { get; }
}

/// <summary>
/// Strict codec for the small TcpExit application header carried at the start of an authenticated TS1
/// reliable-bytes flow. It is not a TS1 handshake, a transport security mechanism or a new cryptography layer.
/// </summary>
public static class TcpExitProtocol
{
    /// <summary>The only supported application header version.</summary>
    public const byte Version = 1;

    /// <summary>The only supported request kind: connect one numeric TCP destination.</summary>
    public const byte ConnectKind = 1;

    /// <summary>The number of bytes needed to identify the request kind, family, port and total length.</summary>
    public const int RequestPrefixLength = 5;

    /// <summary>The fixed response length. Responses consist of the version byte and one status byte.</summary>
    public const int ResponseLength = 2;

    /// <summary>The encoded length of an IPv4 request.</summary>
    public const int MinRequestLength = 9;

    /// <summary>The encoded length of an IPv6 request.</summary>
    public const int MaxRequestLength = 21;

    /// <summary>Encodes a validated TCP destination request with its exact address-family length.</summary>
    /// <param name="request">The destination to encode.</param>
    /// <returns>A new 9-byte IPv4 or 21-byte IPv6 header array.</returns>
    public static byte[] EncodeRequest(TcpExitRequest request)
    {
        ArgumentNullException.ThrowIfNull(request);
        if (request.DestinationPort is < 1 or > 65535)
            throw new ArgumentOutOfRangeException(nameof(request));
        if (ValidateDestinationAddress(request.DestinationAddress) != TcpExitProtocolError.None)
            throw new ArgumentException("The destination must be an exact non-wildcard unicast IPv4 or IPv6 address.", nameof(request));
        byte[] addressBytes = request.DestinationAddress.GetAddressBytes();
        byte family = request.DestinationAddress.AddressFamily switch
        {
            AddressFamily.InterNetwork => (byte)4,
            AddressFamily.InterNetworkV6 => (byte)6,
            _ => throw new ArgumentException("Unsupported destination address family.", nameof(request)),
        };
        byte[] encoded = new byte[RequestPrefixLength + addressBytes.Length];
        encoded[0] = Version;
        encoded[1] = ConnectKind;
        encoded[2] = family;
        encoded[3] = (byte)(request.DestinationPort >> 8);
        encoded[4] = (byte)request.DestinationPort;
        addressBytes.CopyTo(encoded, RequestPrefixLength);
        return encoded;
    }

    /// <summary>Encodes the two-byte response that precedes payload or terminal failure.</summary>
    /// <param name="status">A defined <see cref="TcpExitStatus"/> value.</param>
    /// <returns>A new two-byte response header.</returns>
    public static byte[] EncodeResponse(TcpExitStatus status)
    {
        if (!Enum.IsDefined(status))
            throw new ArgumentOutOfRangeException(nameof(status));
        return [Version, (byte)status];
    }

    /// <summary>Decodes exactly one complete request header, rejecting missing, extra and invalid data.</summary>
    /// <param name="encoded">The complete candidate request header.</param>
    /// <param name="request">The decoded destination when the method returns true; otherwise null.</param>
    /// <param name="error">The codec failure, or <see cref="TcpExitProtocolError.None"/> on success.</param>
    /// <returns>True when the bytes are exactly one valid request header.</returns>
    public static bool TryDecodeRequest(ReadOnlySpan<byte> encoded, out TcpExitRequest? request, out TcpExitProtocolError error)
    {
        request = null;
        error = ReadPrefix(encoded, out int expectedLength);
        if (error != TcpExitProtocolError.None)
            return false;
        if (encoded.Length > MaxRequestLength)
        {
            error = TcpExitProtocolError.Oversized;
            return false;
        }
        if (encoded.Length < expectedLength)
        {
            error = TcpExitProtocolError.Truncated;
            return false;
        }
        if (encoded.Length > expectedLength)
        {
            error = TcpExitProtocolError.TrailingData;
            return false;
        }
        IPAddress address = encoded[2] == 4
            ? new IPAddress(encoded.Slice(RequestPrefixLength, 4))
            : new IPAddress(encoded.Slice(RequestPrefixLength, 16));
        if (ValidateDestinationAddress(address) != TcpExitProtocolError.None)
        {
            error = TcpExitProtocolError.InvalidDestination;
            return false;
        }
        int port = (encoded[3] << 8) | encoded[4];
        request = new TcpExitRequest(address, port);
        return true;
    }

    /// <summary>Decodes exactly one two-byte response header.</summary>
    /// <param name="encoded">The complete candidate response header.</param>
    /// <param name="status">The decoded status when the method returns true; otherwise a default value.</param>
    /// <param name="error">The codec failure, or <see cref="TcpExitProtocolError.None"/> on success.</param>
    /// <returns>True when the bytes are exactly one valid response header.</returns>
    public static bool TryDecodeResponse(ReadOnlySpan<byte> encoded, out TcpExitStatus status, out TcpExitProtocolError error)
    {
        status = default;
        if (encoded.Length == 0)
        {
            error = TcpExitProtocolError.Truncated;
            return false;
        }
        if (encoded[0] != Version)
        {
            error = TcpExitProtocolError.UnsupportedVersion;
            return false;
        }
        if (encoded.Length < ResponseLength)
        {
            error = TcpExitProtocolError.Truncated;
            return false;
        }
        if (encoded.Length > ResponseLength)
        {
            error = TcpExitProtocolError.TrailingData;
            return false;
        }
        TcpExitStatus decoded = (TcpExitStatus)encoded[1];
        if (!Enum.IsDefined(decoded))
        {
            error = TcpExitProtocolError.UnknownStatus;
            return false;
        }
        status = decoded;
        error = TcpExitProtocolError.None;
        return true;
    }

    /// <summary>Returns the codec error if the address is not an exact permitted numeric unicast destination.</summary>
    /// <param name="address">The candidate address.</param>
    /// <returns><see cref="TcpExitProtocolError.None"/> when the address is allowed, otherwise a destination error.</returns>
    public static TcpExitProtocolError ValidateDestinationAddress(IPAddress address)
    {
        ArgumentNullException.ThrowIfNull(address);
        if (address.AddressFamily == AddressFamily.InterNetwork)
        {
            byte[] bytes = address.GetAddressBytes();
            if (bytes[0] == 0)
                return TcpExitProtocolError.InvalidDestination;
            if ((bytes[0] & 0xF0) is 0xE0 or 0xF0)
                return TcpExitProtocolError.InvalidDestination;
            return TcpExitProtocolError.None;
        }
        if (address.AddressFamily == AddressFamily.InterNetworkV6)
        {
            if (address.IsIPv4MappedToIPv6 || address.ScopeId != 0)
                return TcpExitProtocolError.InvalidDestination;
            if (address.Equals(IPAddress.IPv6Any) || address.IsIPv6Multicast)
                return TcpExitProtocolError.InvalidDestination;
            return TcpExitProtocolError.None;
        }
        return TcpExitProtocolError.InvalidDestination;
    }

    /// <summary>Inspects the fixed request prefix and yields the exact full header length.</summary>
    internal static TcpExitProtocolError InspectRequestPrefix(ReadOnlySpan<byte> prefix, out int totalLength)
    {
        TcpExitProtocolError error = ReadPrefix(prefix, out totalLength);
        if (error == TcpExitProtocolError.None && prefix.Length != RequestPrefixLength)
            return TcpExitProtocolError.TrailingData;
        return error;
    }

    private static TcpExitProtocolError ReadPrefix(ReadOnlySpan<byte> encoded, out int expectedLength)
    {
        expectedLength = 0;
        if (encoded.Length < 1)
            return TcpExitProtocolError.Truncated;
        if (encoded[0] != Version)
            return TcpExitProtocolError.UnsupportedVersion;
        if (encoded.Length < 2)
            return TcpExitProtocolError.Truncated;
        if (encoded[1] != ConnectKind)
            return TcpExitProtocolError.InvalidKind;
        if (encoded.Length < 3)
            return TcpExitProtocolError.Truncated;
        expectedLength = encoded[2] switch
        {
            4 => MinRequestLength,
            6 => MaxRequestLength,
            _ => 0,
        };
        if (expectedLength == 0)
            return TcpExitProtocolError.UnsupportedAddressFamily;
        if (encoded.Length < RequestPrefixLength)
            return TcpExitProtocolError.Truncated;
        if (encoded[3] == 0 && encoded[4] == 0)
            return TcpExitProtocolError.InvalidPort;
        return TcpExitProtocolError.None;
    }
}
