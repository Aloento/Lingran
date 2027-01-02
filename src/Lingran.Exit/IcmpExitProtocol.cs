using System.Net;
using System.Net.Sockets;

namespace Lingran.Exit;

/// <summary>Machine-readable failure from the ICMP echo exit codec.</summary>
public enum IcmpExitProtocolError
{
    /// <summary>The message is valid.</summary>
    None = 0,
    /// <summary>The message ended before its fixed fields were complete.</summary>
    Truncated,
    /// <summary>The message exceeds the maximum echo payload size.</summary>
    Oversized,
    /// <summary>Bytes remain after the exact fields required by the kind.</summary>
    TrailingData,
    /// <summary>The version byte is not supported.</summary>
    UnsupportedVersion,
    /// <summary>The kind byte is invalid for this direction or unknown.</summary>
    InvalidKind,
    /// <summary>The address family is not IPv4 or IPv6.</summary>
    UnsupportedAddressFamily,
    /// <summary>The destination is not an allowed unicast address.</summary>
    InvalidDestination,
    /// <summary>The status byte is not a defined UDP exit status.</summary>
    UnknownStatus,
}

/// <summary>An ICMP or ICMPv6 echo destination bound to an exit flow.</summary>
public sealed record IcmpExitRequest
{
    /// <summary>Creates a validated echo destination.</summary>
    /// <param name="destinationAddress">An exact unicast IPv4 or IPv6 address.</param>
    public IcmpExitRequest(IPAddress destinationAddress)
    {
        ArgumentNullException.ThrowIfNull(destinationAddress);
        if (IcmpExitProtocol.ValidateDestinationAddress(destinationAddress) != IcmpExitProtocolError.None)
            throw new ArgumentException("The destination must be an exact non-wildcard unicast IPv4 or IPv6 address.", nameof(destinationAddress));
        DestinationAddress = destinationAddress;
    }

    /// <summary>The numeric echo destination.</summary>
    public IPAddress DestinationAddress { get; }

    /// <summary>True when the destination is IPv6.</summary>
    public bool IsIpv6 => DestinationAddress.AddressFamily == AddressFamily.InterNetworkV6;
}

/// <summary>One message sent by the flow owner to the ICMP echo exit.</summary>
public abstract record IcmpExitClientMessage
{
    private IcmpExitClientMessage() { }

    /// <summary>Requests opening one echo flow to a numeric destination.</summary>
    /// <param name="Request">The echo destination.</param>
    public sealed record Open(IcmpExitRequest Request) : IcmpExitClientMessage;

    /// <summary>Carries one opaque echo payload.</summary>
    /// <param name="Payload">Echo data without the eight-byte echo header.</param>
    public sealed record Data(ReadOnlyMemory<byte> Payload) : IcmpExitClientMessage;

    /// <summary>Requests an orderly end of the echo flow.</summary>
    public sealed record Close : IcmpExitClientMessage;
}

/// <summary>One message returned by the ICMP echo exit.</summary>
public abstract record IcmpExitServerMessage
{
    private IcmpExitServerMessage() { }

    /// <summary>Carries one opaque echo reply payload.</summary>
    /// <param name="Payload">Echo data without the eight-byte echo header.</param>
    public sealed record Data(ReadOnlyMemory<byte> Payload) : IcmpExitServerMessage;

    /// <summary>Reports an opening acknowledgement or terminal status.</summary>
    /// <param name="Status">The status value; non-success values are terminal.</param>
    public sealed record StatusMessage(UdpExitStatus Status) : IcmpExitServerMessage;
}

/// <summary>
/// Strict codec for ICMP echo payloads carried by an exit flow. A message is [version][kind] plus a
/// kind-specific body; identification and sequence belong to the caller.
/// </summary>
public static class IcmpExitProtocol
{
    /// <summary>The only supported application version.</summary>
    public const byte Version = 1;
    /// <summary>Client to server: open one echo destination.</summary>
    public const byte OpenKind = 1;
    /// <summary>Direction-neutral kind carrying one echo payload.</summary>
    public const byte DataKind = 2;
    /// <summary>Client to server: close the echo flow.</summary>
    public const byte CloseKind = 3;
    /// <summary>Server to client: opening status.</summary>
    public const byte StatusKind = 0x81;
    /// <summary>The fixed version and kind prefix length.</summary>
    public const int MessageHeaderLength = 2;
    /// <summary>The encoded length of an IPv4 OPEN message.</summary>
    public const int MinOpenMessageLength = 6;
    /// <summary>The encoded length of an IPv6 OPEN message.</summary>
    public const int MaxOpenMessageLength = 18;
    /// <summary>The encoded length of a CLOSE message.</summary>
    public const int CloseMessageLength = 2;
    /// <summary>The encoded length of a STATUS message.</summary>
    public const int StatusMessageLength = 3;
    /// <summary>The hard echo payload bound.</summary>
    public const int MaxEchoPayloadBytes = 65507;
    /// <summary>The largest DATA message including its two-byte prefix.</summary>
    public const int MaxDataMessageLength = MessageHeaderLength + MaxEchoPayloadBytes;

    /// <summary>Encodes one validated OPEN message.</summary>
    /// <param name="request">The destination to encode.</param>
    /// <returns>A new 6-byte IPv4 or 18-byte IPv6 message.</returns>
    public static byte[] EncodeOpen(IcmpExitRequest request)
    {
        ArgumentNullException.ThrowIfNull(request);
        if (ValidateDestinationAddress(request.DestinationAddress) != IcmpExitProtocolError.None)
            throw new ArgumentException("The destination must be an exact non-wildcard unicast IPv4 or IPv6 address.", nameof(request));
        byte[] address = request.DestinationAddress.GetAddressBytes();
        byte[] encoded = new byte[3 + address.Length];
        encoded[0] = Version;
        encoded[1] = OpenKind;
        encoded[2] = (byte)(address.Length == 4 ? 4 : 6);
        address.CopyTo(encoded, 3);
        return encoded;
    }

    /// <summary>Encodes one DATA message in either direction.</summary>
    /// <param name="payload">Zero to 65507 opaque bytes.</param>
    /// <returns>A new message with the exact payload boundaries.</returns>
    public static byte[] EncodeData(ReadOnlySpan<byte> payload)
    {
        if (payload.Length > MaxEchoPayloadBytes)
            throw new ArgumentOutOfRangeException(nameof(payload), "An echo payload cannot exceed 65507 bytes.");
        byte[] encoded = new byte[MessageHeaderLength + payload.Length];
        encoded[0] = Version;
        encoded[1] = DataKind;
        payload.CopyTo(encoded.AsSpan(MessageHeaderLength));
        return encoded;
    }

    /// <summary>Encodes the exact two-byte CLOSE message.</summary>
    /// <returns>A new [1][3] array.</returns>
    public static byte[] EncodeClose() => [Version, CloseKind];

    /// <summary>Encodes one STATUS message.</summary>
    /// <param name="status">A defined status value.</param>
    /// <returns>A new [1][0x81][status] array.</returns>
    public static byte[] EncodeStatus(UdpExitStatus status)
    {
        if (!Enum.IsDefined(status)) throw new ArgumentOutOfRangeException(nameof(status));
        return [Version, StatusKind, (byte)status];
    }

    /// <summary>Decodes exactly one complete client message.</summary>
    /// <param name="encoded">The complete candidate message.</param>
    /// <param name="message">The decoded message on success; otherwise null.</param>
    /// <param name="error">The codec failure, or None on success.</param>
    /// <returns>True when the bytes are exactly one valid client message.</returns>
    public static bool TryDecodeClientMessage(ReadOnlySpan<byte> encoded, out IcmpExitClientMessage? message, out IcmpExitProtocolError error)
    {
        message = null;
        if (encoded.Length == 0) { error = IcmpExitProtocolError.Truncated; return false; }
        if (encoded[0] != Version) { error = IcmpExitProtocolError.UnsupportedVersion; return false; }
        if (encoded.Length < MessageHeaderLength) { error = IcmpExitProtocolError.Truncated; return false; }
        if (encoded.Length > MaxDataMessageLength) { error = IcmpExitProtocolError.Oversized; return false; }
        switch (encoded[1])
        {
            case OpenKind:
                if (!TryDecodeOpen(encoded, out IcmpExitRequest? request, out error)) return false;
                message = new IcmpExitClientMessage.Open(request!);
                error = IcmpExitProtocolError.None;
                return true;
            case DataKind:
                message = new IcmpExitClientMessage.Data(encoded[MessageHeaderLength..].ToArray());
                error = IcmpExitProtocolError.None;
                return true;
            case CloseKind:
                if (encoded.Length != CloseMessageLength) { error = IcmpExitProtocolError.TrailingData; return false; }
                message = new IcmpExitClientMessage.Close();
                error = IcmpExitProtocolError.None;
                return true;
            default:
                error = IcmpExitProtocolError.InvalidKind;
                return false;
        }
    }

    /// <summary>Decodes exactly one complete server message.</summary>
    /// <param name="encoded">The complete candidate message.</param>
    /// <param name="message">The decoded message on success; otherwise null.</param>
    /// <param name="error">The codec failure, or None on success.</param>
    /// <returns>True when the bytes are exactly one valid server message.</returns>
    public static bool TryDecodeServerMessage(ReadOnlySpan<byte> encoded, out IcmpExitServerMessage? message, out IcmpExitProtocolError error)
    {
        message = null;
        if (encoded.Length == 0) { error = IcmpExitProtocolError.Truncated; return false; }
        if (encoded[0] != Version) { error = IcmpExitProtocolError.UnsupportedVersion; return false; }
        if (encoded.Length < MessageHeaderLength) { error = IcmpExitProtocolError.Truncated; return false; }
        if (encoded.Length > MaxDataMessageLength) { error = IcmpExitProtocolError.Oversized; return false; }
        switch (encoded[1])
        {
            case DataKind:
                message = new IcmpExitServerMessage.Data(encoded[MessageHeaderLength..].ToArray());
                error = IcmpExitProtocolError.None;
                return true;
            case StatusKind:
                if (encoded.Length < StatusMessageLength) { error = IcmpExitProtocolError.Truncated; return false; }
                if (encoded.Length > StatusMessageLength) { error = IcmpExitProtocolError.TrailingData; return false; }
                UdpExitStatus status = (UdpExitStatus)encoded[2];
                if (!Enum.IsDefined(status)) { error = IcmpExitProtocolError.UnknownStatus; return false; }
                message = new IcmpExitServerMessage.StatusMessage(status);
                error = IcmpExitProtocolError.None;
                return true;
            default:
                error = IcmpExitProtocolError.InvalidKind;
                return false;
        }
    }

    /// <summary>Returns the codec error if the address is not a permitted numeric unicast destination.</summary>
    /// <param name="address">The candidate address.</param>
    /// <returns>None when permitted, otherwise InvalidDestination.</returns>
    public static IcmpExitProtocolError ValidateDestinationAddress(IPAddress address)
    {
        ArgumentNullException.ThrowIfNull(address);
        if (address.AddressFamily == AddressFamily.InterNetwork)
        {
            byte[] bytes = address.GetAddressBytes();
            return bytes[0] == 0 || bytes[0] >= 0xE0 ? IcmpExitProtocolError.InvalidDestination : IcmpExitProtocolError.None;
        }
        if (address.AddressFamily == AddressFamily.InterNetworkV6)
        {
            if (address.IsIPv4MappedToIPv6 || address.ScopeId != 0) return IcmpExitProtocolError.InvalidDestination;
            if (address.Equals(IPAddress.IPv6Any) || address.IsIPv6Multicast || address.IsIPv6LinkLocal)
                return IcmpExitProtocolError.InvalidDestination;
            return IcmpExitProtocolError.None;
        }
        return IcmpExitProtocolError.InvalidDestination;
    }

    private static bool TryDecodeOpen(ReadOnlySpan<byte> encoded, out IcmpExitRequest? request, out IcmpExitProtocolError error)
    {
        request = null;
        if (encoded.Length < 3) { error = IcmpExitProtocolError.Truncated; return false; }
        int addressLength = encoded[2] switch { 4 => 4, 6 => 16, _ => 0 };
        if (addressLength == 0) { error = IcmpExitProtocolError.UnsupportedAddressFamily; return false; }
        int expected = 3 + addressLength;
        if (encoded.Length < expected) { error = IcmpExitProtocolError.Truncated; return false; }
        if (encoded.Length > expected) { error = IcmpExitProtocolError.TrailingData; return false; }
        IPAddress address = new(encoded.Slice(3, addressLength));
        if (ValidateDestinationAddress(address) != IcmpExitProtocolError.None) { error = IcmpExitProtocolError.InvalidDestination; return false; }
        request = new IcmpExitRequest(address);
        error = IcmpExitProtocolError.None;
        return true;
    }
}
