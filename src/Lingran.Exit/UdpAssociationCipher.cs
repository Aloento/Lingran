using System.Buffers.Binary;
using System.Security.Cryptography;

namespace Lingran.Exit;

/// <summary>Reusable AES-256-GCM cipher for one native association, with one key for each direction.</summary>
public sealed class UdpAssociationCipher : IDisposable
{
    private readonly AesGcm _send;
    private readonly AesGcm _receive;
    private int _disposed;

    /// <summary>Creates a cipher from the 32-byte client-to-server and server-to-client keys.</summary>
    /// <param name="sendKey">Key used to protect outgoing datagrams.</param>
    /// <param name="receiveKey">Key used to authenticate incoming datagrams.</param>
    public UdpAssociationCipher(ReadOnlySpan<byte> sendKey, ReadOnlySpan<byte> receiveKey)
    {
        if (sendKey.Length != UdpAssociationProtocol.KeyBytes || receiveKey.Length != UdpAssociationProtocol.KeyBytes)
            throw new ArgumentException("Both directional association keys must be exactly 32 bytes.");
        _send = new AesGcm(sendKey, UdpAssociationProtocol.AuthenticationTagBytes);
        _receive = new AesGcm(receiveKey, UdpAssociationProtocol.AuthenticationTagBytes);
    }

    /// <summary>Encrypts one payload as a native datagram in the destination buffer and returns the wire length.</summary>
    /// <param name="destination">Buffer receiving the complete authenticated datagram.</param>
    /// <param name="associationId">Nonzero association identifier.</param>
    /// <param name="direction">Direction authenticated in the header.</param>
    /// <param name="counter">Nonzero monotonically increasing counter.</param>
    /// <param name="payload">Plaintext application payload.</param>
    /// <returns>The number of bytes written.</returns>
    public int Encrypt(
        Span<byte> destination,
        ulong associationId,
        UdpDatagramDirection direction,
        ulong counter,
        ReadOnlySpan<byte> payload)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        if (associationId == 0) throw new ArgumentOutOfRangeException(nameof(associationId));
        if (direction is not (UdpDatagramDirection.ClientToServer or UdpDatagramDirection.ServerToClient))
            throw new ArgumentOutOfRangeException(nameof(direction));
        if (counter == 0) throw new ArgumentOutOfRangeException(nameof(counter));
        if (payload.Length > UdpAssociationProtocol.MaxPlaintextPayloadBytes)
            throw new ArgumentOutOfRangeException(nameof(payload), "The datagram payload exceeds the native UDP packet limit (no IP fragmentation).");
        int length = UdpAssociationProtocol.DatagramHeaderLength + payload.Length + UdpAssociationProtocol.AuthenticationTagBytes;
        if (destination.Length < length)
            throw new ArgumentException("The destination buffer is smaller than the encoded datagram.", nameof(destination));
        Span<byte> header = destination[..UdpAssociationProtocol.DatagramHeaderLength];
        UdpAssociationProtocol.DatagramMagic.CopyTo(header);
        header[4] = (byte)direction;
        BinaryPrimitives.WriteUInt64BigEndian(header.Slice(5, UdpAssociationProtocol.AssociationIdBytes), associationId);
        BinaryPrimitives.WriteUInt64BigEndian(header.Slice(5 + UdpAssociationProtocol.AssociationIdBytes, UdpAssociationProtocol.CounterBytes), counter);
        BinaryPrimitives.WriteUInt16BigEndian(header.Slice(5 + UdpAssociationProtocol.AssociationIdBytes + UdpAssociationProtocol.CounterBytes, 2), (ushort)payload.Length);
        Span<byte> nonce = stackalloc byte[12];
        BinaryPrimitives.WriteUInt64BigEndian(nonce.Slice(4, 8), counter);
        _send.Encrypt(
            nonce,
            payload,
            destination.Slice(UdpAssociationProtocol.DatagramHeaderLength, payload.Length),
            destination.Slice(UdpAssociationProtocol.DatagramHeaderLength + payload.Length, UdpAssociationProtocol.AuthenticationTagBytes),
            header);
        return length;
    }

    /// <summary>Authenticates and decrypts one native datagram into the caller's plaintext buffer.</summary>
    /// <param name="packet">The complete received wire packet.</param>
    /// <param name="expectedDirection">Direction the packet must authenticate.</param>
    /// <param name="plaintext">Destination buffer for the decrypted payload.</param>
    /// <param name="associationId">Decoded association identifier on success; otherwise zero.</param>
    /// <param name="counter">Decoded counter on success; otherwise zero.</param>
    /// <param name="plaintextLength">Decoded payload length on success; otherwise zero.</param>
    /// <param name="error">The protocol failure, or None on success.</param>
    /// <returns>True when the packet is well formed and authentic.</returns>
    public bool TryDecrypt(
        ReadOnlySpan<byte> packet,
        UdpDatagramDirection expectedDirection,
        Span<byte> plaintext,
        out ulong associationId,
        out ulong counter,
        out int plaintextLength,
        out UdpAssociationProtocolError error)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        associationId = 0;
        counter = 0;
        plaintextLength = 0;
        if (packet.Length < UdpAssociationProtocol.DatagramHeaderLength + UdpAssociationProtocol.AuthenticationTagBytes)
        {
            error = UdpAssociationProtocolError.Truncated;
            return false;
        }
        if (packet.Length > UdpAssociationProtocol.MaxDatagramMessageLength)
        {
            error = UdpAssociationProtocolError.Oversized;
            return false;
        }
        if (!packet[..UdpAssociationProtocol.DatagramMagic.Length].SequenceEqual(UdpAssociationProtocol.DatagramMagic))
        {
            error = UdpAssociationProtocolError.InvalidKind;
            return false;
        }
        if (packet[4] != (byte)expectedDirection)
        {
            error = UdpAssociationProtocolError.InvalidKind;
            return false;
        }
        ulong id = BinaryPrimitives.ReadUInt64BigEndian(packet.Slice(5, UdpAssociationProtocol.AssociationIdBytes));
        if (id == 0)
        {
            error = UdpAssociationProtocolError.InvalidAssociation;
            return false;
        }
        ulong sequence = BinaryPrimitives.ReadUInt64BigEndian(packet.Slice(5 + UdpAssociationProtocol.AssociationIdBytes, UdpAssociationProtocol.CounterBytes));
        if (sequence == 0)
        {
            error = UdpAssociationProtocolError.InvalidCounter;
            return false;
        }
        int declared = BinaryPrimitives.ReadUInt16BigEndian(packet.Slice(5 + UdpAssociationProtocol.AssociationIdBytes + UdpAssociationProtocol.CounterBytes, 2));
        int actual = packet.Length - UdpAssociationProtocol.DatagramHeaderLength - UdpAssociationProtocol.AuthenticationTagBytes;
        if (declared != actual)
        {
            error = UdpAssociationProtocolError.LengthMismatch;
            return false;
        }
        if (declared > UdpAssociationProtocol.MaxPlaintextPayloadBytes)
        {
            error = UdpAssociationProtocolError.Oversized;
            return false;
        }
        if (plaintext.Length < declared)
            throw new ArgumentException("The plaintext buffer is smaller than the declared payload.", nameof(plaintext));
        Span<byte> nonce = stackalloc byte[12];
        BinaryPrimitives.WriteUInt64BigEndian(nonce.Slice(4, 8), sequence);
        try
        {
            _receive.Decrypt(
                nonce,
                packet.Slice(UdpAssociationProtocol.DatagramHeaderLength, declared),
                packet.Slice(UdpAssociationProtocol.DatagramHeaderLength + declared, UdpAssociationProtocol.AuthenticationTagBytes),
                plaintext[..declared],
                packet[..UdpAssociationProtocol.DatagramHeaderLength]);
        }
        catch (CryptographicException)
        {
            CryptographicOperations.ZeroMemory(plaintext[..declared]);
            error = UdpAssociationProtocolError.AuthenticationFailed;
            return false;
        }
        associationId = id;
        counter = sequence;
        plaintextLength = declared;
        error = UdpAssociationProtocolError.None;
        return true;
    }

    /// <summary>Releases both directional cipher instances.</summary>
    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) == 0)
        {
            _send.Dispose();
            _receive.Dispose();
        }
    }
}