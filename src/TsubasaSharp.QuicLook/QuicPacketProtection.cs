using System.Buffers.Binary;
using System.Security.Cryptography;
using TsubasaSharp.QuicLook.Probe;

namespace TsubasaSharp.QuicLook;

public enum QuicLongHeaderPacketType { Initial, Handshake }

public sealed class QuicProtocolException : Exception
{
    public QuicProtocolException(string message) : base(message) { }
    public QuicProtocolException(string message, Exception innerException) : base(message, innerException) { }
}

public sealed record QuicDecryptedLongHeaderPacket(
    QuicLongHeaderPacketType PacketType,
    uint Version,
    byte[] DestinationConnectionId,
    byte[] SourceConnectionId,
    byte[] Token,
    ulong PacketNumber,
    byte[] Plaintext,
    int BytesConsumed);

public sealed record QuicDecryptedShortHeaderPacket(ulong PacketNumber, byte[] Plaintext);

/// <summary>RFC 9001 QUIC v1 packet protection with AES-GCM/ChaCha20-Poly1305 and AES/ChaCha20 header protection.</summary>
public static class QuicPacketProtection
{
    public const uint VersionOne = 1;

    public static byte[] ProtectLongHeader(
        QuicLongHeaderPacketType packetType,
        byte[] destinationConnectionId,
        byte[] sourceConnectionId,
        ReadOnlySpan<byte> token,
        ulong packetNumber,
        int packetNumberLength,
        ReadOnlySpan<byte> plaintext,
        QuicPacketProtectionKeys keys,
        Tls13CipherSuiteInfo suite)
    {
        ArgumentNullException.ThrowIfNull(destinationConnectionId);
        ArgumentNullException.ThrowIfNull(sourceConnectionId);
        ArgumentNullException.ThrowIfNull(keys);
        ArgumentNullException.ThrowIfNull(suite);
        if (destinationConnectionId.Length > 20) throw new ArgumentException("QUIC destination connection ID exceeds 20 bytes.", nameof(destinationConnectionId));
        if (sourceConnectionId.Length > 20) throw new ArgumentException("QUIC source connection ID exceeds 20 bytes.", nameof(sourceConnectionId));
        if (packetNumberLength < 1 || packetNumberLength > 4) throw new ArgumentOutOfRangeException(nameof(packetNumberLength));
        if (packetNumber >= (1UL << 62)) throw new ArgumentOutOfRangeException(nameof(packetNumber));
        if (packetType != QuicLongHeaderPacketType.Initial && token.Length != 0) throw new ArgumentException("Only Initial packets carry a token.", nameof(token));
        int payloadLength = checked(packetNumberLength + plaintext.Length + 16);
        byte[] lengthField = QuicVarInt.Encode((ulong)payloadLength);
        using var prefix = new MemoryStream();
        prefix.WriteByte((byte)((packetType == QuicLongHeaderPacketType.Initial ? 0xC0 : 0xE0) | (packetNumberLength - 1)));
        prefix.WriteByte(0); prefix.WriteByte(0); prefix.WriteByte(0); prefix.WriteByte(1);
        prefix.WriteByte((byte)destinationConnectionId.Length);
        prefix.Write(destinationConnectionId);
        prefix.WriteByte((byte)sourceConnectionId.Length);
        prefix.Write(sourceConnectionId);
        if (packetType == QuicLongHeaderPacketType.Initial)
        {
            prefix.Write(QuicVarInt.Encode((ulong)token.Length));
            prefix.Write(token);
        }
        prefix.Write(lengthField);
        byte[] prefixBytes = prefix.ToArray();
        int pnOffset = prefixBytes.Length;
        byte[] packet = new byte[checked(pnOffset + payloadLength)];
        prefixBytes.CopyTo(packet, 0);
        for (int i = 0; i < packetNumberLength; i++) packet[pnOffset + packetNumberLength - 1 - i] = (byte)(packetNumber >> (8 * i));
        if (pnOffset + 4 + 16 > packet.Length)
            throw new ArgumentException("QUIC packet is too short for header protection sample; add PADDING to plaintext.", nameof(plaintext));
        Span<byte> nonce = stackalloc byte[12];
        BuildNonce(keys.Iv, packetNumber, nonce);
        ReadOnlySpan<byte> aad = packet.AsSpan(0, pnOffset + packetNumberLength);
        Span<byte> ciphertext = packet.AsSpan(pnOffset + packetNumberLength, plaintext.Length);
        Span<byte> tag = packet.AsSpan(pnOffset + packetNumberLength + plaintext.Length, 16);
        EncryptAead(suite, keys, nonce, plaintext, aad, ciphertext, tag);
        Span<byte> mask = stackalloc byte[16];
        HeaderProtectionMask(suite, keys, packet.AsSpan(pnOffset + 4, 16), mask);
        packet[0] ^= (byte)(mask[0] & 0x0f);
        for (int i = 0; i < packetNumberLength; i++) packet[pnOffset + i] ^= mask[1 + i];
        return packet;
    }

    public static byte[] ProtectShortHeader(
        byte[] destinationConnectionId,
        ulong packetNumber,
        int packetNumberLength,
        bool keyPhase,
        ReadOnlySpan<byte> plaintext,
        QuicPacketProtectionKeys keys,
        Tls13CipherSuiteInfo suite)
    {
        ArgumentNullException.ThrowIfNull(destinationConnectionId);
        int totalLength = checked(1 + destinationConnectionId.Length + packetNumberLength + plaintext.Length + 16);
        byte[] packet = new byte[totalLength];
        ProtectShortHeaderInto(packet, destinationConnectionId, packetNumber, packetNumberLength, keyPhase, plaintext, keys, suite);
        return packet;
    }

    /// <summary>Writes a protected short-header packet into a caller-supplied scratch buffer and returns its length.</summary>
    internal static int ProtectShortHeaderInto(
        Span<byte> packet,
        ReadOnlySpan<byte> destinationConnectionId,
        ulong packetNumber,
        int packetNumberLength,
        bool keyPhase,
        ReadOnlySpan<byte> plaintext,
        QuicPacketProtectionKeys keys,
        Tls13CipherSuiteInfo suite)
    {
        ArgumentNullException.ThrowIfNull(keys);
        ArgumentNullException.ThrowIfNull(suite);
        if (destinationConnectionId.Length > 20) throw new ArgumentException("QUIC destination connection ID exceeds 20 bytes.", nameof(destinationConnectionId));
        if (packetNumberLength < 1 || packetNumberLength > 4) throw new ArgumentOutOfRangeException(nameof(packetNumberLength));
        if (packetNumber >= (1UL << 62)) throw new ArgumentOutOfRangeException(nameof(packetNumber));
        int prefixLength = 1 + destinationConnectionId.Length;
        int payloadLength = checked(packetNumberLength + plaintext.Length + 16);
        int totalLength = checked(prefixLength + payloadLength);
        if (packet.Length < totalLength) throw new ArgumentException("Destination packet buffer is too small.", nameof(packet));
        packet[0] = (byte)(0x40 | (keyPhase ? 0x04 : 0x00) | (packetNumberLength - 1));
        destinationConnectionId.CopyTo(packet.Slice(1));
        int pnOffset = prefixLength;
        for (int i = 0; i < packetNumberLength; i++) packet[pnOffset + packetNumberLength - 1 - i] = (byte)(packetNumber >> (8 * i));
        if (pnOffset + 4 + 16 > totalLength)
            throw new ArgumentException("QUIC packet is too short for header protection sample; add PADDING to plaintext.", nameof(plaintext));
        Span<byte> nonce = stackalloc byte[12];
        BuildNonce(keys.Iv, packetNumber, nonce);
        ReadOnlySpan<byte> aad = packet.Slice(0, pnOffset + packetNumberLength);
        Span<byte> ciphertext = packet.Slice(pnOffset + packetNumberLength, plaintext.Length);
        Span<byte> tag = packet.Slice(pnOffset + packetNumberLength + plaintext.Length, 16);
        EncryptAead(suite, keys, nonce, plaintext, aad, ciphertext, tag);
        Span<byte> mask = stackalloc byte[16];
        HeaderProtectionMask(suite, keys, packet.Slice(pnOffset + 4, 16), mask);
        packet[0] ^= (byte)(mask[0] & 0x1f);
        for (int i = 0; i < packetNumberLength; i++) packet[pnOffset + i] ^= mask[1 + i];
        return totalLength;
    }

    public static QuicDecryptedLongHeaderPacket UnprotectLongHeader(
        ReadOnlySpan<byte> datagram,
        QuicPacketProtectionKeys keys,
        Tls13CipherSuiteInfo suite,
        long largestReceivedPacketNumber = -1)
    {
        ArgumentNullException.ThrowIfNull(keys);
        ArgumentNullException.ThrowIfNull(suite);
        if (datagram.Length < 7) throw new QuicProtocolException("Truncated QUIC long header.");
        byte first = datagram[0];
        if ((first & 0x80) == 0) throw new QuicProtocolException("Expected a QUIC long header packet.");
        uint version = BinaryPrimitives.ReadUInt32BigEndian(datagram.Slice(1, 4));
        if (version == 0) throw new QuicProtocolException("Server sent Version Negotiation instead of QUIC v1.");
        if (version != VersionOne) throw new QuicProtocolException("Unsupported QUIC version 0x" + version.ToString("x8") + ".");
        int typeBits = (first >> 4) & 0x03;
        if (typeBits == 3) throw new QuicProtocolException("Server sent Retry; Retry is not supported by the look handshake client.");
        if (typeBits == 1) throw new QuicProtocolException("Server sent an unexpected 0-RTT packet.");
        QuicLongHeaderPacketType packetType = typeBits == 0 ? QuicLongHeaderPacketType.Initial : QuicLongHeaderPacketType.Handshake;
        int position = 5;
        if (position >= datagram.Length) throw new QuicProtocolException("Truncated QUIC connection ID lengths.");
        int dcidLength = datagram[position++];
        if (dcidLength > 20 || position + dcidLength > datagram.Length) throw new QuicProtocolException("Invalid QUIC destination connection ID.");
        byte[] dcid = datagram.Slice(position, dcidLength).ToArray();
        position += dcidLength;
        if (position >= datagram.Length) throw new QuicProtocolException("Truncated QUIC source connection ID length.");
        int scidLength = datagram[position++];
        if (scidLength > 20 || position + scidLength > datagram.Length) throw new QuicProtocolException("Invalid QUIC source connection ID.");
        byte[] scid = datagram.Slice(position, scidLength).ToArray();
        position += scidLength;
        byte[] token = [];
        if (packetType == QuicLongHeaderPacketType.Initial)
        {
            (ulong tokenLength, int afterTokenLength) = ReadVarInt(datagram, position, "Initial token length");
            position = afterTokenLength;
            if (tokenLength > (ulong)(datagram.Length - position)) throw new QuicProtocolException("Truncated QUIC Initial token.");
            token = datagram.Slice(position, (int)tokenLength).ToArray();
            position += (int)tokenLength;
        }
        (ulong lengthValue, int pnOffset) = ReadVarInt(datagram, position, "long header length");
        if (lengthValue < 17UL || lengthValue > int.MaxValue) throw new QuicProtocolException("Invalid QUIC long header length " + lengthValue + ".");
        int packetLength = checked(pnOffset + (int)lengthValue);
        if (datagram.Length < packetLength) throw new QuicProtocolException("Truncated QUIC long header packet.");
        if (pnOffset + 4 + 16 > packetLength) throw new QuicProtocolException("QUIC long header packet is too short for header protection sample.");
        ReadOnlySpan<byte> packet = datagram.Slice(0, packetLength);
        Span<byte> mask = stackalloc byte[16];
        HeaderProtectionMask(suite, keys, packet.Slice(pnOffset + 4, 16), mask);
        byte firstUnmasked = (byte)(packet[0] ^ (mask[0] & 0x0f));
        if ((firstUnmasked & 0x0c) != 0) throw new QuicProtocolException("Server QUIC long header reserved bits are non-zero.");
        int pnLength = (firstUnmasked & 0x03) + 1;
        if (pnOffset + pnLength + 16 > packetLength) throw new QuicProtocolException("Truncated QUIC packet number or tag.");
        byte[] header = packet.Slice(0, pnOffset + pnLength).ToArray();
        header[0] = firstUnmasked;
        ulong truncatedPacketNumber = 0;
        for (int i = 0; i < pnLength; i++)
        {
            byte pnByte = (byte)(packet[pnOffset + i] ^ mask[1 + i]);
            header[pnOffset + i] = pnByte;
            truncatedPacketNumber = (truncatedPacketNumber << 8) | pnByte;
        }
        ulong packetNumber = DecodePacketNumber(largestReceivedPacketNumber, truncatedPacketNumber, pnLength);
        ReadOnlySpan<byte> ciphertext = packet.Slice(pnOffset + pnLength, packetLength - (pnOffset + pnLength) - 16);
        ReadOnlySpan<byte> tag = packet.Slice(packetLength - 16, 16);
        Span<byte> nonce = stackalloc byte[12];
        BuildNonce(keys.Iv, packetNumber, nonce);
        byte[] plaintext = DecryptAead(suite, keys, nonce, ciphertext, tag, header);
        return new QuicDecryptedLongHeaderPacket(packetType, version, dcid, scid, token, packetNumber, plaintext, packetLength);
    }

    public static QuicDecryptedShortHeaderPacket UnprotectShortHeader(
        ReadOnlySpan<byte> packet,
        int destinationConnectionIdLength,
        QuicPacketProtectionKeys keys,
        Tls13CipherSuiteInfo suite,
        long largestReceivedPacketNumber = -1)
    {
        byte[] buffer = new byte[packet.Length];
        ulong packetNumber = UnprotectShortHeaderInto(packet, destinationConnectionIdLength, keys, suite, largestReceivedPacketNumber, buffer, out int plaintextLength);
        byte[] plaintext = plaintextLength == buffer.Length ? buffer : buffer.AsSpan(0, plaintextLength).ToArray();
        return new QuicDecryptedShortHeaderPacket(packetNumber, plaintext);
    }

    /// <summary>Decrypts a short-header packet into a caller-supplied plaintext buffer without allocating.</summary>
    internal static ulong UnprotectShortHeaderInto(
        ReadOnlySpan<byte> packet,
        int destinationConnectionIdLength,
        QuicPacketProtectionKeys keys,
        Tls13CipherSuiteInfo suite,
        long largestReceivedPacketNumber,
        Span<byte> plaintext,
        out int plaintextLength)
    {
        ArgumentNullException.ThrowIfNull(keys);
        ArgumentNullException.ThrowIfNull(suite);
        if (destinationConnectionIdLength < 0 || destinationConnectionIdLength > 20) throw new ArgumentOutOfRangeException(nameof(destinationConnectionIdLength));
        if (packet.Length < 1) throw new QuicProtocolException("Truncated QUIC short header.");
        byte first = packet[0];
        if ((first & 0x80) != 0) throw new QuicProtocolException("Expected a QUIC short header packet.");
        if ((first & 0x40) == 0) throw new QuicProtocolException("QUIC short header fixed bit is zero.");
        int pnOffset = 1 + destinationConnectionIdLength;
        if (pnOffset + 4 + 16 > packet.Length) throw new QuicProtocolException("QUIC short header packet is too short for header protection sample.");
        Span<byte> mask = stackalloc byte[16];
        HeaderProtectionMask(suite, keys, packet.Slice(pnOffset + 4, 16), mask);
        byte firstUnmasked = (byte)(packet[0] ^ (mask[0] & 0x1f));
        if ((firstUnmasked & 0x18) != 0) throw new QuicProtocolException("Server QUIC short header reserved bits are non-zero.");
        int pnLength = (firstUnmasked & 0x03) + 1;
        if (pnOffset + pnLength + 16 > packet.Length) throw new QuicProtocolException("Truncated QUIC short header packet number or tag.");
        Span<byte> header = stackalloc byte[1 + 20 + 4];
        packet.Slice(0, pnOffset + pnLength).CopyTo(header);
        header[0] = firstUnmasked;
        ulong truncatedPacketNumber = 0;
        for (int i = 0; i < pnLength; i++)
        {
            byte pnByte = (byte)(packet[pnOffset + i] ^ mask[1 + i]);
            header[pnOffset + i] = pnByte;
            truncatedPacketNumber = (truncatedPacketNumber << 8) | pnByte;
        }
        if ((firstUnmasked & 0x04) != 0) throw new QuicProtocolException("Server 1-RTT key phase update is not supported.");
        ulong packetNumber = DecodePacketNumber(largestReceivedPacketNumber, truncatedPacketNumber, pnLength);
        ReadOnlySpan<byte> ciphertext = packet.Slice(pnOffset + pnLength, packet.Length - (pnOffset + pnLength) - 16);
        ReadOnlySpan<byte> tag = packet.Slice(packet.Length - 16, 16);
        Span<byte> nonce = stackalloc byte[12];
        BuildNonce(keys.Iv, packetNumber, nonce);
        plaintextLength = ciphertext.Length;
        if (plaintext.Length < plaintextLength) throw new ArgumentException("Plaintext buffer is too small.", nameof(plaintext));
        DecryptAeadInto(suite, keys, nonce, ciphertext, tag, header.Slice(0, pnOffset + pnLength), plaintext.Slice(0, plaintextLength));
        return packetNumber;
    }

    public static ulong DecodePacketNumber(long largestReceivedPacketNumber, ulong truncatedPacketNumber, int packetNumberLength)
    {
        if (packetNumberLength < 1 || packetNumberLength > 4) throw new ArgumentOutOfRangeException(nameof(packetNumberLength));
        long pnWindow = 1L << (8 * packetNumberLength);
        long pnMask = pnWindow - 1;
        long pnHalfWindow = pnWindow / 2;
        long expected = largestReceivedPacketNumber < 0 ? 0 : largestReceivedPacketNumber + 1;
        long candidate = (expected & ~pnMask) | (long)truncatedPacketNumber;
        long limit = (1L << 62) - pnWindow;
        if (largestReceivedPacketNumber >= 0)
        {
            if (candidate <= expected - pnHalfWindow && candidate < limit) candidate += pnWindow;
            else if (candidate > expected + pnHalfWindow && candidate >= pnWindow) candidate -= pnWindow;
        }
        return (ulong)candidate;
    }

    private static (ulong Value, int NextOffset) ReadVarInt(ReadOnlySpan<byte> data, int offset, string field)
    {
        try { return QuicVarInt.Read(data, offset); }
        catch (InvalidDataException ex) { throw new QuicProtocolException("Malformed QUIC " + field + ": " + ex.Message, ex); }
    }

    private static void BuildNonce(byte[] iv, ulong packetNumber, Span<byte> nonce)
    {
        if (iv.Length != 12 || nonce.Length < 12) throw new ArgumentException("QUIC packet nonce requires a 12-byte IV.", nameof(iv));
        iv.AsSpan(0, 12).CopyTo(nonce);
        Span<byte> pnBytes = stackalloc byte[8];
        BinaryPrimitives.WriteUInt64BigEndian(pnBytes, packetNumber);
        for (int i = 0; i < 8; i++) nonce[4 + i] ^= pnBytes[i];
    }

    private static void EncryptAead(Tls13CipherSuiteInfo suite, QuicPacketProtectionKeys keys, ReadOnlySpan<byte> nonce, ReadOnlySpan<byte> plaintext, ReadOnlySpan<byte> aad, Span<byte> ciphertext, Span<byte> tag)
    {
        if (keys.Key.Length != suite.AeadKeyLength) throw new ArgumentException("QUIC AEAD key length does not match cipher suite.", nameof(keys));
        if (!suite.IsChaCha20Poly1305)
        {
            keys.EncryptGcm(nonce, plaintext, aad, ciphertext, tag);
            return;
        }
        var chacha = new Org.BouncyCastle.Crypto.Modes.ChaCha20Poly1305();
        chacha.Init(true, new Org.BouncyCastle.Crypto.Parameters.AeadParameters(new Org.BouncyCastle.Crypto.Parameters.KeyParameter(keys.Key), 128, nonce.ToArray(), aad.ToArray()));
        byte[] input = plaintext.ToArray();
        byte[] output = new byte[chacha.GetOutputSize(input.Length)];
        int length = chacha.ProcessBytes(input, 0, input.Length, output, 0);
        length += chacha.DoFinal(output, length);
        if (length != plaintext.Length + 16) throw new CryptographicException("ChaCha20-Poly1305 produced an unexpected output length.");
        output.AsSpan(0, plaintext.Length).CopyTo(ciphertext);
        output.AsSpan(plaintext.Length, 16).CopyTo(tag);
    }

    private static byte[] DecryptAead(Tls13CipherSuiteInfo suite, QuicPacketProtectionKeys keys, ReadOnlySpan<byte> nonce, ReadOnlySpan<byte> ciphertext, ReadOnlySpan<byte> tag, ReadOnlySpan<byte> aad)
    {
        byte[] plaintext = new byte[ciphertext.Length];
        DecryptAeadInto(suite, keys, nonce, ciphertext, tag, aad, plaintext);
        return plaintext;
    }

    private static void DecryptAeadInto(Tls13CipherSuiteInfo suite, QuicPacketProtectionKeys keys, ReadOnlySpan<byte> nonce, ReadOnlySpan<byte> ciphertext, ReadOnlySpan<byte> tag, ReadOnlySpan<byte> aad, Span<byte> plaintext)
    {
        if (keys.Key.Length != suite.AeadKeyLength) throw new ArgumentException("QUIC AEAD key length does not match cipher suite.", nameof(keys));
        try
        {
            if (suite.IsChaCha20Poly1305)
            {
                var chacha = new Org.BouncyCastle.Crypto.Modes.ChaCha20Poly1305();
                chacha.Init(false, new Org.BouncyCastle.Crypto.Parameters.AeadParameters(new Org.BouncyCastle.Crypto.Parameters.KeyParameter(keys.Key), 128, nonce.ToArray(), aad.ToArray()));
                byte[] input = new byte[ciphertext.Length + tag.Length];
                ciphertext.CopyTo(input.AsSpan(0));
                tag.CopyTo(input.AsSpan(ciphertext.Length));
                byte[] output = new byte[chacha.GetOutputSize(input.Length)];
                int length = chacha.ProcessBytes(input, 0, input.Length, output, 0);
                length += chacha.DoFinal(output, length);
                if (length != ciphertext.Length) throw new QuicProtocolException("ChaCha20-Poly1305 produced an unexpected plaintext length.");
                output.AsSpan(0, length).CopyTo(plaintext);
                return;
            }
            keys.DecryptGcm(nonce, ciphertext, tag, aad, plaintext);
        }
        catch (CryptographicException ex)
        {
            throw new QuicProtocolException("QUIC packet AEAD authentication failed.", ex);
        }
        catch (Org.BouncyCastle.Crypto.CryptoException ex)
        {
            throw new QuicProtocolException("QUIC packet AEAD authentication failed.", ex);
        }
    }

    private static void HeaderProtectionMask(Tls13CipherSuiteInfo suite, QuicPacketProtectionKeys keys, ReadOnlySpan<byte> sample, Span<byte> mask)
    {
        if (suite.IsChaCha20Poly1305) { ChaCha20HeaderProtectionMask(keys.HeaderProtectionKey, sample, mask); return; }
        keys.AesEcb(sample, mask.Slice(0, 16));
    }

    private static void ChaCha20HeaderProtectionMask(byte[] key, ReadOnlySpan<byte> sample, Span<byte> mask)
    {
        if (key.Length != 32) throw new ArgumentException("ChaCha20 header protection key must be 32 bytes.", nameof(key));
        Span<uint> state = stackalloc uint[16];
        state[0] = 0x61707865u; state[1] = 0x3320646eu; state[2] = 0x79622d32u; state[3] = 0x6b206574u;
        for (int i = 0; i < 8; i++) state[4 + i] = BinaryPrimitives.ReadUInt32LittleEndian(key.AsSpan(i * 4, 4));
        state[12] = BinaryPrimitives.ReadUInt32LittleEndian(sample.Slice(0, 4));
        state[13] = BinaryPrimitives.ReadUInt32LittleEndian(sample.Slice(4, 4));
        state[14] = BinaryPrimitives.ReadUInt32LittleEndian(sample.Slice(8, 4));
        state[15] = BinaryPrimitives.ReadUInt32LittleEndian(sample.Slice(12, 4));
        Span<uint> working = stackalloc uint[16];
        state.CopyTo(working);
        for (int round = 0; round < 10; round++)
        {
            QuarterRound(working, 0, 4, 8, 12); QuarterRound(working, 1, 5, 9, 13); QuarterRound(working, 2, 6, 10, 14); QuarterRound(working, 3, 7, 11, 15);
            QuarterRound(working, 0, 5, 10, 15); QuarterRound(working, 1, 6, 11, 12); QuarterRound(working, 2, 7, 8, 13); QuarterRound(working, 3, 4, 9, 14);
        }
        for (int i = 0; i < 4; i++) BinaryPrimitives.WriteUInt32LittleEndian(mask.Slice(i * 4, 4), unchecked(working[i] + state[i]));
    }

    private static void QuarterRound(Span<uint> state, int a, int b, int c, int d)
    {
        state[a] += state[b]; state[d] = System.Numerics.BitOperations.RotateLeft(state[d] ^ state[a], 16);
        state[c] += state[d]; state[b] = System.Numerics.BitOperations.RotateLeft(state[b] ^ state[c], 12);
        state[a] += state[b]; state[d] = System.Numerics.BitOperations.RotateLeft(state[d] ^ state[a], 8);
        state[c] += state[d]; state[b] = System.Numerics.BitOperations.RotateLeft(state[b] ^ state[c], 7);
    }
}
