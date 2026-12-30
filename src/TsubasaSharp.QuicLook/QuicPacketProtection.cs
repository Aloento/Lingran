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
        if (packetNumber >= (1UL << (8 * packetNumberLength))) throw new ArgumentOutOfRangeException(nameof(packetNumber));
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
        byte[] aad = packet.AsSpan(0, pnOffset + packetNumberLength).ToArray();
        byte[] nonce = BuildNonce(keys.Iv, packetNumber);
        byte[] ciphertext = new byte[plaintext.Length];
        byte[] tag = new byte[16];
        EncryptAead(suite, keys.Key, nonce, plaintext, aad, ciphertext, tag);
        ciphertext.CopyTo(packet, pnOffset + packetNumberLength);
        tag.CopyTo(packet, pnOffset + packetNumberLength + ciphertext.Length);
        byte[] mask = HeaderProtectionMask(suite, keys.HeaderProtectionKey, packet.AsSpan(pnOffset + 4, 16));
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
        ArgumentNullException.ThrowIfNull(keys);
        ArgumentNullException.ThrowIfNull(suite);
        if (destinationConnectionId.Length > 20) throw new ArgumentException("QUIC destination connection ID exceeds 20 bytes.", nameof(destinationConnectionId));
        if (packetNumberLength < 1 || packetNumberLength > 4) throw new ArgumentOutOfRangeException(nameof(packetNumberLength));
        if (packetNumber >= (1UL << (8 * packetNumberLength))) throw new ArgumentOutOfRangeException(nameof(packetNumber));
        int prefixLength = 1 + destinationConnectionId.Length;
        int payloadLength = checked(packetNumberLength + plaintext.Length + 16);
        byte[] packet = new byte[checked(prefixLength + payloadLength)];
        packet[0] = (byte)(0x40 | (keyPhase ? 0x04 : 0x00) | (packetNumberLength - 1));
        destinationConnectionId.CopyTo(packet, 1);
        int pnOffset = prefixLength;
        for (int i = 0; i < packetNumberLength; i++) packet[pnOffset + packetNumberLength - 1 - i] = (byte)(packetNumber >> (8 * i));
        if (pnOffset + 4 + 16 > packet.Length)
            throw new ArgumentException("QUIC packet is too short for header protection sample; add PADDING to plaintext.", nameof(plaintext));
        byte[] aad = packet.AsSpan(0, pnOffset + packetNumberLength).ToArray();
        byte[] nonce = BuildNonce(keys.Iv, packetNumber);
        byte[] ciphertext = new byte[plaintext.Length];
        byte[] tag = new byte[16];
        EncryptAead(suite, keys.Key, nonce, plaintext, aad, ciphertext, tag);
        ciphertext.CopyTo(packet, pnOffset + packetNumberLength);
        tag.CopyTo(packet, pnOffset + packetNumberLength + ciphertext.Length);
        byte[] mask = HeaderProtectionMask(suite, keys.HeaderProtectionKey, packet.AsSpan(pnOffset + 4, 16));
        packet[0] ^= (byte)(mask[0] & 0x1f);
        for (int i = 0; i < packetNumberLength; i++) packet[pnOffset + i] ^= mask[1 + i];
        return packet;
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
        byte[] packet = datagram.Slice(0, packetLength).ToArray();
        byte[] mask = HeaderProtectionMask(suite, keys.HeaderProtectionKey, packet.AsSpan(pnOffset + 4, 16));
        byte firstUnmasked = (byte)(packet[0] ^ (mask[0] & 0x0f));
        if ((firstUnmasked & 0x0c) != 0) throw new QuicProtocolException("Server QUIC long header reserved bits are non-zero.");
        int pnLength = (firstUnmasked & 0x03) + 1;
        if (pnOffset + pnLength + 16 > packetLength) throw new QuicProtocolException("Truncated QUIC packet number or tag.");
        byte[] header = packet.AsSpan(0, pnOffset + pnLength).ToArray();
        header[0] = firstUnmasked;
        ulong truncatedPacketNumber = 0;
        for (int i = 0; i < pnLength; i++)
        {
            byte pnByte = (byte)(packet[pnOffset + i] ^ mask[1 + i]);
            header[pnOffset + i] = pnByte;
            truncatedPacketNumber = (truncatedPacketNumber << 8) | pnByte;
        }
        ulong packetNumber = DecodePacketNumber(largestReceivedPacketNumber, truncatedPacketNumber, pnLength);
        byte[] ciphertext = packet.AsSpan(pnOffset + pnLength, packetLength - (pnOffset + pnLength) - 16).ToArray();
        byte[] tag = packet.AsSpan(packetLength - 16, 16).ToArray();
        byte[] plaintext = DecryptAead(suite, keys.Key, BuildNonce(keys.Iv, packetNumber), ciphertext, tag, header);
        return new QuicDecryptedLongHeaderPacket(packetType, version, dcid, scid, token, packetNumber, plaintext, packetLength);
    }

    public static QuicDecryptedShortHeaderPacket UnprotectShortHeader(
        ReadOnlySpan<byte> packet,
        int destinationConnectionIdLength,
        QuicPacketProtectionKeys keys,
        Tls13CipherSuiteInfo suite,
        long largestReceivedPacketNumber = -1)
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
        byte[] mask = HeaderProtectionMask(suite, keys.HeaderProtectionKey, packet.Slice(pnOffset + 4, 16));
        byte firstUnmasked = (byte)(packet[0] ^ (mask[0] & 0x1f));
        if ((firstUnmasked & 0x18) != 0) throw new QuicProtocolException("Server QUIC short header reserved bits are non-zero.");
        int pnLength = (firstUnmasked & 0x03) + 1;
        if (pnOffset + pnLength + 16 > packet.Length) throw new QuicProtocolException("Truncated QUIC short header packet number or tag.");
        byte[] header = packet.Slice(0, pnOffset + pnLength).ToArray();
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
        byte[] ciphertext = packet.Slice(pnOffset + pnLength, packet.Length - (pnOffset + pnLength) - 16).ToArray();
        byte[] tag = packet.Slice(packet.Length - 16, 16).ToArray();
        byte[] plaintext = DecryptAead(suite, keys.Key, BuildNonce(keys.Iv, packetNumber), ciphertext, tag, header);
        return new QuicDecryptedShortHeaderPacket(packetNumber, plaintext);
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

    private static byte[] BuildNonce(byte[] iv, ulong packetNumber)
    {
        if (iv.Length != 12) throw new ArgumentException("QUIC packet IV must be 12 bytes.", nameof(iv));
        byte[] nonce = iv.ToArray();
        Span<byte> pnBytes = stackalloc byte[8];
        BinaryPrimitives.WriteUInt64BigEndian(pnBytes, packetNumber);
        for (int i = 0; i < 8; i++) nonce[4 + i] ^= pnBytes[i];
        return nonce;
    }

    private static void EncryptAead(Tls13CipherSuiteInfo suite, byte[] key, byte[] nonce, ReadOnlySpan<byte> plaintext, ReadOnlySpan<byte> aad, Span<byte> ciphertext, Span<byte> tag)
    {
        if (key.Length != suite.AeadKeyLength) throw new ArgumentException("QUIC AEAD key length does not match cipher suite.", nameof(key));
        if (suite.IsChaCha20Poly1305)
        {
            var chacha = new Org.BouncyCastle.Crypto.Modes.ChaCha20Poly1305();
            chacha.Init(true, new Org.BouncyCastle.Crypto.Parameters.AeadParameters(new Org.BouncyCastle.Crypto.Parameters.KeyParameter(key), 128, nonce, aad.ToArray()));
            byte[] input = plaintext.ToArray();
            byte[] output = new byte[chacha.GetOutputSize(input.Length)];
            int length = chacha.ProcessBytes(input, 0, input.Length, output, 0);
            length += chacha.DoFinal(output, length);
            if (length != plaintext.Length + 16) throw new CryptographicException("ChaCha20-Poly1305 produced an unexpected output length.");
            output.AsSpan(0, plaintext.Length).CopyTo(ciphertext);
            output.AsSpan(plaintext.Length, 16).CopyTo(tag);
            return;
        }
        using var gcm = new AesGcm(key, 16);
        gcm.Encrypt(nonce, plaintext, ciphertext, tag, aad);
    }

    private static byte[] DecryptAead(Tls13CipherSuiteInfo suite, byte[] key, byte[] nonce, ReadOnlySpan<byte> ciphertext, ReadOnlySpan<byte> tag, ReadOnlySpan<byte> aad)
    {
        if (key.Length != suite.AeadKeyLength) throw new ArgumentException("QUIC AEAD key length does not match cipher suite.", nameof(key));
        byte[] plaintext = new byte[ciphertext.Length];
        try
        {
            if (suite.IsChaCha20Poly1305)
            {
                var chacha = new Org.BouncyCastle.Crypto.Modes.ChaCha20Poly1305();
                chacha.Init(false, new Org.BouncyCastle.Crypto.Parameters.AeadParameters(new Org.BouncyCastle.Crypto.Parameters.KeyParameter(key), 128, nonce, aad.ToArray()));
                byte[] input = new byte[ciphertext.Length + tag.Length];
                ciphertext.CopyTo(input.AsSpan(0));
                tag.CopyTo(input.AsSpan(ciphertext.Length));
                byte[] output = new byte[chacha.GetOutputSize(input.Length)];
                int length = chacha.ProcessBytes(input, 0, input.Length, output, 0);
                length += chacha.DoFinal(output, length);
                if (length != ciphertext.Length) throw new QuicProtocolException("ChaCha20-Poly1305 produced an unexpected plaintext length.");
                output.AsSpan(0, length).CopyTo(plaintext);
                return plaintext;
            }
            using var gcm = new AesGcm(key, 16);
            gcm.Decrypt(nonce, ciphertext, tag, plaintext, aad);
        }
        catch (CryptographicException ex)
        {
            throw new QuicProtocolException("QUIC packet AEAD authentication failed.", ex);
        }
        catch (Org.BouncyCastle.Crypto.CryptoException ex)
        {
            throw new QuicProtocolException("QUIC packet AEAD authentication failed.", ex);
        }
        return plaintext;
    }

    private static byte[] HeaderProtectionMask(Tls13CipherSuiteInfo suite, byte[] headerProtectionKey, ReadOnlySpan<byte> sample)
    {
        if (suite.IsChaCha20Poly1305) return ChaCha20HeaderProtectionMask(headerProtectionKey, sample);
        byte[] input = sample.ToArray();
        byte[] output = new byte[16];
        using Aes aes = Aes.Create();
        aes.Key = headerProtectionKey;
        aes.Mode = CipherMode.ECB;
        aes.Padding = PaddingMode.None;
        using ICryptoTransform transform = aes.CreateEncryptor();
        transform.TransformBlock(input, 0, 16, output, 0);
        return output;
    }

    private static byte[] ChaCha20HeaderProtectionMask(byte[] key, ReadOnlySpan<byte> sample)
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
        byte[] mask = new byte[16];
        for (int i = 0; i < 4; i++) BinaryPrimitives.WriteUInt32LittleEndian(mask.AsSpan(i * 4, 4), unchecked(working[i] + state[i]));
        return mask;
    }

    private static void QuarterRound(Span<uint> state, int a, int b, int c, int d)
    {
        state[a] += state[b]; state[d] = System.Numerics.BitOperations.RotateLeft(state[d] ^ state[a], 16);
        state[c] += state[d]; state[b] = System.Numerics.BitOperations.RotateLeft(state[b] ^ state[c], 12);
        state[a] += state[b]; state[d] = System.Numerics.BitOperations.RotateLeft(state[d] ^ state[a], 8);
        state[c] += state[d]; state[b] = System.Numerics.BitOperations.RotateLeft(state[b] ^ state[c], 7);
    }
}