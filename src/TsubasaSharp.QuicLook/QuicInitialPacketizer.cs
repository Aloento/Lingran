using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;
using TsubasaSharp.QuicLook.Probe;

namespace TsubasaSharp.QuicLook;

public sealed class QuicInitialFirstFlight
{
    public byte[] DestinationConnectionId { get; }
    public IReadOnlyList<byte[]> Datagrams { get; }

    internal QuicInitialFirstFlight(byte[] destinationConnectionId, IReadOnlyList<byte[]> datagrams)
    {
        DestinationConnectionId = destinationConnectionId;
        Datagrams = datagrams;
    }
}

/// <summary>Builds RFC 9001 QUIC v1 Initial packets with fixed U2 size/PN style and randomized CRYPTO/PING framing.</summary>
public static class QuicInitialPacketizer
{
    private const int U2InitialDatagramLength = 1250;
    private const int U2DestinationConnectionIdLength = 8;
    private static readonly byte[] InitialSalt = Convert.FromHexString("38762cf7f55934b34d179ae6a4c80cadccbb7f0a");
    private static readonly byte[] VersionOne = [0, 0, 0, 1];

    public static QuicInitialFirstFlight CreateFirstFlight(
        LookProfileMaterial material,
        byte[] handshakeBytes,
        LookRandomSource? random = null,
        byte[]? destinationConnectionId = null)
    {
        ArgumentNullException.ThrowIfNull(material);
        ArgumentNullException.ThrowIfNull(handshakeBytes);
        if (handshakeBytes.Length == 0) throw new ArgumentException("Handshake bytes are required.", nameof(handshakeBytes));
        LookRandomSource rng = random ?? CryptoLookRandomSource.Instance;
        byte[] dcid;
        if (destinationConnectionId is null)
        {
            dcid = new byte[U2DestinationConnectionIdLength];
            rng.Fill(dcid);
        }
        else
        {
            if (destinationConnectionId.Length != U2DestinationConnectionIdLength)
                throw new ArgumentException("U2 look requires an 8-byte destination connection ID.", nameof(destinationConnectionId));
            dcid = destinationConnectionId.ToArray();
        }

        int[] plaintextLengths = [U2InitialDatagramLength - 16 - 2 - 1 - 16, U2InitialDatagramLength - 16 - 2 - 2 - 16];
        List<CryptoChunk> chunks = SplitCrypto(handshakeBytes, rng);
        int firstPings = 2 + rng.NextInt(3);
        int secondPings = 2 + rng.NextInt(3);
        int firstCapacity = plaintextLengths[0] - firstPings;
        int secondCapacity = plaintextLengths[1] - secondPings;
        double targetFraction = 0.35 + rng.NextInt(31) / 100.0;
        int targetBytes = (int)(handshakeBytes.Length * targetFraction);
        List<CryptoChunk>? firstChunks = null;
        List<CryptoChunk>? secondChunks = null;
        int bestScore = int.MaxValue;
        int cumulativeData = 0;
        int cumulativeFrames = 0;
        int totalFrames = CryptoFrameBytes(chunks);
        for (int split = 1; split < chunks.Count; split++)
        {
            cumulativeData += chunks[split - 1].Length;
            cumulativeFrames += CryptoFrameBytes(chunks[split - 1]);
            int remainingFrames = totalFrames - cumulativeFrames;
            if (cumulativeFrames > firstCapacity || remainingFrames > secondCapacity) continue;
            int score = Math.Abs(cumulativeData - targetBytes);
            if (score >= bestScore) continue;
            bestScore = score;
            firstChunks = chunks.Take(split).ToList();
            secondChunks = chunks.Skip(split).ToList();
        }
        if (firstChunks is null || secondChunks is null)
            throw new InvalidOperationException("ClientHello does not fit into two U2-sized Initial datagrams (handshake=" + handshakeBytes.Length + ", chunks=" + chunks.Count + ", frames=" + totalFrames + ", capacities=" + firstCapacity + "/" + secondCapacity + ").");

        byte[] plaintext1 = BuildPlaintext(handshakeBytes, firstChunks, firstPings, plaintextLengths[0], rng);
        byte[] plaintext2 = BuildPlaintext(handshakeBytes, secondChunks, secondPings, plaintextLengths[1], rng);
        byte[] packet1 = BuildInitialPacket(dcid, [], [], 0, 1, plaintext1);
        byte[] packet2 = BuildInitialPacket(dcid, [], [], 1, 2, plaintext2);
        if (packet1.Length != U2InitialDatagramLength || packet2.Length != U2InitialDatagramLength)
            throw new InvalidOperationException("Initial packet length is not exactly 1250 bytes.");
        return new QuicInitialFirstFlight(dcid, [packet1, packet2]);
    }

    /// <summary>Protects one QUIC v1 Initial packet. Exposed for RFC 9001 vector and Retry/token tests.</summary>
    public static byte[] BuildInitialPacket(
        byte[] destinationConnectionId,
        byte[] sourceConnectionId,
        ReadOnlySpan<byte> token,
        ulong packetNumber,
        int packetNumberLength,
        ReadOnlySpan<byte> plaintext)
    {
        ArgumentNullException.ThrowIfNull(destinationConnectionId);
        ArgumentNullException.ThrowIfNull(sourceConnectionId);
        if (destinationConnectionId.Length < 8 || destinationConnectionId.Length > 20)
            throw new ArgumentException("QUIC v1 client Initial DCID must be 8..20 bytes.", nameof(destinationConnectionId));
        if (sourceConnectionId.Length > 20) throw new ArgumentException("SCID exceeds 20 bytes.", nameof(sourceConnectionId));
        if (packetNumberLength < 1 || packetNumberLength > 4) throw new ArgumentOutOfRangeException(nameof(packetNumberLength));
        if (packetNumber >= (1UL << (8 * packetNumberLength)))
            throw new ArgumentOutOfRangeException(nameof(packetNumber), "Packet number does not fit requested length.");
        int payloadLength = checked(packetNumberLength + plaintext.Length + 16);
        byte[] lengthField = QuicVarInt.Encode((ulong)payloadLength);
        using var prefix = new MemoryStream();
        prefix.WriteByte((byte)(0xC0 | (packetNumberLength - 1)));
        prefix.Write(VersionOne);
        prefix.WriteByte(checked((byte)destinationConnectionId.Length));
        prefix.Write(destinationConnectionId);
        prefix.WriteByte(checked((byte)sourceConnectionId.Length));
        prefix.Write(sourceConnectionId);
        prefix.Write(QuicVarInt.Encode((ulong)token.Length));
        prefix.Write(token);
        prefix.Write(lengthField);
        byte[] prefixBytes = prefix.ToArray();
        int pnOffset = prefixBytes.Length;
        byte[] packet = new byte[checked(pnOffset + payloadLength)];
        prefixBytes.CopyTo(packet, 0);
        for (int i = 0; i < packetNumberLength; i++)
            packet[pnOffset + packetNumberLength - 1 - i] = (byte)(packetNumber >> (8 * i));
        if (pnOffset + 4 + 16 > packet.Length) throw new ArgumentException("Initial packet is too short to contain a header-protection sample.", nameof(plaintext));

        Span<byte> pnBytes = stackalloc byte[4];
        for (int i = 0; i < packetNumberLength; i++) pnBytes[i] = packet[pnOffset + i];
        byte[] aad = packet.AsSpan(0, pnOffset + packetNumberLength).ToArray();
        (byte[] key, byte[] iv, byte[] hpKey) = DeriveClientInitialKeys(destinationConnectionId);
        byte[] nonce = iv.ToArray();
        Span<byte> fullPn = stackalloc byte[8];
        BinaryPrimitives.WriteUInt64BigEndian(fullPn, packetNumber);
        for (int i = 0; i < 8; i++) nonce[4 + i] ^= fullPn[i];
        byte[] ciphertext = new byte[plaintext.Length];
        byte[] tag = new byte[16];
        using (AesGcm gcm = new(key, 16)) gcm.Encrypt(nonce, plaintext, ciphertext, tag, aad);
        ciphertext.CopyTo(packet, pnOffset + packetNumberLength);
        tag.CopyTo(packet, pnOffset + packetNumberLength + ciphertext.Length);

        byte[] mask = HeaderProtectionMask(hpKey, packet.AsSpan(pnOffset + 4, 16));
        packet[0] ^= (byte)(mask[0] & 0x0f);
        for (int i = 0; i < packetNumberLength; i++) packet[pnOffset + i] ^= mask[1 + i];
        return packet;
    }

    private static List<CryptoChunk> SplitCrypto(byte[] handshakeBytes, LookRandomSource rng)
    {
        int chunkCount = Math.Min(10 + rng.NextInt(5), handshakeBytes.Length);
        int baseChunk = Math.Max(1, handshakeBytes.Length / chunkCount);
        int maxJitter = Math.Max(1, baseChunk / 3);
        var cuts = new List<int>(chunkCount - 1);
        int previous = 0;
        for (int i = 1; i < chunkCount; i++)
        {
            int baseCut = (int)((long)handshakeBytes.Length * i / chunkCount);
            int jitter = rng.NextInt(2 * maxJitter + 1) - maxJitter;
            int minimum = previous + 1;
            int maximum = handshakeBytes.Length - (chunkCount - i);
            int cut = Math.Clamp(baseCut + jitter, minimum, maximum);
            cuts.Add(cut);
            previous = cut;
        }
        var chunks = new List<CryptoChunk>(chunkCount);
        int offset = 0;
        foreach (int cut in cuts)
        {
            chunks.Add(new CryptoChunk(offset, cut - offset));
            offset = cut;
        }
        chunks.Add(new CryptoChunk(offset, handshakeBytes.Length - offset));
        return chunks;
    }

    private static int CryptoFrameBytes(List<CryptoChunk> chunks)
    {
        int total = 0;
        foreach (CryptoChunk chunk in chunks) total = checked(total + CryptoFrameBytes(chunk));
        return total;
    }

    private static int CryptoFrameBytes(CryptoChunk chunk) =>
        1 + QuicVarInt.GetLength((ulong)chunk.Offset) + QuicVarInt.GetLength((ulong)chunk.Length) + chunk.Length;

    private static byte[] BuildPlaintext(byte[] handshakeBytes, List<CryptoChunk> chunks, int pingCount, int plaintextLength, LookRandomSource rng)
    {
        var frames = new List<byte[]>(chunks.Count + pingCount);
        foreach (CryptoChunk chunk in chunks)
        {
            byte[] offset = QuicVarInt.Encode((ulong)chunk.Offset);
            byte[] length = QuicVarInt.Encode((ulong)chunk.Length);
            byte[] frame = new byte[1 + offset.Length + length.Length + chunk.Length];
            frame[0] = 6;
            offset.CopyTo(frame, 1);
            length.CopyTo(frame, 1 + offset.Length);
            handshakeBytes.AsSpan(chunk.Offset, chunk.Length).CopyTo(frame.AsSpan(1 + offset.Length + length.Length));
            frames.Add(frame);
        }
        for (int i = 0; i < pingCount; i++) frames.Add([1]);
        rng.Shuffle(frames);
        byte[] plaintext = new byte[plaintextLength];
        int position = 0;
        foreach (byte[] frame in frames)
        {
            if (position + frame.Length > plaintext.Length) throw new InvalidOperationException("Frames exceed Initial plaintext capacity.");
            frame.CopyTo(plaintext, position);
            position += frame.Length;
        }
        return plaintext;
    }

    private static (byte[] Key, byte[] Iv, byte[] HpKey) DeriveClientInitialKeys(byte[] dcid)
    {
        byte[] initialSecret = HkdfExtract(InitialSalt, dcid);
        byte[] clientSecret = ExpandLabel(initialSecret, "client in", [], 32);
        byte[] key = ExpandLabel(clientSecret, "quic key", [], 16);
        byte[] iv = ExpandLabel(clientSecret, "quic iv", [], 12);
        byte[] hp = ExpandLabel(clientSecret, "quic hp", [], 16);
        return (key, iv, hp);
    }

    private static byte[] HeaderProtectionMask(byte[] hpKey, ReadOnlySpan<byte> sample)
    {
        byte[] sampleBytes = sample.ToArray();
        byte[] mask = new byte[16];
        using Aes aes = Aes.Create();
        aes.Key = hpKey;
        aes.Mode = CipherMode.ECB;
        aes.Padding = PaddingMode.None;
        using ICryptoTransform transform = aes.CreateEncryptor();
        transform.TransformBlock(sampleBytes, 0, 16, mask, 0);
        return mask;
    }

    private static byte[] HkdfExtract(byte[] salt, byte[] ikm)
    {
        using var hmac = new HMACSHA256(salt);
        return hmac.ComputeHash(ikm);
    }

    private static byte[] ExpandLabel(byte[] secret, string label, byte[] context, int length)
    {
        byte[] fullLabel = Encoding.ASCII.GetBytes("tls13 " + label);
        byte[] info = new byte[2 + 1 + fullLabel.Length + 1 + context.Length];
        BinaryPrimitives.WriteUInt16BigEndian(info.AsSpan(0, 2), (ushort)length);
        info[2] = (byte)fullLabel.Length;
        fullLabel.CopyTo(info, 3);
        info[3 + fullLabel.Length] = (byte)context.Length;
        context.CopyTo(info, 4 + fullLabel.Length);
        return HkdfExpand(secret, info, length);
    }

    private static byte[] HkdfExpand(byte[] prk, byte[] info, int length)
    {
        byte[] output = new byte[length];
        byte[] previous = [];
        using var hmac = new HMACSHA256(prk);
        int written = 0;
        byte counter = 1;
        while (written < length)
        {
            byte[] input = new byte[previous.Length + info.Length + 1];
            previous.CopyTo(input, 0);
            info.CopyTo(input, previous.Length);
            input[^1] = counter++;
            previous = hmac.ComputeHash(input);
            int take = Math.Min(previous.Length, length - written);
            previous.AsSpan(0, take).CopyTo(output.AsSpan(written, take));
            written += take;
        }
        return output;
    }

    private readonly record struct CryptoChunk(int Offset, int Length);
}