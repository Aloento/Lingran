using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;

namespace TsubasaSharp.QuicLook.Probe;

/// <summary>Offset-aware first-flight decoder for local UDP relay captures (QUIC v1 Initial ClientHello).</summary>
public static class QuicInitialCaptureDecoder
{
    private static readonly byte[] InitialSalt = Convert.FromHexString("38762cf7f55934b34d179ae6a4c80cadccbb7f0a");
    private const double FirstFlightWindowMilliseconds = 100.0;

    public static DecodedFirstFlight DecodeFile(string path) => Decode(CaptureFile.Load(path));

    public static DecodedFirstFlight Decode(IReadOnlyList<CaptureDatagram> lines)
    {
        ArgumentNullException.ThrowIfNull(lines);
        int firstIndex = -1;
        byte[]? initialDcid = null;
        for (int i = 0; i < lines.Count; i++)
        {
            if (!IsClient(lines[i])) continue;
            byte[] packet = lines[i].ToBytes();
            if (!TryReadInitialHeader(packet, out byte[]? dcid)) continue;
            firstIndex = i;
            initialDcid = dcid;
            break;
        }
        if (firstIndex < 0 || initialDcid is null)
            throw new InvalidDataException("No client QUIC v1 Initial datagram found.");

        double firstTime = lines[firstIndex].TimeMilliseconds;
        var packets = new List<DecodedPacket>();
        var chunks = new SortedDictionary<ulong, byte[]>();
        for (int i = firstIndex; i < lines.Count; i++)
        {
            CaptureDatagram line = lines[i];
            if (!IsClient(line)) continue;
            if (line.TimeMilliseconds - firstTime > FirstFlightWindowMilliseconds) break;
            byte[] packet = line.ToBytes();
            if (!TryReadInitialHeader(packet, out byte[]? dcid) || !dcid!.AsSpan().SequenceEqual(initialDcid)) break;
            DecodedPacket decodedPacket = DecryptInitialPacket(packet, initialDcid, out List<(ulong Offset, byte[] Data)> cryptoFrames);
            packets.Add(decodedPacket);
            foreach ((ulong offset, byte[] data) in cryptoFrames)
            {
                if (chunks.TryGetValue(offset, out byte[]? existing))
                {
                    if (!existing.AsSpan().SequenceEqual(data))
                        throw new InvalidDataException("Conflicting CRYPTO chunk at offset " + offset + ".");
                }
                else
                {
                    chunks.Add(offset, data);
                }
            }
            if (packets.Count >= 8) break;
        }
        if (packets.Count == 0) throw new InvalidDataException("Initial packet could not be decoded.");

        (byte[] handshake, int cryptoBytes, int missingBytes) = ReassembleClientHello(chunks);
        DecodedClientHello hello = ParseClientHello(handshake);
        return new DecodedFirstFlight(packets[0].Length, true, packets.ToArray(), cryptoBytes, missingBytes, hello);
    }

    private static bool IsClient(CaptureDatagram line) =>
        string.Equals(line.Direction, "c2s", StringComparison.OrdinalIgnoreCase);

    private static bool TryReadInitialHeader(byte[] packet, out byte[]? dcid)
    {
        dcid = null;
        if (packet.Length < 7 || (packet[0] & 0x80) == 0) return false;
        if (BinaryPrimitives.ReadUInt32BigEndian(packet.AsSpan(1, 4)) != 1) return false;
        if (((packet[0] >> 4) & 0x03) != 0) return false;
        int dcidLength = packet[5];
        if (dcidLength == 0 || 6 + dcidLength > packet.Length) return false;
        dcid = packet.AsSpan(6, dcidLength).ToArray();
        return true;
    }

    private static DecodedPacket DecryptInitialPacket(byte[] packet, byte[] dcid, out List<(ulong Offset, byte[] Data)> cryptoFrames)
    {
        cryptoFrames = [];
        if (packet.Length < 7 || (packet[0] & 0x80) == 0) throw new InvalidDataException("Packet is not a QUIC long header.");
        if (BinaryPrimitives.ReadUInt32BigEndian(packet.AsSpan(1, 4)) != 1) throw new InvalidDataException("Packet is not QUIC v1.");
        int pos = 5;
        int dcidLength = ReadU8(packet, ref pos);
        Require(packet, pos, dcidLength);
        byte[] packetDcid = packet.AsSpan(pos, dcidLength).ToArray();
        if (!packetDcid.AsSpan().SequenceEqual(dcid)) throw new InvalidDataException("DCID changed inside first flight.");
        pos += dcidLength;
        int scidLength = ReadU8(packet, ref pos);
        Require(packet, pos, scidLength);
        pos += scidLength;
        (ulong tokenLength, int tokenNext) = QuicVarInt.Read(packet, pos);
        pos = tokenNext;
        if (tokenLength > int.MaxValue) throw new InvalidDataException("Token is too large.");
        Require(packet, pos, (int)tokenLength);
        pos += (int)tokenLength;
        (ulong payloadLength, int lengthNext) = QuicVarInt.Read(packet, pos);
        pos = lengthNext;
        if (payloadLength > int.MaxValue) throw new InvalidDataException("Payload length is too large.");
        int pnOffset = pos;
        int payloadEnd = checked(pnOffset + (int)payloadLength);
        if (payloadEnd > packet.Length || pnOffset + 4 + 16 > packet.Length)
            throw new InvalidDataException("Initial packet is truncated.");

        byte[] initialSecret = HkdfExtract(InitialSalt, packetDcid);
        byte[] clientSecret = ExpandLabel(initialSecret, "client in", [], 32);
        byte[] hpKey = ExpandLabel(clientSecret, "quic hp", [], 16);
        byte[] key = ExpandLabel(clientSecret, "quic key", [], 16);
        byte[] iv = ExpandLabel(clientSecret, "quic iv", [], 12);

        byte[] mask = new byte[16];
        using (Aes aes = Aes.Create())
        {
            aes.Key = hpKey;
            aes.Mode = CipherMode.ECB;
            aes.Padding = PaddingMode.None;
            using ICryptoTransform transform = aes.CreateEncryptor();
            transform.TransformBlock(packet, pnOffset + 4, 16, mask, 0);
        }
        byte unprotectedFirst = (byte)(packet[0] ^ (mask[0] & 0x0F));
        int pnLength = (unprotectedFirst & 0x03) + 1;
        if (pnOffset + pnLength > payloadEnd) throw new InvalidDataException("Packet number is truncated.");
        byte[] pnBytes = new byte[pnLength];
        for (int i = 0; i < pnLength; i++) pnBytes[i] = (byte)(packet[pnOffset + i] ^ mask[1 + i]);

        byte[] aad = packet.AsSpan(0, pnOffset + pnLength).ToArray();
        aad[0] = unprotectedFirst;
        pnBytes.CopyTo(aad, pnOffset);
        byte[] ciphertextAndTag = packet.AsSpan(pnOffset + pnLength, payloadEnd - pnOffset - pnLength).ToArray();
        if (ciphertextAndTag.Length < 16) throw new InvalidDataException("Initial packet has no AEAD tag.");
        byte[] nonce = iv.ToArray();
        for (int i = 0; i < pnLength; i++) nonce[nonce.Length - pnLength + i] ^= pnBytes[i];
        byte[] plaintext = new byte[ciphertextAndTag.Length - 16];
        byte[] tag = ciphertextAndTag.AsSpan(ciphertextAndTag.Length - 16, 16).ToArray();
        using (AesGcm gcm = new(key, 16))
        {
            try
            {
                gcm.Decrypt(nonce, ciphertextAndTag.AsSpan(0, ciphertextAndTag.Length - 16), tag, plaintext, aad);
            }
            catch (CryptographicException ex)
            {
                throw new InvalidDataException("Initial AEAD authentication failed.", ex);
            }
        }

        var frames = new List<string>();
        int framePos = 0;
        while (framePos < plaintext.Length)
        {
            (ulong frameType, int next) = QuicVarInt.Read(plaintext, framePos);
            framePos = next;
            switch (frameType)
            {
                case 0:
                    byte count = 1;
                    while (framePos < plaintext.Length && plaintext[framePos] == 0) { count++; framePos++; }
                    frames.Add("PADDING(" + count + ")");
                    break;
                case 1:
                    frames.Add("PING");
                    break;
                case 2:
                case 3:
                {
                    SkipVarInt(plaintext, ref framePos);
                    SkipVarInt(plaintext, ref framePos);
                    (ulong rangeCount, int rcNext) = QuicVarInt.Read(plaintext, framePos);
                    framePos = rcNext;
                    SkipVarInt(plaintext, ref framePos);
                    for (ulong i = 0; i < rangeCount; i++)
                    {
                        SkipVarInt(plaintext, ref framePos);
                        SkipVarInt(plaintext, ref framePos);
                    }
                    if (frameType == 3)
                    {
                        SkipVarInt(plaintext, ref framePos);
                        SkipVarInt(plaintext, ref framePos);
                        SkipVarInt(plaintext, ref framePos);
                    }
                    frames.Add(frameType == 2 ? "ACK" : "ACK_ECN");
                    break;
                }
                case 6:
                {
                    (ulong cryptoOffset, int oNext) = QuicVarInt.Read(plaintext, framePos);
                    framePos = oNext;
                    (ulong cryptoLength, int lNext) = QuicVarInt.Read(plaintext, framePos);
                    framePos = lNext;
                    if (cryptoLength > int.MaxValue) throw new InvalidDataException("CRYPTO frame is too large.");
                    Require(plaintext, framePos, (int)cryptoLength);
                    cryptoFrames.Add((cryptoOffset, plaintext.AsSpan(framePos, (int)cryptoLength).ToArray()));
                    framePos += (int)cryptoLength;
                    frames.Add("CRYPTO");
                    break;
                }
                default:
                    frames.Add("0x" + frameType.ToString("x"));
                    framePos = plaintext.Length;
                    break;
            }
        }
        int tokenLengthInt = checked((int)tokenLength);
        return new DecodedPacket(packet.Length, dcidLength, scidLength, tokenLengthInt, pnLength, frames.ToArray());
    }

    private static (byte[] Handshake, int CryptoBytes, int MissingBytes) ReassembleClientHello(SortedDictionary<ulong, byte[]> chunks)
    {
        using var stream = new MemoryStream();
        ulong cursor = 0;
        foreach ((ulong offset, byte[] data) in chunks)
        {
            if (offset > cursor) break;
            ulong end = offset + (ulong)data.Length;
            if (end <= cursor) continue;
            int skip = checked((int)(cursor - offset));
            stream.Write(data, skip, data.Length - skip);
            cursor = end;
        }
        byte[] buffer = stream.ToArray();
        if (buffer.Length < 4) throw new InvalidDataException("ClientHello handshake header is incomplete.");
        int bodyLength = (buffer[1] << 16) | (buffer[2] << 8) | buffer[3];
        int required = checked(4 + bodyLength);
        if (buffer.Length < required)
            throw new InvalidDataException("ClientHello is incomplete: have " + buffer.Length + " of " + required + " bytes.");
        return (buffer.AsSpan(0, required).ToArray(), buffer.Length, 0);
    }

    private static DecodedClientHello ParseClientHello(byte[] handshake)
    {
        var reader = new SpanReader(handshake);
        if (reader.ReadU8() != 1) throw new InvalidDataException("Handshake is not a ClientHello.");
        int bodyLength = reader.ReadU24();
        if (reader.Remaining != bodyLength) throw new InvalidDataException("ClientHello body length mismatch.");
        ushort legacyVersion = reader.ReadU16();
        byte[] random = reader.ReadBytes(32);
        byte[] sessionId = reader.ReadVector8();
        byte[] cipherBytes = reader.ReadVector16();
        if (cipherBytes.Length % 2 != 0) throw new InvalidDataException("Cipher suites vector has odd length.");
        ushort[] ciphers = new ushort[cipherBytes.Length / 2];
        for (int i = 0; i < ciphers.Length; i++) ciphers[i] = BinaryPrimitives.ReadUInt16BigEndian(cipherBytes.AsSpan(i * 2, 2));
        byte[] compression = reader.ReadVector8();
        byte[] extBytes = reader.ReadVector16();
        if (reader.Remaining != 0) throw new InvalidDataException("Trailing bytes after ClientHello extensions.");

        var extensions = new List<DecodedExtension>();
        var cursor = new SpanReader(extBytes);
        string? serverName = null;
        string[] alpn = [];
        ushort[] supportedVersions = [];
        ushort[] groups = [];
        ushort[] sigalgs = [];
        var keyShares = new List<DecodedKeyShare>();
        byte[] pskModes = [];
        byte[]? compressCertificate = null;
        byte[]? tpRaw = null;
        DecodedTransportParameter[] tps = [];
        byte[]? ech = null;
        byte[]? alps = null;
        byte[]? ca34 = null;
        while (cursor.Remaining > 0)
        {
            ushort id = cursor.ReadU16();
            byte[] data = cursor.ReadVector16();
            extensions.Add(new DecodedExtension(id, data));
            var ext = new SpanReader(data);
            switch (id)
            {
                case 0:
                {
                    byte[] list = ext.ReadVector16();
                    var sni = new SpanReader(list);
                    while (sni.Remaining > 0)
                    {
                        byte nameType = sni.ReadU8();
                        byte[] name = sni.ReadVector16();
                        if (nameType == 0) serverName = Encoding.ASCII.GetString(name);
                    }
                    break;
                }
                case 16:
                {
                    byte[] list = ext.ReadVector16();
                    var a = new SpanReader(list);
                    var values = new List<string>();
                    while (a.Remaining > 0) values.Add(Encoding.ASCII.GetString(a.ReadVector8()));
                    alpn = values.ToArray();
                    break;
                }
                case 43:
                {
                    byte[] list = ext.ReadVector8();
                    supportedVersions = ReadU16Vector(list);
                    break;
                }
                case 10:
                {
                    byte[] list = ext.ReadVector16();
                    groups = ReadU16Vector(list);
                    break;
                }
                case 13:
                {
                    byte[] list = ext.ReadVector16();
                    sigalgs = ReadU16Vector(list);
                    break;
                }
                case 51:
                {
                    byte[] list = ext.ReadVector16();
                    var ks = new SpanReader(list);
                    while (ks.Remaining > 0)
                    {
                        ushort group = ks.ReadU16();
                        byte[] key = ks.ReadVector16();
                        keyShares.Add(new DecodedKeyShare(group, key));
                    }
                    break;
                }
                case 45:
                    pskModes = ext.ReadVector8();
                    break;
                case 27:
                    compressCertificate = data;
                    break;
                case 57:
                    tpRaw = data;
                    tps = ParseTransportParameters(data);
                    break;
                case 0xfe0d:
                    ech = data;
                    break;
                case 0x44cd:
                    alps = data;
                    break;
                case 0xca34:
                    ca34 = data;
                    break;
            }
        }
        int totalLength = handshake.Length;
        return new DecodedClientHello(
            totalLength, legacyVersion, random, sessionId, ciphers, compression, extensions.ToArray(),
            serverName, alpn, supportedVersions, groups, sigalgs, keyShares.ToArray(), pskModes,
            compressCertificate, tpRaw, tps, ech, alps, ca34);
    }

    private static DecodedTransportParameter[] ParseTransportParameters(byte[] raw)
    {
        var list = new List<DecodedTransportParameter>();
        int pos = 0;
        while (pos < raw.Length)
        {
            (ulong id, int afterId) = QuicVarInt.Read(raw, pos);
            int idLength = afterId - pos;
            pos = afterId;
            (ulong valueLength, int lNext) = QuicVarInt.Read(raw, pos);
            pos = lNext;
            if (valueLength > int.MaxValue) throw new InvalidDataException("Transport parameter value is too large.");
            int vl = (int)valueLength;
            Require(raw, pos, vl);
            byte[] value = raw.AsSpan(pos, vl).ToArray();
            pos += vl;
            list.Add(new DecodedTransportParameter(id, value, idLength));
        }
        return list.ToArray();
    }

    private static ushort[] ReadU16Vector(byte[] bytes)
    {
        if (bytes.Length % 2 != 0) throw new InvalidDataException("U16 vector has odd length.");
        ushort[] values = new ushort[bytes.Length / 2];
        for (int i = 0; i < values.Length; i++) values[i] = BinaryPrimitives.ReadUInt16BigEndian(bytes.AsSpan(i * 2, 2));
        return values;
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

    private static void SkipVarInt(byte[] data, ref int pos) => pos = QuicVarInt.Read(data, pos).NextOffset;

    private static byte ReadU8(byte[] data, ref int pos)
    {
        Require(data, pos, 1);
        return data[pos++];
    }

    private static void Require(byte[] data, int pos, int count)
    {
        if (count < 0 || pos < 0 || pos > data.Length - count) throw new InvalidDataException("Truncated QUIC/TLS structure.");
    }

    private ref struct SpanReader
    {
        private readonly ReadOnlySpan<byte> _data;
        private int _pos;
        public SpanReader(ReadOnlySpan<byte> data) { _data = data; _pos = 0; }
        public int Remaining => _data.Length - _pos;
        public byte ReadU8() { Ensure(1); return _data[_pos++]; }
        public ushort ReadU16() { Ensure(2); ushort v = BinaryPrimitives.ReadUInt16BigEndian(_data[_pos..]); _pos += 2; return v; }
        public int ReadU24() { Ensure(3); int v = (_data[_pos] << 16) | (_data[_pos + 1] << 8) | _data[_pos + 2]; _pos += 3; return v; }
        public byte[] ReadBytes(int count) { Ensure(count); byte[] result = _data.Slice(_pos, count).ToArray(); _pos += count; return result; }
        public byte[] ReadVector8() => ReadBytes(ReadU8());
        public byte[] ReadVector16() => ReadBytes(ReadU16());
        private void Ensure(int count) { if (count < 0 || _pos > _data.Length - count) throw new InvalidDataException("Truncated TLS ClientHello structure."); }
    }
}