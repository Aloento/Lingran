using System.Buffers.Binary;
using System.Text;

namespace TsubasaSharp.QuicLook;

/// <summary>Encodes the U2-invariant TLS 1.3 ClientHello presentation into handshake CRYPTO bytes (no TLS record layer).</summary>
public static class ClientHelloBuilder
{
    public static byte[] Build(LookProfileMaterial material)
    {
        ValidateMaterial(material);
        using var body = new MemoryStream();
        WriteU16(body, 0x0303);
        body.Write(material.ClientRandom);
        body.WriteByte(0);
        WriteU16(body, checked((ushort)(U2LookSpec.CipherSuites.Length * 2)));
        foreach (ushort cipher in U2LookSpec.CipherSuites) WriteU16(body, cipher);
        body.WriteByte(1);
        body.WriteByte(0);

        using var extensions = new MemoryStream();
        foreach (ushort id in material.ExtensionOrder)
        {
            byte[] data = BuildExtensionData(material, id);
            WriteU16(extensions, id);
            WriteU16(extensions, checked((ushort)data.Length));
            extensions.Write(data);
        }
        WriteU16(body, checked((ushort)extensions.Length));
        extensions.WriteTo(body);
        byte[] bodyBytes = body.ToArray();
        if (bodyBytes.Length > 0xFFFFFF) throw new InvalidOperationException("ClientHello body exceeds 24-bit handshake length.");
        byte[] handshake = new byte[4 + bodyBytes.Length];
        handshake[0] = 1;
        handshake[1] = (byte)(bodyBytes.Length >> 16);
        handshake[2] = (byte)(bodyBytes.Length >> 8);
        handshake[3] = (byte)bodyBytes.Length;
        bodyBytes.CopyTo(handshake, 4);
        return handshake;
    }

    private static void ValidateMaterial(LookProfileMaterial material)
    {
        ArgumentNullException.ThrowIfNull(material);
        if (string.IsNullOrEmpty(material.ServerName)) throw new ArgumentException("ServerName is required.", nameof(material));
        if (material.ClientRandom.Length != 32) throw new ArgumentException("ClientRandom must be 32 bytes.", nameof(material));
        ushort[] expected = U2LookSpec.ExtensionIds.ToArray();
        ushort[] actual = material.ExtensionOrder;
        if (actual.Length != expected.Length || actual.Distinct().Count() != expected.Length || expected.Except(actual).Any())
            throw new ArgumentException("ExtensionOrder must be a permutation of the U2 12-extension set.", nameof(material));
        if (!U2LookSpec.IsAllowedEchLength(material.EchPayload.Length))
            throw new ArgumentException("ECH payload length is outside U2 support.", nameof(material));
        if (material.KeyShares.HybridShare.Length != U2LookSpec.KeyShareLengths[0] || material.KeyShares.X25519Share.Length != U2LookSpec.KeyShareLengths[1])
            throw new ArgumentException("Key share lengths differ from U2 invariants.", nameof(material));
        if (material.TransportParametersRaw.Length == 0) throw new ArgumentException("Transport parameters are required.", nameof(material));
    }

    private static byte[] BuildExtensionData(LookProfileMaterial material, ushort id) => id switch
    {
        0x0000 => BuildServerName(material.ServerName),
        0x000a => Vector16(U16Bytes(U2LookSpec.SupportedGroups)),
        0x000d => Vector16(U16Bytes(U2LookSpec.SignatureAlgorithms)),
        0x0010 => Vector16(Concat(new[] { Vector8(Encoding.ASCII.GetBytes(U2LookSpec.Alpn)) })),
        0x001b => Convert.FromHexString(U2LookSpec.CompressCertificateHex),
        0x002b => Vector8(U16Bytes(U2LookSpec.SupportedVersions)),
        0x002d => Vector8(U2LookSpec.PskModes),
        0x0033 => BuildKeyShares(material.KeyShares),
        0x0039 => material.TransportParametersRaw,
        0x44cd => Convert.FromHexString(U2LookSpec.AlpsHex),
        0xca34 => Convert.FromHexString(U2LookSpec.DecoyCa34PayloadHex),
        0xfe0d => material.EchPayload,
        _ => throw new InvalidOperationException("Unsupported extension 0x" + id.ToString("x") + "."),
    };

    private static byte[] BuildServerName(string serverName)
    {
        byte[] name = Encoding.ASCII.GetBytes(serverName);
        byte[] entry = new byte[3 + name.Length];
        entry[0] = 0;
        BinaryPrimitives.WriteUInt16BigEndian(entry.AsSpan(1, 2), checked((ushort)name.Length));
        name.CopyTo(entry, 3);
        return Vector16(entry);
    }

    private static byte[] BuildKeyShares(LookShareMaterial shares)
    {
        byte[] entries = Concat(
            U16(U2LookSpec.GroupX25519MlKem768),
            U16(checked((ushort)shares.HybridShare.Length)),
            shares.HybridShare,
            U16(U2LookSpec.GroupX25519),
            U16(checked((ushort)shares.X25519Share.Length)),
            shares.X25519Share);
        return Vector16(entries);
    }

    private static void WriteU16(Stream stream, ushort value)
    {
        stream.WriteByte((byte)(value >> 8));
        stream.WriteByte((byte)value);
    }

    private static byte[] U16(ushort value)
    {
        byte[] bytes = new byte[2];
        BinaryPrimitives.WriteUInt16BigEndian(bytes, value);
        return bytes;
    }

    private static byte[] U16Bytes(ReadOnlySpan<ushort> values)
    {
        byte[] result = new byte[values.Length * 2];
        for (int i = 0; i < values.Length; i++) BinaryPrimitives.WriteUInt16BigEndian(result.AsSpan(i * 2, 2), values[i]);
        return result;
    }

    private static byte[] Vector8(ReadOnlySpan<byte> data)
    {
        byte[] result = new byte[1 + data.Length];
        result[0] = checked((byte)data.Length);
        data.CopyTo(result.AsSpan(1));
        return result;
    }

    private static byte[] Vector16(ReadOnlySpan<byte> data)
    {
        byte[] result = new byte[2 + data.Length];
        BinaryPrimitives.WriteUInt16BigEndian(result, checked((ushort)data.Length));
        data.CopyTo(result.AsSpan(2));
        return result;
    }

    private static byte[] Concat(IEnumerable<byte[]> parts)
    {
        using var stream = new MemoryStream();
        foreach (byte[] part in parts) stream.Write(part);
        return stream.ToArray();
    }

    private static byte[] Concat(params byte[][] parts) => Concat((IEnumerable<byte[]>)parts);
}