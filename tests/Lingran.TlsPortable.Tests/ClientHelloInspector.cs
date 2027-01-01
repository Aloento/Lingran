using System.Buffers.Binary;

namespace Lingran.TlsPortable.Tests;

/// <summary>Minimal parser for the first plaintext ClientHello in a recorded client transport byte stream.</summary>
internal static class ClientHelloInspector
{
    public static ClientHelloInfo ParseFirstClientHello(byte[] recorded)
    {
        using var handshakeBytes = new MemoryStream();
        int position = 0;
        while (position + 5 <= recorded.Length)
        {
            byte contentType = recorded[position];
            int recordLength = BinaryPrimitives.ReadUInt16BigEndian(recorded.AsSpan(position + 3, 2));
            if (contentType != 22 || position + 5 + recordLength > recorded.Length)
                break;
            handshakeBytes.Write(recorded, position + 5, recordLength);
            position += 5 + recordLength;
        }

        byte[] data = handshakeBytes.ToArray();
        if (data.Length < 4 || data[0] != 1)
            throw new InvalidDataException("The recorded bytes do not begin with a TLS ClientHello handshake message.");
        int bodyLength = (data[1] << 16) | (data[2] << 8) | data[3];
        if (4 + bodyLength > data.Length)
            throw new InvalidDataException("The recorded ClientHello is truncated.");
        ReadOnlySpan<byte> body = data.AsSpan(4, bodyLength);

        int offset = 0;
        ushort legacyVersion = BinaryPrimitives.ReadUInt16BigEndian(body.Slice(offset, 2));
        offset += 2 + 32; // legacy_version + random

        int sessionIdLength = body[offset++];
        byte[] sessionId = body.Slice(offset, sessionIdLength).ToArray();
        offset += sessionIdLength;

        int cipherSuitesLength = BinaryPrimitives.ReadUInt16BigEndian(body.Slice(offset, 2));
        offset += 2;
        if (cipherSuitesLength % 2 != 0 || offset + cipherSuitesLength > body.Length)
            throw new InvalidDataException("The ClientHello cipher_suites vector is malformed.");
        var cipherSuites = new ushort[cipherSuitesLength / 2];
        for (int index = 0; index < cipherSuites.Length; index++)
            cipherSuites[index] = BinaryPrimitives.ReadUInt16BigEndian(body.Slice(offset + index * 2, 2));
        offset += cipherSuitesLength;

        int compressionMethodsLength = body[offset++];
        offset += compressionMethodsLength;

        var extensions = new Dictionary<ushort, byte[]>();
        if (offset + 2 <= body.Length)
        {
            int extensionsLength = BinaryPrimitives.ReadUInt16BigEndian(body.Slice(offset, 2));
            offset += 2;
            int end = offset + extensionsLength;
            if (end > body.Length)
                throw new InvalidDataException("The ClientHello extensions vector is malformed.");
            while (offset + 4 <= end)
            {
                ushort extensionType = BinaryPrimitives.ReadUInt16BigEndian(body.Slice(offset, 2));
                int extensionLength = BinaryPrimitives.ReadUInt16BigEndian(body.Slice(offset + 2, 2));
                offset += 4;
                if (offset + extensionLength > end)
                    throw new InvalidDataException("The ClientHello extension is malformed.");
                extensions[extensionType] = body.Slice(offset, extensionLength).ToArray();
                offset += extensionLength;
            }
        }

        return new ClientHelloInfo(legacyVersion, cipherSuites, sessionId, extensions);
    }

    /// <summary>Appends an empty extension to the first ClientHello record and updates record/handshake/extension lengths.</summary>
    public static byte[] AddEmptyExtensionToFirstClientHello(byte[] recorded, ushort extensionType)
        => AddExtensionToFirstClientHello(recorded, extensionType, Array.Empty<byte>());

    /// <summary>Appends an extension with the given payload to the first ClientHello record and updates lengths.</summary>
    public static byte[] AddExtensionToFirstClientHello(byte[] recorded, ushort extensionType, byte[] payload)
    {
        if (recorded.Length < 9 || recorded[0] != 22 || recorded[5] != 1)
            throw new InvalidDataException("The recorded bytes do not begin with a TLS ClientHello record.");
        int recordLength = BinaryPrimitives.ReadUInt16BigEndian(recorded.AsSpan(3, 2));
        if (recorded.Length < 5 + recordLength)
            throw new InvalidDataException("The recorded ClientHello record is truncated.");
        byte[] record = recorded.AsSpan(0, 5 + recordLength).ToArray();
        int bodyLength = (record[6] << 16) | (record[7] << 8) | record[8];
        if (bodyLength != recordLength - 4)
            throw new InvalidDataException("The first record must contain exactly one ClientHello handshake message.");

        int offset = 5 + 4;
        offset += 2 + 32; // legacy_version + random
        int sessionIdLength = record[offset++];
        offset += sessionIdLength;
        int cipherSuitesLength = BinaryPrimitives.ReadUInt16BigEndian(record.AsSpan(offset, 2));
        offset += 2 + cipherSuitesLength;
        int compressionMethodsLength = record[offset++];
        offset += compressionMethodsLength;
        int extensionsLengthOffset = offset;
        int extensionsLength = BinaryPrimitives.ReadUInt16BigEndian(record.AsSpan(offset, 2));
        offset += 2;
        int extensionsEnd = offset + extensionsLength;
        if (extensionsEnd != record.Length)
            throw new InvalidDataException("The ClientHello extensions are not the last field of the first record.");

        int addition = 4 + payload.Length;
        var mutated = new byte[record.Length + addition];
        record.AsSpan(0, extensionsEnd).CopyTo(mutated);
        BinaryPrimitives.WriteUInt16BigEndian(mutated.AsSpan(extensionsLengthOffset, 2), (ushort)(extensionsLength + addition));
        BinaryPrimitives.WriteUInt16BigEndian(mutated.AsSpan(extensionsEnd, 2), extensionType);
        BinaryPrimitives.WriteUInt16BigEndian(mutated.AsSpan(extensionsEnd + 2, 2), (ushort)payload.Length);
        payload.CopyTo(mutated, extensionsEnd + 4);
        BinaryPrimitives.WriteUInt16BigEndian(mutated.AsSpan(3, 2), (ushort)(recordLength + addition));
        int newBodyLength = bodyLength + addition;
        mutated[6] = (byte)(newBodyLength >> 16);
        mutated[7] = (byte)(newBodyLength >> 8);
        mutated[8] = (byte)newBodyLength;
        return mutated;
    }
}

internal sealed record ClientHelloInfo(
    ushort LegacyVersion,
    ushort[] CipherSuites,
    byte[] SessionId,
    IReadOnlyDictionary<ushort, byte[]> Extensions)
{
    public ushort[] SupportedVersions()
    {
        byte[] extension = Extensions[43];
        int length = extension[0];
        var versions = new ushort[length / 2];
        for (int index = 0; index < versions.Length; index++)
            versions[index] = BinaryPrimitives.ReadUInt16BigEndian(extension.AsSpan(1 + index * 2, 2));
        return versions;
    }

    public byte[][] AlpnProtocols()
    {
        byte[] extension = Extensions[16];
        int offset = 2;
        var protocols = new List<byte[]>();
        while (offset < extension.Length)
        {
            int length = extension[offset++];
            protocols.Add(extension.AsSpan(offset, length).ToArray());
            offset += length;
        }
        return protocols.ToArray();
    }

    public (byte NameType, byte[] Name)[] ServerNames()
    {
        byte[] extension = Extensions[0];
        int offset = 2;
        var names = new List<(byte, byte[])>();
        while (offset + 3 <= extension.Length)
        {
            byte nameType = extension[offset];
            int length = BinaryPrimitives.ReadUInt16BigEndian(extension.AsSpan(offset + 1, 2));
            offset += 3;
            names.Add((nameType, extension.AsSpan(offset, length).ToArray()));
            offset += length;
        }
        return names.ToArray();
    }
}
