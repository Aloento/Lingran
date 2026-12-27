using System.Text;

namespace TsubasaSharp.Mesh;

/// <summary>A kind-2 node record from PROTOCOL.md section 10 at tag v313.05.</summary>
public sealed record MeshRecord
{
    public const byte Kind = MeshFormat.RecordKind;

    public NodeId Node { get; init; }
    public uint Version { get; init; }
    public IReadOnlyList<MeshRecordEndpoint> Endpoints { get; init; } = [];
    public IReadOnlyList<MeshRecordNeighbor> Neighbors { get; init; } = [];
    /// <summary>Nodes it wants a direct way to.</summary>
    public IReadOnlyList<NodeId> Wanted { get; init; } = [];
    /// <summary>Opaque program/version bytes; the public document does not define their inner encoding.</summary>
    public byte[] Runs { get; init; } = [];
    public byte[] Extensions { get; init; } = [];
    public byte[] Signature { get; init; } = [];
}

/// <summary>Binary codec and signature helpers for kind-2 records.</summary>
public static class MeshRecordCodec
{
    public static byte[] EncodeBodyForSigning(MeshRecord record)
    {
        ArgumentNullException.ThrowIfNull(record);
        var writer = new MeshWriter(128);
        writer.U8(MeshRecord.Kind);
        writer.WriteNodeId(record.Node);
        writer.U32(record.Version);

        var endpoints = record.Endpoints ?? [];
        MeshCodecChecks.Count(endpoints.Count);
        writer.U8((byte)endpoints.Count);
        foreach (var endpoint in endpoints)
        {
            MeshCodecChecks.NotNull(endpoint, nameof(record.Endpoints));
            MeshCodecChecks.Address(endpoint.Address);
            writer.WriteAddress(endpoint.Address.Span);
            writer.U16(endpoint.Port);
            writer.U8(endpoint.Seen);
        }

        var neighbors = record.Neighbors ?? [];
        MeshCodecChecks.Count(neighbors.Count);
        writer.U8((byte)neighbors.Count);
        foreach (var neighbor in neighbors)
        {
            MeshCodecChecks.NotNull(neighbor, nameof(record.Neighbors));
            writer.WriteNodeId(neighbor.Node);
            writer.U16(neighbor.RoundTrip);
            writer.U8(neighbor.Loss);
            writer.U8(neighbor.Rate);
            writer.U8(neighbor.Via);
        }

        var wanted = record.Wanted ?? [];
        MeshCodecChecks.Count(wanted.Count);
        writer.U8((byte)wanted.Count);
        foreach (var node in wanted) writer.WriteNodeId(node);

        writer.U8LengthBytes(record.Runs ?? []);
        writer.Bytes(record.Extensions ?? []);
        return writer.ToArray();
    }

    /// <summary>Signs a record with the node it describes and the network's owner public key.</summary>
    public static MeshRecord Sign(MeshRecord record, MeshNodeIdentity signer, ReadOnlySpan<byte> ownerPublicKey)
    {
        ArgumentNullException.ThrowIfNull(record);
        ArgumentNullException.ThrowIfNull(signer);
        if (record.Node != signer.NodeId) throw new ArgumentException("a record must be signed by the node it names", nameof(record));
        byte[] body = EncodeBodyForSigning(record);
        byte[] signature = MeshSigning.Sign(MeshSigning.RecordLabel, ownerPublicKey, body, signer.SeedSpan);
        return record with { Signature = signature };
    }

    public static bool VerifySignature(MeshRecord record, ReadOnlySpan<byte> nodeEd25519PublicKey, ReadOnlySpan<byte> ownerPublicKey)
    {
        ArgumentNullException.ThrowIfNull(record);
        if (nodeEd25519PublicKey.Length != MeshFormat.KeySize || ownerPublicKey.Length != MeshFormat.KeySize) return false;
        if (record.Node != NodeId.FromEd25519PublicKey(nodeEd25519PublicKey)) return false;
        if (record.Signature is null || record.Signature.Length != MeshFormat.SignatureSize) return false;
        byte[] body;
        try
        {
            body = EncodeBodyForSigning(record);
        }
        catch (Exception ex) when (ex is ArgumentException or EncoderFallbackException)
        {
            return false;
        }
        return MeshSigning.Verify(MeshSigning.RecordLabel, ownerPublicKey, body, record.Signature, nodeEd25519PublicKey);
    }

    public static byte[] Encode(MeshRecord record)
    {
        ArgumentNullException.ThrowIfNull(record);
        MeshCodecChecks.Signature(record.Signature);
        byte[] body = EncodeBodyForSigning(record);
        var message = new byte[body.Length + MeshFormat.SignatureSize];
        body.CopyTo(message, 0);
        record.Signature.CopyTo(message, body.Length);
        return message;
    }

    public static MeshRecord Decode(ReadOnlySpan<byte> bytes)
    {
        if (bytes.Length > MeshFormat.MaxMessageBytes) throw new MeshFormatException("message exceeds the format limit");
        if (bytes.Length < MeshFormat.SignatureSize + 1 + 8 + 4 + 1 + 1 + 1 + 1)
            throw new MeshFormatException("record is too short");

        int bodyLength = bytes.Length - MeshFormat.SignatureSize;
        var reader = new MeshReader(bytes[..bodyLength]);
        if (reader.U8() != MeshRecord.Kind) throw new MeshFormatException("not a version-1 record");
        NodeId node = reader.ReadNodeId();
        uint version = reader.U32();

        int endpointCount = reader.U8();
        var endpoints = new List<MeshRecordEndpoint>(endpointCount);
        for (int i = 0; i < endpointCount; i++)
        {
            var address = new MeshAddress(reader.ReadAddressBytes(allowEmpty: false));
            ushort port = reader.U16();
            byte seen = reader.U8();
            endpoints.Add(new MeshRecordEndpoint(address, port, seen));
        }

        int neighborCount = reader.U8();
        var neighbors = new List<MeshRecordNeighbor>(neighborCount);
        for (int i = 0; i < neighborCount; i++)
        {
            NodeId neighbor = reader.ReadNodeId();
            ushort roundTrip = reader.U16();
            byte loss = reader.U8();
            byte rate = reader.U8();
            byte via = reader.U8();
            neighbors.Add(new MeshRecordNeighbor(neighbor, roundTrip, loss, rate, via));
        }

        int wantedCount = reader.U8();
        var wanted = new List<NodeId>(wantedCount);
        for (int i = 0; i < wantedCount; i++) wanted.Add(reader.ReadNodeId());

        byte[] runs = ReadField(ref reader);
        byte[] extensions = reader.Bytes(reader.Remaining).ToArray();
        byte[] signature = bytes[bodyLength..].ToArray();

        return new MeshRecord
        {
            Node = node,
            Version = version,
            Endpoints = endpoints,
            Neighbors = neighbors,
            Wanted = wanted,
            Runs = runs,
            Extensions = extensions,
            Signature = signature,
        };
    }

    public static bool TryDecode(ReadOnlySpan<byte> bytes, out MeshRecord? record)
    {
        try
        {
            record = Decode(bytes);
            return true;
        }
        catch (MeshFormatException)
        {
            record = null;
            return false;
        }
    }

    /// <summary>first four bytes of SHA-256 of the whole signed message, big-endian.</summary>
    public static uint ComputeCheck(MeshRecord record) => MeshSigning.Check(Encode(record));

    private static byte[] ReadField(ref MeshReader reader)
    {
        int length = reader.U8();
        return reader.Bytes(length).ToArray();
    }
}
