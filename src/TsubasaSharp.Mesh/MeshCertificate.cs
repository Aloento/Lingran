using System.Text;

namespace TsubasaSharp.Mesh;

/// <summary>
/// A kind-1 mesh certificate as laid out in PROTOCOL.md section 10 at tag v313.05.
/// The node it belongs to is derived from <see cref="Ed25519PublicKey"/>; <see cref="By"/>
/// is the signer's node ID or <see cref="NodeId.Zero"/> when the network owner signed it.
/// </summary>
public sealed record MeshCertificate
{
    public const byte Kind = MeshFormat.CertificateKind;

    public uint Rank { get; init; }
    public uint Serial { get; init; }
    public MeshRights Rights { get; init; }
    public byte[] Ed25519PublicKey { get; init; } = [];
    public byte[] X25519PublicKey { get; init; } = [];
    public NodeId By { get; init; }
    public string Name { get; init; } = string.Empty;
    public IReadOnlyList<MeshBehindNetwork> Behind { get; init; } = [];
    public IReadOnlyList<MeshReachedAddress> Reached { get; init; } = [];
    public IReadOnlyList<MeshAllowedAccess> Allow { get; init; } = [];
    /// <summary>Bytes after the defined v1 fields that are covered by the signature and passed on verbatim.</summary>
    public byte[] Extensions { get; init; } = [];
    /// <summary>The trailing 64-byte Ed25519 signature; empty until the certificate is signed.</summary>
    public byte[] Signature { get; init; } = [];

    /// <summary>The node ID derived from <see cref="Ed25519PublicKey"/>.</summary>
    public NodeId Node => NodeId.FromEd25519PublicKey(Ed25519PublicKey);
    public bool IsInvitation => (Rights & MeshRights.Invitation) != 0;
    public bool IsGone => (Rights & MeshRights.Gone) != 0;
}

/// <summary>Binary codec and signature helpers for kind-1 certificates.</summary>
public static class MeshCertificateCodec
{
    /// <summary>
    /// The canonical bytes covered by the signature (everything before the trailing
    /// signature, including unknown trailing extension bytes).
    /// </summary>
    public static byte[] EncodeBodyForSigning(MeshCertificate certificate)
    {
        ArgumentNullException.ThrowIfNull(certificate);
        var writer = new MeshWriter(256);
        writer.U8(MeshCertificate.Kind);
        writer.U32(certificate.Rank);
        writer.U32(certificate.Serial);
        writer.U16((ushort)certificate.Rights);
        MeshCodecChecks.Key(certificate.Ed25519PublicKey, nameof(certificate.Ed25519PublicKey));
        MeshCodecChecks.Key(certificate.X25519PublicKey, nameof(certificate.X25519PublicKey));
        writer.Bytes(certificate.Ed25519PublicKey);
        writer.Bytes(certificate.X25519PublicKey);
        writer.WriteNodeId(certificate.By);
        writer.U8LengthBytes(MeshCodecChecks.Text(certificate.Name, nameof(certificate.Name)));

        var behind = certificate.Behind ?? [];
        MeshCodecChecks.Count(behind.Count);
        writer.U8((byte)behind.Count);
        foreach (var entry in behind)
        {
            MeshCodecChecks.NotNull(entry, nameof(certificate.Behind));
            MeshCodecChecks.Address(entry.Address);
            writer.WriteAddress(entry.Address.Span);
            writer.U8(entry.Bits);
        }

        var reached = certificate.Reached ?? [];
        MeshCodecChecks.Count(reached.Count);
        writer.U8((byte)reached.Count);
        foreach (var entry in reached)
        {
            MeshCodecChecks.NotNull(entry, nameof(certificate.Reached));
            MeshCodecChecks.Address(entry.Address);
            writer.WriteAddress(entry.Address.Span);
            writer.U16(entry.Port);
        }

        var allow = certificate.Allow ?? [];
        MeshCodecChecks.Count(allow.Count);
        writer.U8((byte)allow.Count);
        foreach (var entry in allow)
        {
            MeshCodecChecks.NotNull(entry, nameof(certificate.Allow));
            writer.WriteNodeId(entry.Node);
            writer.U8LengthBytes(MeshCodecChecks.Text(entry.What, nameof(entry.What)));
        }

        writer.Bytes(certificate.Extensions ?? []);
        return writer.ToArray();
    }

    /// <summary>Signs a certificate with the network owner's Ed25519 key.</summary>
    public static MeshCertificate SignWithOwner(MeshCertificate certificate, MeshOwnerKeyPair owner)
    {
        ArgumentNullException.ThrowIfNull(certificate);
        ArgumentNullException.ThrowIfNull(owner);
        if (!certificate.By.IsZero) throw new ArgumentException("an owner-signed certificate must have By = 0", nameof(certificate));
        byte[] body = EncodeBodyForSigning(certificate);
        byte[] signature = MeshSigning.Sign(MeshSigning.CertificateLabel, owner.PublicKeySpan, body, owner.SeedSpan);
        return certificate with { Signature = signature };
    }

    /// <summary>Signs a certificate with a node key (including an invitation's derived key).</summary>
    public static MeshCertificate SignWithNode(MeshCertificate certificate, MeshNodeIdentity signer, ReadOnlySpan<byte> ownerPublicKey)
    {
        ArgumentNullException.ThrowIfNull(certificate);
        ArgumentNullException.ThrowIfNull(signer);
        if (certificate.By.IsZero) throw new ArgumentException("a node-signed certificate must name its signer in By", nameof(certificate));
        if (certificate.By != signer.NodeId) throw new ArgumentException("certificate.By must equal the signing node's ID", nameof(certificate));
        byte[] body = EncodeBodyForSigning(certificate);
        byte[] signature = MeshSigning.Sign(MeshSigning.CertificateLabel, ownerPublicKey, body, signer.SeedSpan);
        return certificate with { Signature = signature };
    }

    public static bool VerifyOwnerSignature(MeshCertificate certificate, ReadOnlySpan<byte> ownerPublicKey)
    {
        ArgumentNullException.ThrowIfNull(certificate);
        if (ownerPublicKey.Length != MeshFormat.KeySize || !certificate.By.IsZero) return false;
        return VerifyOverBody(certificate, ownerPublicKey, ownerPublicKey);
    }

    public static bool VerifyNodeSignature(MeshCertificate certificate, ReadOnlySpan<byte> signerEd25519PublicKey, ReadOnlySpan<byte> ownerPublicKey)
    {
        ArgumentNullException.ThrowIfNull(certificate);
        if (signerEd25519PublicKey.Length != MeshFormat.KeySize || ownerPublicKey.Length != MeshFormat.KeySize || certificate.By.IsZero) return false;
        if (certificate.By != NodeId.FromEd25519PublicKey(signerEd25519PublicKey)) return false;
        return VerifyOverBody(certificate, signerEd25519PublicKey, ownerPublicKey);
    }

    /// <summary>Verifies the signature over label || owner public key || body; does not check that By matches the key.</summary>
    public static bool VerifyOverBodyWithKey(MeshCertificate certificate, ReadOnlySpan<byte> signerEd25519PublicKey, ReadOnlySpan<byte> ownerPublicKey)
    {
        ArgumentNullException.ThrowIfNull(certificate);
        return VerifyOverBody(certificate, signerEd25519PublicKey, ownerPublicKey);
    }

    private static bool VerifyOverBody(MeshCertificate certificate, ReadOnlySpan<byte> signerEd25519PublicKey, ReadOnlySpan<byte> ownerPublicKey)
    {
        if (certificate.Signature is null || certificate.Signature.Length != MeshFormat.SignatureSize) return false;
        byte[] body;
        try
        {
            body = EncodeBodyForSigning(certificate);
        }
        catch (Exception ex) when (ex is ArgumentException or EncoderFallbackException)
        {
            return false;
        }
        return MeshSigning.Verify(MeshSigning.CertificateLabel, ownerPublicKey, body, certificate.Signature, signerEd25519PublicKey);
    }

    /// <summary>Serializes a signed certificate: body || signature.</summary>
    public static byte[] Encode(MeshCertificate certificate)
    {
        ArgumentNullException.ThrowIfNull(certificate);
        MeshCodecChecks.Signature(certificate.Signature);
        byte[] body = EncodeBodyForSigning(certificate);
        var message = new byte[body.Length + MeshFormat.SignatureSize];
        body.CopyTo(message, 0);
        certificate.Signature.CopyTo(message, body.Length);
        return message;
    }

    /// <summary>Parses a certificate without checking its signature.</summary>
    public static MeshCertificate Decode(ReadOnlySpan<byte> bytes)
    {
        if (bytes.Length > MeshFormat.MaxMessageBytes) throw new MeshFormatException("message exceeds the format limit");
        if (bytes.Length < MeshFormat.SignatureSize + 1 + 4 + 4 + 2 + 32 + 32 + 8 + 1 + 1 + 1 + 1)
            throw new MeshFormatException("certificate is too short");

        int bodyLength = bytes.Length - MeshFormat.SignatureSize;
        var reader = new MeshReader(bytes[..bodyLength]);
        if (reader.U8() != MeshCertificate.Kind) throw new MeshFormatException("not a version-1 certificate");

        uint rank = reader.U32();
        uint serial = reader.U32();
        ushort rights = reader.U16();
        byte[] ed = reader.Bytes(MeshFormat.KeySize).ToArray();
        byte[] x = reader.Bytes(MeshFormat.KeySize).ToArray();
        NodeId by = reader.ReadNodeId();
        string name = ReadFieldText(ref reader);

        int behindCount = reader.U8();
        var behind = new List<MeshBehindNetwork>(behindCount);
        for (int i = 0; i < behindCount; i++)
        {
            var address = new MeshAddress(reader.ReadAddressBytes(allowEmpty: false));
            byte bits = reader.U8();
            behind.Add(new MeshBehindNetwork(address, bits));
        }

        int reachedCount = reader.U8();
        var reached = new List<MeshReachedAddress>(reachedCount);
        for (int i = 0; i < reachedCount; i++)
        {
            var address = new MeshAddress(reader.ReadAddressBytes(allowEmpty: false));
            ushort port = reader.U16();
            reached.Add(new MeshReachedAddress(address, port));
        }

        int allowCount = reader.U8();
        var allow = new List<MeshAllowedAccess>(allowCount);
        for (int i = 0; i < allowCount; i++)
        {
            NodeId node = reader.ReadNodeId();
            string what = ReadFieldText(ref reader);
            allow.Add(new MeshAllowedAccess(node, what));
        }

        byte[] extensions = reader.Bytes(reader.Remaining).ToArray();
        byte[] signature = bytes[bodyLength..].ToArray();

        return new MeshCertificate
        {
            Rank = rank,
            Serial = serial,
            Rights = (MeshRights)rights,
            Ed25519PublicKey = ed,
            X25519PublicKey = x,
            By = by,
            Name = name,
            Behind = behind,
            Reached = reached,
            Allow = allow,
            Extensions = extensions,
            Signature = signature,
        };
    }

    public static bool TryDecode(ReadOnlySpan<byte> bytes, out MeshCertificate? certificate)
    {
        try
        {
            certificate = Decode(bytes);
            return true;
        }
        catch (MeshFormatException)
        {
            certificate = null;
            return false;
        }
    }

    /// <summary>first four bytes of SHA-256 of the whole signed message, big-endian.</summary>
    public static uint ComputeCheck(MeshCertificate certificate) => MeshSigning.Check(Encode(certificate));

    private static string ReadFieldText(ref MeshReader reader)
    {
        int length = reader.U8();
        return MeshText.Decode(reader.Bytes(length));
    }
}
