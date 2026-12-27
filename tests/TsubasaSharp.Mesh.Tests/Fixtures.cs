using System.Buffers.Binary;

namespace TsubasaSharp.Mesh.Tests;

internal static class Fixtures
{
    public const uint InvitationSerial = 1_700_000_000;
    public const long AtInvitation = InvitationSerial + 100;

    public static byte[] Seed(byte fill)
    {
        var seed = new byte[MeshFormat.KeySize];
        Array.Fill(seed, fill);
        return seed;
    }

    public static MeshOwnerKeyPair Owner(byte fill = 1) => MeshOwnerKeyPair.FromSeed(Seed(fill));
    public static MeshNodeIdentity Node(byte fill) => MeshNodeIdentity.FromSeed(Seed(fill));

    public static MeshAddress Addr(byte a, byte b, byte c, byte d) => new(new[] { a, b, c, d });

    public static MeshCertificate BlankCert(MeshNodeIdentity target, uint rank, uint serial, MeshRights rights, string name = "", NodeId? by = null) => new()
    {
        Rank = rank,
        Serial = serial,
        Rights = rights,
        Ed25519PublicKey = target.Ed25519PublicKey,
        X25519PublicKey = target.X25519PublicKey,
        By = by ?? NodeId.Zero,
        Name = name,
    };

    public static MeshCertificate OwnerCert(MeshOwnerKeyPair owner, MeshNodeIdentity target, uint rank = 1, uint serial = 1, MeshRights rights = MeshRights.All, string name = "") =>
        MeshCertificateCodec.SignWithOwner(BlankCert(target, rank, serial, rights, name), owner);

    public static MeshCertificate NodeCert(MeshNodeIdentity signer, MeshOwnerKeyPair owner, MeshNodeIdentity target, uint rank, uint serial, MeshRights rights, string name = "") =>
        MeshCertificateCodec.SignWithNode(BlankCert(target, rank, serial, rights, name, signer.NodeId), signer, owner.PublicKey);

    public static MeshCertificate SelfCert(MeshNodeIdentity node, MeshOwnerKeyPair owner, uint rank, uint serial, string name = "", IReadOnlyList<MeshReachedAddress>? reached = null)
    {
        var unsigned = BlankCert(node, rank, serial, MeshRights.All, name, node.NodeId) with { Reached = reached ?? [] };
        return MeshCertificateCodec.SignWithNode(unsigned, node, owner.PublicKey);
    }

    public static MeshCertificate GoneCert(MeshOwnerKeyPair owner, MeshNodeIdentity target, uint rank = 1, uint serial = 2) =>
        OwnerCert(owner, target, rank, serial, MeshRights.Gone);

    public static MeshRecord Record(MeshNodeIdentity node, MeshOwnerKeyPair owner, uint version = 1,
        IReadOnlyList<MeshRecordEndpoint>? endpoints = null,
        IReadOnlyList<MeshRecordNeighbor>? neighbors = null,
        IReadOnlyList<NodeId>? wanted = null,
        byte[]? runs = null,
        byte[]? extensions = null)
    {
        var record = new MeshRecord
        {
            Node = node.NodeId,
            Version = version,
            Endpoints = endpoints ?? [],
            Neighbors = neighbors ?? [],
            Wanted = wanted ?? [],
            Runs = runs ?? [1, 2, 3],
            Extensions = extensions ?? [],
        };
        return MeshRecordCodec.Sign(record, node, owner.PublicKey);
    }

    public static MeshShareGrant ShareGrant(MeshOwnerKeyPair owner, MeshNodeIdentity grantor, MeshNodeIdentity guest, MeshShareTarget target,
        uint serial = 1000, uint expires = 4600, IReadOnlyList<NodeId>? relays = null, byte[]? extensions = null)
    {
        var grant = new MeshShareGrant
        {
            OwnerPublicKey = owner.PublicKey,
            GrantorEd25519PublicKey = grantor.Ed25519PublicKey,
            GuestNodeId = guest.NodeId,
            Serial = serial,
            ExpiresAt = expires,
            Target = target,
            Relays = relays ?? [],
            Extensions = extensions ?? [],
        };
        return MeshShareGrantCodec.Sign(grant, grantor, owner.PublicKey);
    }

    public static MeshInvitation Invitation(MeshOwnerKeyPair owner, uint rank = 2, byte secretFill = 0x5A, MeshNodeIdentity? node = null)
    {
        var secret = new byte[MeshFormat.SecretSize];
        Array.Fill(secret, secretFill);
        var inviter = node ?? Node(10);
        return new MeshInvitation
        {
            OwnerPublicKey = owner.PublicKey,
            Secret = secret,
            Rank = rank,
            Nodes =
            [
                new MeshInvitationNode { Node = inviter.NodeId, X25519PublicKey = inviter.X25519PublicKey, Address = MeshAddress.Empty, Port = 0 },
            ],
        };
    }
}
