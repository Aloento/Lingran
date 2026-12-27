using System.Security.Cryptography;

namespace TsubasaSharp.Mesh;

/// <summary>One reachable node entry of an invitation line.</summary>
public sealed record MeshInvitationNode
{
    public NodeId Node { get; init; }
    public byte[] X25519PublicKey { get; init; } = [];
    public MeshAddress Address { get; init; } = MeshAddress.Empty;
    public ushort Port { get; init; }

    /// <summary>An empty address with port 0 is the node that signed the invitation.</summary>
    public bool IsSignerEntry => Address.Length == 0 && Port == 0;
}

/// <summary>
/// A mesh invitation: owner public key, one-machine secret, the rank of the invitation
/// certificate and a few reachable nodes.
/// TODO(v1): the legacy invitation text-line encoding was removed in Phase 0. Certificate
/// signing/verification and the bearer invitation envelope must be redesigned for TS1
/// before this model is built again.
/// </summary>
public sealed record MeshInvitation
{
    public byte[] OwnerPublicKey { get; init; } = [];
    public byte[] Secret { get; init; } = [];
    public uint Rank { get; init; }
    public IReadOnlyList<MeshInvitationNode> Nodes { get; init; } = [];

    /// <summary>
    /// SHA-256("tsubasa invitation 1|" || secret): the seed of the invitation's own
    /// virtual node identity. The invitee makes its own, unrelated node keys; its join
    /// certificate (signed with the invitation identity) names those keys and By = invitation ID.
    /// </summary>
    public static byte[] DeriveInvitationSeed(ReadOnlySpan<byte> secret)
    {
        if (secret.Length != MeshFormat.SecretSize) throw new ArgumentException("an invitation secret is 16 bytes", nameof(secret));
        Span<byte> input = stackalloc byte[MeshFormat.InvitationSeedLabel.Length + MeshFormat.SecretSize];
        MeshFormat.InvitationSeedLabel.CopyTo(input);
        secret.CopyTo(input[MeshFormat.InvitationSeedLabel.Length..]);
        return SHA256.HashData(input);
    }

    public static MeshNodeIdentity DeriveNodeIdentity(ReadOnlySpan<byte> secret)
    {
        byte[] seed = DeriveInvitationSeed(secret);
        try
        {
            return MeshNodeIdentity.FromSeed(seed);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(seed);
        }
    }

    /// <summary>
    /// The invitation's own virtual node identity, derived from its secret: its Ed25519
    /// key is what a bit-14 certificate names and what signs the invitee's join certificate.
    /// </summary>
    public MeshNodeIdentity DeriveInvitationIdentity() => DeriveNodeIdentity(RequireSecret());

    /// <summary>The node ID that a bit-14 certificate for this invitation must carry.</summary>
    public NodeId InvitationId => InvitationIdOf(Secret);

    public static NodeId InvitationIdOf(ReadOnlySpan<byte> secret)
    {
        using var identity = DeriveNodeIdentity(secret);
        return identity.NodeId;
    }

    /// <summary>Signs the bit-14 invitation certificate with the inviting node's key.</summary>
    public MeshCertificate CreateInvitationCertificate(MeshNodeIdentity inviter, MeshRights gives, uint serial, string name = "")
    {
        ArgumentNullException.ThrowIfNull(inviter);
        using var invitationIdentity = DeriveInvitationIdentity();
        var unsigned = new MeshCertificate
        {
            Rank = Rank,
            Serial = serial,
            Rights = (gives & MeshRightsExtensions.OrdinaryMask) | MeshRights.Invitation,
            Ed25519PublicKey = invitationIdentity.Ed25519PublicKey,
            X25519PublicKey = invitationIdentity.X25519PublicKey,
            By = inviter.NodeId,
            Name = name,
        };
        return MeshCertificateCodec.SignWithNode(unsigned, inviter, RequireOwnerKey());
    }

    /// <summary>Signs the bit-14 invitation certificate directly with the owner key (By = 0).</summary>
    public MeshCertificate CreateOwnerInvitationCertificate(MeshOwnerKeyPair owner, MeshRights gives, uint serial, string name = "")
    {
        ArgumentNullException.ThrowIfNull(owner);
        using var invitationIdentity = DeriveInvitationIdentity();
        var unsigned = new MeshCertificate
        {
            Rank = Rank,
            Serial = serial,
            Rights = (gives & MeshRightsExtensions.OrdinaryMask) | MeshRights.Invitation,
            Ed25519PublicKey = invitationIdentity.Ed25519PublicKey,
            X25519PublicKey = invitationIdentity.X25519PublicKey,
            By = NodeId.Zero,
            Name = name,
        };
        if (!CryptographicOperations.FixedTimeEquals(owner.PublicKeySpan, OwnerPublicKey))
            throw new ArgumentException("the owner key does not match the invitation's owner public key", nameof(owner));
        return MeshCertificateCodec.SignWithOwner(unsigned, owner);
    }

    /// <summary>
    /// The invitee signs a certificate of itself with the invitation-derived key, at a
    /// rank above the invitation's. The invitation's rights, not this certificate's
    /// rights field, decide what the certificate counts for.
    /// </summary>
    public MeshCertificate CreateJoinCertificate(
        MeshNodeIdentity invitee,
        string name,
        uint serial,
        IReadOnlyList<MeshBehindNetwork>? behind = null,
        IReadOnlyList<MeshReachedAddress>? reached = null,
        IReadOnlyList<MeshAllowedAccess>? allow = null)
    {
        ArgumentNullException.ThrowIfNull(invitee);
        if (Rank == uint.MaxValue) throw new InvalidOperationException("an invitation at rank uint.MaxValue cannot have a higher join rank");
        using var invitationIdentity = DeriveInvitationIdentity();
        var unsigned = new MeshCertificate
        {
            Rank = Rank + 1,
            Serial = serial,
            Rights = MeshRights.None,
            Ed25519PublicKey = invitee.Ed25519PublicKey,
            X25519PublicKey = invitee.X25519PublicKey,
            By = invitationIdentity.NodeId,
            Name = name,
            Behind = behind ?? [],
            Reached = reached ?? [],
            Allow = allow ?? [],
        };
        return MeshCertificateCodec.SignWithNode(unsigned, invitationIdentity, RequireOwnerKey());
    }

    private byte[] RequireSecret()
    {
        if (Secret is null || Secret.Length != MeshFormat.SecretSize) throw new InvalidOperationException("invitation secret must be 16 bytes");
        return Secret;
    }

    private byte[] RequireOwnerKey()
    {
        if (OwnerPublicKey is null || OwnerPublicKey.Length != MeshFormat.KeySize) throw new InvalidOperationException("invitation owner public key must be 32 bytes");
        return OwnerPublicKey;
    }

    public override string ToString() => $"MeshInvitation(rank={Rank}, nodes={Nodes.Count})";
}
