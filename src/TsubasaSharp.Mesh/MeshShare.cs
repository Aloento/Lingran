using System.Security.Cryptography;

namespace TsubasaSharp.Mesh;

/// <summary>What a share grant makes available through its grantor.</summary>
public enum MeshShareTargetKind : byte
{
    Port = 1,
    AddressPort = 2,
    Exit = 3,
}

public enum MeshShareTransport : byte
{
    None = 0,
    Tcp = 1,
    Udp = 2,
}

/// <summary>One share target: a port of the grantor, an address behind it, or its whole line.</summary>
public sealed record MeshShareTarget
{
    public MeshShareTargetKind Kind { get; init; }
    public MeshShareTransport Transport { get; init; }
    public MeshAddress Address { get; init; } = MeshAddress.Empty;
    public ushort Port { get; init; }

    public static MeshShareTarget ForPort(ushort port, MeshShareTransport transport = MeshShareTransport.Tcp) =>
        new() { Kind = MeshShareTargetKind.Port, Transport = transport, Port = port };

    public static MeshShareTarget ForAddress(MeshAddress address, ushort port, MeshShareTransport transport = MeshShareTransport.Tcp) =>
        new() { Kind = MeshShareTargetKind.AddressPort, Transport = transport, Address = address, Port = port };

    public static MeshShareTarget ForExit() =>
        new() { Kind = MeshShareTargetKind.Exit, Transport = MeshShareTransport.None };

    internal void Validate(bool formatException = false)
    {
        void Fail(string message)
        {
            if (formatException) throw new MeshFormatException(message);
            throw new ArgumentException(message);
        }
        bool transportOk = Transport is MeshShareTransport.Tcp or MeshShareTransport.Udp;
        if (Address is null) Fail("share target address is null");
        switch (Kind)
        {
            case MeshShareTargetKind.Port:
                if (!transportOk) Fail("a port target needs TCP or UDP transport");
                if (Address!.Length != 0) Fail("a port target has no address");
                if (Port == 0) Fail("a port target needs a non-zero port");
                break;
            case MeshShareTargetKind.AddressPort:
                if (!transportOk) Fail("an address target needs TCP or UDP transport");
                if (Address!.Length != MeshFormat.AddressV4Size && Address.Length != MeshFormat.AddressV6Size) Fail("an address target needs a 4- or 16-byte address");
                if (Port == 0) Fail("an address target needs a non-zero port");
                break;
            case MeshShareTargetKind.Exit:
                if (Transport != MeshShareTransport.None) Fail("an exit target has no transport");
                if (Address!.Length != 0) Fail("an exit target has no address");
                if (Port != 0) Fail("an exit target has no port");
                break;
            default:
                Fail("unknown share target kind");
                break;
        }
    }

    public override string ToString() => Kind switch
    {
        MeshShareTargetKind.Port => $"port:{Transport.ToString().ToLowerInvariant()}:{Port}",
        MeshShareTargetKind.AddressPort => $"{Address}:{Transport.ToString().ToLowerInvariant()}:{Port}",
        MeshShareTargetKind.Exit => "exit",
        _ => "invalid-target",
    };
}

/// <summary>
/// A signed share grant with its owner, grantor and guest identities, validity window, target,
/// relay hint and signature. The public docs describe the feature semantics but no wire format.
/// TODO(v1): the legacy grant/revocation codecs and bearer-line encodings were removed in Phase 0;
/// grant IDs, signing/verification and bearer delivery must be redesigned for TS1 before this model is built.
/// </summary>
public sealed record MeshShareGrant
{
    public const byte Kind = MeshFormat.ShareGrantVersion;

    public byte[] OwnerPublicKey { get; init; } = [];
    public byte[] GrantorEd25519PublicKey { get; init; } = [];
    public NodeId GuestNodeId { get; init; }
    public uint Serial { get; init; }
    public uint ExpiresAt { get; init; }
    public MeshShareTarget Target { get; init; } = new();
    /// <summary>Up to two nodes that hand on what is between grantor and guest.</summary>
    public IReadOnlyList<NodeId> Relays { get; init; } = [];
    public byte[] Extensions { get; init; } = [];
    public byte[] Signature { get; init; } = [];

    public NodeId GrantorNodeId => GrantorEd25519PublicKey is { Length: MeshFormat.KeySize }
        ? NodeId.FromEd25519PublicKey(GrantorEd25519PublicKey)
        : NodeId.Zero;

    public override string ToString() => $"MeshShareGrant(guest={GuestNodeId}, grantor={GrantorNodeId}, serial={Serial}, target={Target})";
}

/// <summary>Guest key derivation and the signed-revocation and bearer-line helpers for share grants.</summary>
public static class MeshShareKeys
{
    /// <summary>SHA-256("tsubasa share 1|" || secret): the seed of a share guest identity (TsubasaSharp-defined).</summary>
    public static byte[] DeriveGuestSeed(ReadOnlySpan<byte> secret)
    {
        if (secret.Length != MeshFormat.SecretSize) throw new ArgumentException("a share secret is 16 bytes", nameof(secret));
        Span<byte> input = stackalloc byte[MeshFormat.ShareSeedLabel.Length + MeshFormat.SecretSize];
        MeshFormat.ShareSeedLabel.CopyTo(input);
        secret.CopyTo(input[MeshFormat.ShareSeedLabel.Length..]);
        return SHA256.HashData(input);
    }

    public static MeshNodeIdentity DeriveGuestIdentity(ReadOnlySpan<byte> secret)
    {
        byte[] seed = DeriveGuestSeed(secret);
        try
        {
            return MeshNodeIdentity.FromSeed(seed);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(seed);
        }
    }
}

/// <summary>A signed withdrawal of one share grant by its grantor (TsubasaSharp-defined v1).</summary>
public sealed record MeshShareRevocation
{
    public const byte Kind = 1;
    public byte[] OwnerPublicKey { get; init; } = [];
    public byte[] GrantorEd25519PublicKey { get; init; } = [];
    public byte[] GrantId { get; init; } = [];
    public uint Serial { get; init; }
    public byte[] Signature { get; init; } = [];

    public NodeId GrantorNodeId => GrantorEd25519PublicKey is { Length: MeshFormat.KeySize }
        ? NodeId.FromEd25519PublicKey(GrantorEd25519PublicKey)
        : NodeId.Zero;

    public string GrantIdHex => Convert.ToHexString(GrantId ?? []).ToLowerInvariant();
}

public enum MeshShareGrantState
{
    Unknown,
    Active,
    Pending,
    Expired,
    Consumed,
    Revoked,
}

public enum MeshShareFailure
{
    None,
    UnknownGrant,
    NotForGuest,
    NotYetValid,
    Expired,
    AlreadyUsed,
    Revoked,
}

/// <summary>What a guest is told: only its own usable grants, each with signer and at most two relays.</summary>
public sealed record MeshShareAvailableGrant(string GrantId, MeshShareGrant Grant, NodeId SignedBy, MeshShareTarget Target, IReadOnlyList<NodeId> Relays);

public sealed record MeshShareRedemption
{
    public bool Success { get; init; }
    public MeshShareFailure Failure { get; init; }
    public string GrantId { get; init; } = string.Empty;
    public NodeId GuestNodeId { get; init; }
    public MeshShareTarget? Target { get; init; }
    public IReadOnlyList<NodeId> Relays { get; init; } = [];
    public NodeId SignedBy { get; init; }
    public MeshShareGrant? Grant { get; init; }
}

/// <summary>
/// In-memory share-grant book: signature/owner checking, one-use redemption, expiry
/// (Serial .. ExpiresAt), signed revocation and per-guest disclosure. Thread-safe.
/// Revocation takes effect for descriptions and future redemptions immediately; open
/// data-plane connections are outside this first pass and must close when they see it.
/// </summary>
public sealed class MeshShareLedger
{
    private readonly byte[] _ownerPublicKey;
    private readonly object _gate = new();
    private readonly Dictionary<string, MeshShareGrant> _grants = new(StringComparer.Ordinal);
    private readonly HashSet<string> _consumed = new(StringComparer.Ordinal);
    private readonly Dictionary<string, HashSet<string>> _revocations = new(StringComparer.Ordinal);

    public MeshShareLedger(ReadOnlySpan<byte> ownerPublicKey)
    {
        if (ownerPublicKey.Length != MeshFormat.KeySize) throw new ArgumentException("the owner public key is 32 bytes", nameof(ownerPublicKey));
        _ownerPublicKey = ownerPublicKey.ToArray();
    }

    public byte[] OwnerPublicKey => (byte[])_ownerPublicKey.Clone();

    public int GrantCount
    {
        get { lock (_gate) return _grants.Count; }
    }

    /// <summary>Adds a signature-valid grant for this ledger's owner. Duplicate additions are idempotent.</summary>
    public bool TryAddGrant(MeshShareGrant signedGrant)
    {
        if (!MeshShareGrantCodec.VerifySignature(signedGrant)) return false;
        if (!CryptographicOperations.FixedTimeEquals(signedGrant.OwnerPublicKey, _ownerPublicKey)) return false;
        string id = MeshShareGrantCodec.Id(signedGrant);
        lock (_gate)
        {
            if (_grants.ContainsKey(id)) return true;
            _grants.Add(id, signedGrant);
            return true;
        }
    }

    /// <summary>Applies a signed revocation; it may arrive before the grant it names.</summary>
    public bool ApplyRevocation(MeshShareRevocation revocation)
    {
        if (!MeshShareRevocationCodec.VerifySignature(revocation)) return false;
        if (!CryptographicOperations.FixedTimeEquals(revocation.OwnerPublicKey, _ownerPublicKey)) return false;
        string grantId = revocation.GrantIdHex;
        string grantor = revocation.GrantorNodeId.ToString();
        lock (_gate)
        {
            if (!_revocations.TryGetValue(grantId, out var grantors))
            {
                grantors = new HashSet<string>(StringComparer.Ordinal);
                _revocations.Add(grantId, grantors);
            }
            grantors.Add(grantor);
        }
        return true;
    }

    public MeshShareGrantState GetState(string grantId, long nowSeconds)
    {
        lock (_gate)
        {
            if (grantId is null) return MeshShareGrantState.Unknown;
            string id = grantId.ToLowerInvariant();
            if (!_grants.TryGetValue(id, out var grant)) return MeshShareGrantState.Unknown;
            return ComputeState(id, grant, nowSeconds);
        }
    }

    /// <summary>
    /// Uses a grant once for its guest. A successful redemption marks it consumed; failed
    /// attempts change nothing. Failures reveal no target or signer to the wrong guest.
    /// </summary>
    public MeshShareRedemption Redeem(string grantId, NodeId guestNodeId, long nowSeconds)
    {
        lock (_gate)
        {
            if (grantId is null) return Failure(MeshShareFailure.UnknownGrant, string.Empty, guestNodeId);
            string id = grantId.ToLowerInvariant();
            if (!_grants.TryGetValue(id, out var grant)) return Failure(MeshShareFailure.UnknownGrant, id, guestNodeId);
            if (grant.GuestNodeId != guestNodeId) return Failure(MeshShareFailure.NotForGuest, id, guestNodeId);
            switch (ComputeState(id, grant, nowSeconds))
            {
                case MeshShareGrantState.Revoked: return Failure(MeshShareFailure.Revoked, id, guestNodeId);
                case MeshShareGrantState.Consumed: return Failure(MeshShareFailure.AlreadyUsed, id, guestNodeId);
                case MeshShareGrantState.Expired: return Failure(MeshShareFailure.Expired, id, guestNodeId);
                case MeshShareGrantState.Pending: return Failure(MeshShareFailure.NotYetValid, id, guestNodeId);
                case MeshShareGrantState.Active:
                    _consumed.Add(id);
                    return new MeshShareRedemption
                    {
                        Success = true,
                        Failure = MeshShareFailure.None,
                        GrantId = id,
                        GuestNodeId = guestNodeId,
                        Target = grant.Target,
                        Relays = grant.Relays.ToArray(),
                        SignedBy = grant.GrantorNodeId,
                        Grant = grant,
                    };
                default:
                    return Failure(MeshShareFailure.UnknownGrant, id, guestNodeId);
            }
        }
    }

    /// <summary>Only this guest's currently usable grants, sorted by grant ID; nothing of any other guest.</summary>
    public IReadOnlyList<MeshShareAvailableGrant> DescribeForGuest(NodeId guestNodeId, long nowSeconds)
    {
        lock (_gate)
        {
            var result = new List<MeshShareAvailableGrant>();
            foreach (var pair in _grants)
            {
                var grant = pair.Value;
                if (grant.GuestNodeId != guestNodeId) continue;
                if (ComputeState(pair.Key, grant, nowSeconds) != MeshShareGrantState.Active) continue;
                result.Add(new MeshShareAvailableGrant(pair.Key, grant, grant.GrantorNodeId, grant.Target, grant.Relays.ToArray()));
            }
            result.Sort(static (a, b) => string.CompareOrdinal(a.GrantId, b.GrantId));
            return result;
        }
    }

    private MeshShareGrantState ComputeState(string id, MeshShareGrant grant, long nowSeconds)
    {
        if (IsRevoked(id, grant.GrantorNodeId)) return MeshShareGrantState.Revoked;
        if (_consumed.Contains(id)) return MeshShareGrantState.Consumed;
        if (nowSeconds < grant.Serial) return MeshShareGrantState.Pending;
        if (nowSeconds >= grant.ExpiresAt) return MeshShareGrantState.Expired;
        return MeshShareGrantState.Active;
    }

    private bool IsRevoked(string id, NodeId grantor)
    {
        return _revocations.TryGetValue(id, out var grantors) && grantors.Contains(grantor.ToString());
    }

    private static MeshShareRedemption Failure(MeshShareFailure failure, string id, NodeId guestNodeId) =>
        new() { Success = false, Failure = failure, GrantId = id, GuestNodeId = guestNodeId };
}
