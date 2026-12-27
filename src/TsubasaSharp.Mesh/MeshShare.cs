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
/// A signed share grant, TsubasaSharp share format v1. The public docs describe the
/// share feature and its semantics but give no wire format, so the layout, signature
/// label and expiry bound below are ours and versioned by the leading version byte.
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

    /// <summary>Lower-case hex SHA-256 of the whole signed grant (the ledger key).</summary>
    public string Id() => MeshShareGrantCodec.Id(this);

    public override string ToString() => $"MeshShareGrant(guest={GuestNodeId}, grantor={GrantorNodeId}, serial={Serial}, target={Target})";
}

/// <summary>Binary codec and signing helpers for TsubasaSharp share grants v1.</summary>
public static class MeshShareGrantCodec
{
    public static byte[] EncodeBodyForSigning(MeshShareGrant grant)
    {
        ArgumentNullException.ThrowIfNull(grant);
        Validate(grant);
        var writer = new MeshWriter(160);
        writer.U8(MeshShareGrant.Kind);
        writer.Bytes(grant.OwnerPublicKey);
        writer.Bytes(grant.GrantorEd25519PublicKey);
        writer.WriteNodeId(grant.GuestNodeId);
        writer.U32(grant.Serial);
        writer.U32(grant.ExpiresAt);
        writer.U8((byte)grant.Target.Kind);
        writer.U8((byte)grant.Target.Transport);
        writer.WriteAddress(grant.Target.Address.Span);
        writer.U16(grant.Target.Port);
        writer.U8((byte)grant.Relays.Count);
        foreach (var relay in grant.Relays) writer.WriteNodeId(relay);
        writer.Bytes(grant.Extensions ?? []);
        return writer.ToArray();
    }

    /// <summary>Signs a grant with the grantor node's key, filling owner and grantor public keys if empty.</summary>
    public static MeshShareGrant Sign(MeshShareGrant grant, MeshNodeIdentity grantor, ReadOnlySpan<byte> ownerPublicKey)
    {
        ArgumentNullException.ThrowIfNull(grant);
        ArgumentNullException.ThrowIfNull(grantor);
        if (ownerPublicKey.Length != MeshFormat.KeySize) throw new ArgumentException("the owner public key is 32 bytes", nameof(ownerPublicKey));
        if (grant.OwnerPublicKey is { Length: > 0 } && !CryptographicOperations.FixedTimeEquals(grant.OwnerPublicKey, ownerPublicKey))
            throw new ArgumentException("the grant's owner public key differs from the supplied owner key", nameof(grant));
        if (grant.GrantorEd25519PublicKey is { Length: > 0 } && !CryptographicOperations.FixedTimeEquals(grant.GrantorEd25519PublicKey, grantor.Ed25519PublicKeySpan))
            throw new ArgumentException("the grant's grantor key differs from the signer", nameof(grant));
        var prepared = grant with
        {
            OwnerPublicKey = ownerPublicKey.ToArray(),
            GrantorEd25519PublicKey = grantor.Ed25519PublicKey,
        };
        byte[] body = EncodeBodyForSigning(prepared);
        byte[] signature = MeshSigning.Sign(MeshSigning.ShareGrantLabel, ownerPublicKey, body, grantor.SeedSpan);
        return prepared with { Signature = signature };
    }

    public static bool VerifySignature(MeshShareGrant grant)
    {
        if (grant is null) return false;
        if (grant.OwnerPublicKey is not { Length: MeshFormat.KeySize } || grant.GrantorEd25519PublicKey is not { Length: MeshFormat.KeySize }) return false;
        if (grant.Signature is not { Length: MeshFormat.SignatureSize }) return false;
        byte[] body;
        try
        {
            body = EncodeBodyForSigning(grant);
        }
        catch (ArgumentException)
        {
            return false;
        }
        return MeshSigning.Verify(MeshSigning.ShareGrantLabel, grant.OwnerPublicKey, body, grant.Signature, grant.GrantorEd25519PublicKey);
    }

    public static byte[] Encode(MeshShareGrant grant)
    {
        ArgumentNullException.ThrowIfNull(grant);
        MeshCodecChecks.Signature(grant.Signature);
        byte[] body = EncodeBodyForSigning(grant);
        var message = new byte[body.Length + MeshFormat.SignatureSize];
        body.CopyTo(message, 0);
        grant.Signature.CopyTo(message, body.Length);
        return message;
    }

    public static MeshShareGrant Decode(ReadOnlySpan<byte> bytes)
    {
        if (bytes.Length > MeshFormat.MaxMessageBytes) throw new MeshFormatException("share grant exceeds the format limit");
        if (bytes.Length < 1 + 32 + 32 + 8 + 4 + 4 + 1 + 1 + 1 + 2 + 1 + MeshFormat.SignatureSize)
            throw new MeshFormatException("share grant is too short");
        int bodyLength = bytes.Length - MeshFormat.SignatureSize;
        var reader = new MeshReader(bytes[..bodyLength]);
        if (reader.U8() != MeshShareGrant.Kind) throw new MeshFormatException("not a version-1 share grant");
        byte[] owner = reader.Bytes(MeshFormat.KeySize).ToArray();
        byte[] grantor = reader.Bytes(MeshFormat.KeySize).ToArray();
        NodeId guest = reader.ReadNodeId();
        uint serial = reader.U32();
        uint expires = reader.U32();
        var kind = (MeshShareTargetKind)reader.U8();
        var transport = (MeshShareTransport)reader.U8();
        byte[] addressBytes = reader.ReadAddressBytes(allowEmpty: true);
        ushort port = reader.U16();
        int relayCount = reader.U8();
        var relays = new List<NodeId>(relayCount);
        for (int i = 0; i < relayCount; i++) relays.Add(reader.ReadNodeId());
        byte[] extensions = reader.Bytes(reader.Remaining).ToArray();
        byte[] signature = bytes[bodyLength..].ToArray();
        var target = new MeshShareTarget
        {
            Kind = kind,
            Transport = transport,
            Address = addressBytes.Length == 0 ? MeshAddress.Empty : new MeshAddress(addressBytes),
            Port = port,
        };
        var grant = new MeshShareGrant
        {
            OwnerPublicKey = owner,
            GrantorEd25519PublicKey = grantor,
            GuestNodeId = guest,
            Serial = serial,
            ExpiresAt = expires,
            Target = target,
            Relays = relays,
            Extensions = extensions,
            Signature = signature,
        };
        Validate(grant, formatException: true);
        return grant;
    }

    public static bool TryDecode(ReadOnlySpan<byte> bytes, out MeshShareGrant? grant)
    {
        try
        {
            grant = Decode(bytes);
            return true;
        }
        catch (MeshFormatException)
        {
            grant = null;
            return false;
        }
    }

    /// <summary>SHA-256 of the whole signed grant; the grant's identity for ledgers.</summary>
    public static byte[] IdBytes(MeshShareGrant signedGrant) => SHA256.HashData(Encode(signedGrant));

    public static string Id(MeshShareGrant signedGrant) => Convert.ToHexString(IdBytes(signedGrant)).ToLowerInvariant();

    private static void Validate(MeshShareGrant grant, bool formatException = false)
    {
        void Fail(string message)
        {
            if (formatException) throw new MeshFormatException(message);
            throw new ArgumentException(message);
        }
        if (grant.OwnerPublicKey is null || grant.OwnerPublicKey.Length != MeshFormat.KeySize) Fail("share grant owner public key must be 32 bytes");
        if (grant.GrantorEd25519PublicKey is null || grant.GrantorEd25519PublicKey.Length != MeshFormat.KeySize) Fail("share grant grantor public key must be 32 bytes");
        if (grant.GuestNodeId.IsZero) Fail("share grant guest node ID must not be zero");
        long lifetime = (long)grant.ExpiresAt - grant.Serial;
        if (lifetime <= 0) Fail("share grant ExpiresAt must be after Serial");
        if (lifetime > MeshFormat.ShareGrantLifetimeSeconds) Fail("share grant may be good for at most one day");
        if (grant.Target is null) Fail("share grant target is null");
        grant.Target!.Validate(formatException);
        var relays = grant.Relays ?? throw new ArgumentException("share grant relays are null");
        if (relays.Count > 2) Fail("a share grant names at most two relays");
        var seen = new HashSet<NodeId>();
        foreach (var relay in relays)
        {
            if (relay.IsZero) Fail("a share relay must not be the zero node");
            if (!seen.Add(relay)) Fail("a share relay is listed twice");
        }
    }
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

/// <summary>The bearer line for one share: `tsubasa-share:` + base64url(version | secret | signed grant).</summary>
public sealed class MeshShareLine
{
    private readonly byte[] _secret;
    private readonly MeshShareGrant _grant;

    private MeshShareLine(byte[] secret, MeshShareGrant grant)
    {
        _secret = secret;
        _grant = grant;
    }

    public byte[] Secret => (byte[])_secret.Clone();
    public MeshShareGrant Grant => _grant;
    public NodeId GuestNodeId => _grant.GuestNodeId;

    public static MeshShareLine Create(MeshShareGrant signedGrant, ReadOnlySpan<byte> secret)
    {
        ArgumentNullException.ThrowIfNull(signedGrant);
        if (secret.Length != MeshFormat.SecretSize) throw new ArgumentException("a share secret is 16 bytes", nameof(secret));
        if (!MeshShareGrantCodec.VerifySignature(signedGrant)) throw new ArgumentException("a share line needs a signature-valid grant", nameof(signedGrant));
        using var guest = MeshShareKeys.DeriveGuestIdentity(secret);
        if (guest.NodeId != signedGrant.GuestNodeId) throw new ArgumentException("the share secret does not derive the grant's guest node ID", nameof(secret));
        return new MeshShareLine(secret.ToArray(), signedGrant);
    }

    public string EncodeLine()
    {
        byte[] grantBytes = MeshShareGrantCodec.Encode(_grant);
        var writer = new MeshWriter(1 + MeshFormat.SecretSize + grantBytes.Length);
        writer.U8(MeshFormat.ShareLineVersion);
        writer.Bytes(_secret);
        writer.Bytes(grantBytes);
        byte[] payload = writer.ToArray();
        try
        {
            return MeshTokenText.Encode(MeshFormat.ShareTokenPrefix, payload);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(payload);
        }
    }

    public static MeshShareLine ParseLine(string line)
    {
        byte[] payload = MeshTokenText.Decode(line, MeshFormat.ShareTokenPrefix);
        try
        {
            if (payload.Length < 1 + MeshFormat.SecretSize) throw new FormatException("share line is too short");
            var reader = new MeshReader(payload);
            if (reader.U8() != MeshFormat.ShareLineVersion) throw new FormatException("unsupported share line version");
            byte[] secret = reader.Bytes(MeshFormat.SecretSize).ToArray();
            byte[] grantBytes = reader.Bytes(reader.Remaining).ToArray();
            MeshShareGrant grant = MeshShareGrantCodec.Decode(grantBytes);
            using var guest = MeshShareKeys.DeriveGuestIdentity(secret);
            if (guest.NodeId != grant.GuestNodeId) throw new FormatException("share secret does not match the grant's guest node ID");
            if (!MeshShareGrantCodec.VerifySignature(grant)) throw new FormatException("share grant signature is invalid");
            return new MeshShareLine(secret, grant);
        }
        catch (MeshFormatException ex)
        {
            throw new FormatException("invalid share line: " + ex.Message, ex);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(payload);
        }
    }

    public static bool TryParseLine(string line, out MeshShareLine? shareLine)
    {
        try
        {
            shareLine = ParseLine(line);
            return true;
        }
        catch (FormatException)
        {
            shareLine = null;
            return false;
        }
    }

    public override string ToString() => $"MeshShareLine(guest={GuestNodeId}, grant={MeshShareGrantCodec.Id(_grant)})";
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

public static class MeshShareRevocationCodec
{
    public static byte[] EncodeBodyForSigning(MeshShareRevocation revocation)
    {
        ArgumentNullException.ThrowIfNull(revocation);
        if (revocation.OwnerPublicKey is null || revocation.OwnerPublicKey.Length != MeshFormat.KeySize) throw new ArgumentException("revocation owner public key must be 32 bytes");
        if (revocation.GrantorEd25519PublicKey is null || revocation.GrantorEd25519PublicKey.Length != MeshFormat.KeySize) throw new ArgumentException("revocation grantor public key must be 32 bytes");
        if (revocation.GrantId is null || revocation.GrantId.Length != 32) throw new ArgumentException("a share revocation names the grant by its 32-byte SHA-256");
        var writer = new MeshWriter(110);
        writer.U8(MeshShareRevocation.Kind);
        writer.Bytes(revocation.OwnerPublicKey);
        writer.Bytes(revocation.GrantorEd25519PublicKey);
        writer.Bytes(revocation.GrantId);
        writer.U32(revocation.Serial);
        return writer.ToArray();
    }

    public static MeshShareRevocation Sign(MeshShareRevocation revocation, MeshNodeIdentity grantor, ReadOnlySpan<byte> ownerPublicKey)
    {
        ArgumentNullException.ThrowIfNull(revocation);
        ArgumentNullException.ThrowIfNull(grantor);
        if (ownerPublicKey.Length != MeshFormat.KeySize) throw new ArgumentException("the owner public key is 32 bytes", nameof(ownerPublicKey));
        if (revocation.OwnerPublicKey is { Length: > 0 } && !CryptographicOperations.FixedTimeEquals(revocation.OwnerPublicKey, ownerPublicKey))
            throw new ArgumentException("the revocation's owner public key differs from the supplied owner key", nameof(revocation));
        if (revocation.GrantorEd25519PublicKey is { Length: > 0 } && !CryptographicOperations.FixedTimeEquals(revocation.GrantorEd25519PublicKey, grantor.Ed25519PublicKeySpan))
            throw new ArgumentException("the revocation's grantor key differs from the signer", nameof(revocation));
        var prepared = revocation with
        {
            OwnerPublicKey = ownerPublicKey.ToArray(),
            GrantorEd25519PublicKey = grantor.Ed25519PublicKey,
        };
        byte[] body = EncodeBodyForSigning(prepared);
        byte[] signature = MeshSigning.Sign(MeshSigning.ShareRevocationLabel, ownerPublicKey, body, grantor.SeedSpan);
        return prepared with { Signature = signature };
    }

    /// <summary>Builds and signs a revocation of a grant by the same grantor.</summary>
    public static MeshShareRevocation SignForGrant(MeshShareGrant grant, MeshNodeIdentity grantor, ReadOnlySpan<byte> ownerPublicKey, uint serial)
    {
        ArgumentNullException.ThrowIfNull(grant);
        ArgumentNullException.ThrowIfNull(grantor);
        if (grant.GrantorNodeId != grantor.NodeId) throw new ArgumentException("only the grant's grantor can revoke it", nameof(grantor));
        var revocation = new MeshShareRevocation { GrantId = MeshShareGrantCodec.IdBytes(grant), Serial = serial };
        return Sign(revocation, grantor, ownerPublicKey);
    }

    public static bool VerifySignature(MeshShareRevocation revocation)
    {
        if (revocation is null) return false;
        if (revocation.OwnerPublicKey is not { Length: MeshFormat.KeySize } || revocation.GrantorEd25519PublicKey is not { Length: MeshFormat.KeySize }) return false;
        if (revocation.GrantId is not { Length: 32 } || revocation.Signature is not { Length: MeshFormat.SignatureSize }) return false;
        byte[] body;
        try
        {
            body = EncodeBodyForSigning(revocation);
        }
        catch (ArgumentException)
        {
            return false;
        }
        return MeshSigning.Verify(MeshSigning.ShareRevocationLabel, revocation.OwnerPublicKey, body, revocation.Signature, revocation.GrantorEd25519PublicKey);
    }

    public static byte[] Encode(MeshShareRevocation revocation)
    {
        ArgumentNullException.ThrowIfNull(revocation);
        MeshCodecChecks.Signature(revocation.Signature);
        byte[] body = EncodeBodyForSigning(revocation);
        var message = new byte[body.Length + MeshFormat.SignatureSize];
        body.CopyTo(message, 0);
        revocation.Signature.CopyTo(message, body.Length);
        return message;
    }

    public static MeshShareRevocation Decode(ReadOnlySpan<byte> bytes)
    {
        if (bytes.Length > MeshFormat.MaxMessageBytes) throw new MeshFormatException("revocation exceeds the format limit");
        int bodyLength = bytes.Length - MeshFormat.SignatureSize;
        if (bodyLength != 1 + 32 + 32 + 32 + 4) throw new MeshFormatException("revocation has the wrong length");
        var reader = new MeshReader(bytes[..bodyLength]);
        if (reader.U8() != MeshShareRevocation.Kind) throw new MeshFormatException("not a version-1 share revocation");
        byte[] owner = reader.Bytes(32).ToArray();
        byte[] grantor = reader.Bytes(32).ToArray();
        byte[] grantId = reader.Bytes(32).ToArray();
        uint serial = reader.U32();
        if (!reader.AtEnd) throw new MeshFormatException("revocation has trailing bytes");
        return new MeshShareRevocation
        {
            OwnerPublicKey = owner,
            GrantorEd25519PublicKey = grantor,
            GrantId = grantId,
            Serial = serial,
            Signature = bytes[bodyLength..].ToArray(),
        };
    }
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
