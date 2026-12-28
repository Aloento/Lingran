using System.Security.Cryptography;

namespace TsubasaSharp.V1.Identity;

/// <summary>The operation carried by a signed membership record.</summary>
public enum MembershipOperation : byte
{
    /// <summary>Adds a previously absent member, or is the genesis record when the Lamport clock is zero.</summary>
    Add = 1,

    /// <summary>Replaces the display name and permission set of an active member.</summary>
    Update = 2,

    /// <summary>Permanently revokes an active member, clearing all permissions.</summary>
    Revoke = 3,
}

/// <summary>
/// An immutable, self-contained signed membership operation. The record carries the issuer identifier and
/// public key, so signature verification does not require a registry. Its canonical binary body is hashed
/// to <see cref="Id"/>; <see cref="Encode"/> appends the 64-byte P-256 ECDSA/SHA-256 signature. Decoding
/// checks structure only; <see cref="VerifySignature"/> or <see cref="MembershipLog.Add"/> checks the signature.
/// </summary>
public sealed class MembershipRecord
{
    internal const string Domain = "TsubasaSharp.V1.Identity/membership-record/1";
    private const byte FormatVersion = 1;
    private const int MaximumEncodedLength = 4096;
    private const int MaximumDisplayNameUtf8Bytes = 512;

    private readonly byte[] _body;
    private readonly byte[] _signature;

    private MembershipRecord(
        MembershipId membershipId,
        ulong lamport,
        MembershipOperation operation,
        IdentityId issuerId,
        IdentityPublicKey issuerKey,
        IdentityId subjectId,
        IdentityPublicKey subjectKey,
        MembershipPermissions permissions,
        string displayName,
        byte[] body,
        byte[] signature,
        RecordId id)
    {
        MembershipId = membershipId;
        Lamport = lamport;
        Operation = operation;
        IssuerId = issuerId;
        IssuerKey = issuerKey;
        SubjectId = subjectId;
        SubjectKey = subjectKey;
        Permissions = permissions;
        DisplayName = displayName;
        _body = body;
        _signature = signature;
        Id = id;
    }

    /// <summary>The membership namespace this record belongs to.</summary>
    public MembershipId MembershipId { get; }

    /// <summary>The Lamport clock value. Only a genesis record has the value zero.</summary>
    public ulong Lamport { get; }

    /// <summary>The operation requested by this record.</summary>
    public MembershipOperation Operation { get; }

    /// <summary>The identifier of the issuing key; always equal to <see cref="IssuerKey"/>.Id.</summary>
    public IdentityId IssuerId { get; }

    /// <summary>The issuing public key, embedded so a record is self-contained and independently verifiable.</summary>
    public IdentityPublicKey IssuerKey { get; }

    /// <summary>The member affected by this record.</summary>
    public IdentityId SubjectId { get; }

    /// <summary>The subject's public key on an Add record; empty on Update and Revoke records.</summary>
    public IdentityPublicKey SubjectKey { get; }

    /// <summary>The permission set granted by an Add or Update record; None on a Revoke record.</summary>
    public MembershipPermissions Permissions { get; }

    /// <summary>The display name on an Add or Update record; empty on a Revoke record.</summary>
    public string DisplayName { get; }

    /// <summary>The content identifier: the SHA-256 hash of the canonical signed body (without the signature).</summary>
    public RecordId Id { get; }

    /// <summary>True when this record is the Lamport-zero genesis record of its membership.</summary>
    public bool IsGenesis => Lamport == 0;

    /// <summary>Creates the self-signed genesis record that founds a membership. The issuer gets all permissions at Lamport zero.</summary>
    /// <param name="issuer">The founding identity key pair.</param>
    /// <param name="membershipId">A caller-chosen non-empty membership identifier.</param>
    /// <param name="displayName">The founding member's display name.</param>
    public static MembershipRecord CreateGenesis(IdentityKeyPair issuer, MembershipId membershipId, string displayName)
    {
        ArgumentNullException.ThrowIfNull(issuer);
        RequireMembershipId(membershipId);
        RequireDisplayName(displayName);
        return Sign(issuer, membershipId, 0, MembershipOperation.Add, issuer.Id, issuer.PublicKey,
            issuer.Id, issuer.PublicKey, MembershipPermissions.All, displayName);
    }

    /// <summary>Creates a signed Add record for a member not yet present in the membership.</summary>
    /// <param name="issuer">The active manager's key pair.</param>
    /// <param name="membershipId">The membership identifier.</param>
    /// <param name="lamport">A Lamport clock value greater than zero.</param>
    /// <param name="subjectId">The new member's identifier; must be derived from <paramref name="subjectKey"/>.</param>
    /// <param name="subjectKey">The new member's public key.</param>
    /// <param name="permissions">The permissions to grant.</param>
    /// <param name="displayName">The new member's display name.</param>
    public static MembershipRecord CreateAdd(
        IdentityKeyPair issuer,
        MembershipId membershipId,
        ulong lamport,
        IdentityId subjectId,
        IdentityPublicKey subjectKey,
        MembershipPermissions permissions,
        string displayName)
    {
        ArgumentNullException.ThrowIfNull(issuer);
        RequireMembershipId(membershipId);
        RequireNonGenesisLamport(lamport);
        RequireSubject(subjectId);
        if (subjectKey.IsEmpty)
        {
            throw new IdentityValidationException("An Add record requires the subject's public key.");
        }

        if (subjectKey.Id != subjectId)
        {
            throw new IdentityValidationException("The subject identifier does not match the subject public key.");
        }

        MembershipPermissionRules.RequireDefined(permissions);
        RequireDisplayName(displayName);
        return Sign(issuer, membershipId, lamport, MembershipOperation.Add, issuer.Id, issuer.PublicKey,
            subjectId, subjectKey, permissions, displayName);
    }

    /// <summary>Creates a signed Update record for the display name and permissions of an active member.</summary>
    /// <param name="issuer">The active manager's key pair.</param>
    /// <param name="membershipId">The membership identifier.</param>
    /// <param name="lamport">A Lamport clock value greater than zero.</param>
    /// <param name="subjectId">The active member to update.</param>
    /// <param name="permissions">The replacement permission set.</param>
    /// <param name="displayName">The replacement display name.</param>
    public static MembershipRecord CreateUpdate(
        IdentityKeyPair issuer,
        MembershipId membershipId,
        ulong lamport,
        IdentityId subjectId,
        MembershipPermissions permissions,
        string displayName)
    {
        ArgumentNullException.ThrowIfNull(issuer);
        RequireMembershipId(membershipId);
        RequireNonGenesisLamport(lamport);
        RequireSubject(subjectId);
        MembershipPermissionRules.RequireDefined(permissions);
        RequireDisplayName(displayName);
        return Sign(issuer, membershipId, lamport, MembershipOperation.Update, issuer.Id, issuer.PublicKey,
            subjectId, default, permissions, displayName);
    }

    /// <summary>Creates a signed Revoke record. Revocation is permanent for the membership identifier in this design.</summary>
    /// <param name="issuer">The active manager's key pair.</param>
    /// <param name="membershipId">The membership identifier.</param>
    /// <param name="lamport">A Lamport clock value greater than zero.</param>
    /// <param name="subjectId">The active member to revoke.</param>
    public static MembershipRecord CreateRevoke(
        IdentityKeyPair issuer,
        MembershipId membershipId,
        ulong lamport,
        IdentityId subjectId)
    {
        ArgumentNullException.ThrowIfNull(issuer);
        RequireMembershipId(membershipId);
        RequireNonGenesisLamport(lamport);
        RequireSubject(subjectId);
        return Sign(issuer, membershipId, lamport, MembershipOperation.Revoke, issuer.Id, issuer.PublicKey,
            subjectId, default, MembershipPermissions.None, string.Empty);
    }

    /// <summary>Returns a new array with the canonical signed body followed by the 64-byte signature.</summary>
    public byte[] Encode()
    {
        byte[] encoded = new byte[_body.Length + _signature.Length];
        _body.CopyTo(encoded, 0);
        _signature.CopyTo(encoded, _body.Length);
        return encoded;
    }

    /// <summary>Verifies the record signature with the embedded issuer key using ECDSA/SHA-256.</summary>
    public bool VerifySignature() => IssuerKey.Verify(_body, _signature);

    /// <summary>Decodes one canonical record and validates its structure, identifiers and field combinations; it does not verify the signature.</summary>
    /// <param name="encoded">Exactly one record in its canonical encoding.</param>
    /// <exception cref="IdentityFormatException">The bytes are not a valid canonical membership record.</exception>
    public static MembershipRecord Decode(ReadOnlySpan<byte> encoded)
    {
        try
        {
            if (encoded.Length < IdentityKeyPair.SignatureLength || encoded.Length > MaximumEncodedLength)
            {
                throw new IdentityFormatException("The membership record has an invalid encoded length.");
            }

            ReadOnlySpan<byte> body = encoded[..^IdentityKeyPair.SignatureLength];
            ReadOnlySpan<byte> signature = encoded[^IdentityKeyPair.SignatureLength..];
            var reader = new CanonicalReader(body);
            reader.ReadDomain(Domain);
            if (reader.ReadByte() != FormatVersion)
            {
                throw new IdentityFormatException("The membership record has an unsupported format version.");
            }

            MembershipId membershipId = MembershipId.FromBytes(reader.ReadFixed(MembershipId.ByteLength));
            ulong lamport = reader.ReadUInt64();
            byte operationByte = reader.ReadByte();
            MembershipOperation operation = operationByte switch
            {
                1 => MembershipOperation.Add,
                2 => MembershipOperation.Update,
                3 => MembershipOperation.Revoke,
                _ => throw new IdentityFormatException("The membership record contains an unknown operation."),
            };
            IdentityId issuerId = IdentityId.FromBytes(reader.ReadFixed(IdentityId.ByteLength));
            IdentityPublicKey issuerKey = IdentityPublicKey.FromPoint(reader.ReadFixed(IdentityPublicKey.EncodedLength));
            IdentityId subjectId = IdentityId.FromBytes(reader.ReadFixed(IdentityId.ByteLength));
            ReadOnlySpan<byte> subjectKeyBytes = reader.ReadBytes(IdentityPublicKey.EncodedLength);
            IdentityPublicKey subjectKey = subjectKeyBytes.IsEmpty ? default : IdentityPublicKey.FromPoint(subjectKeyBytes);
            MembershipPermissions permissions = (MembershipPermissions)reader.ReadUInt32();
            string displayName = reader.ReadString(MaximumDisplayNameUtf8Bytes);
            reader.EnsureEnd();

            if (membershipId.IsEmpty || issuerId.IsEmpty || subjectId.IsEmpty)
            {
                throw new IdentityFormatException("A membership record contains a default identifier.");
            }

            if (issuerKey.Id != issuerId)
            {
                throw new IdentityFormatException("The issuer identifier does not match the issuer public key.");
            }

            if (!MembershipPermissionRules.IsDefined(permissions))
            {
                throw new IdentityFormatException("The membership record contains undefined permission bits.");
            }

            if (operation == MembershipOperation.Add)
            {
                if (subjectKey.IsEmpty || subjectKey.Id != subjectId)
                {
                    throw new IdentityFormatException("An Add record requires a subject key that matches its subject identifier.");
                }
            }
            else if (!subjectKey.IsEmpty)
            {
                throw new IdentityFormatException("Only an Add record may carry a subject public key.");
            }

            if (operation == MembershipOperation.Revoke)
            {
                if (permissions != MembershipPermissions.None || displayName.Length != 0)
                {
                    throw new IdentityFormatException("A Revoke record must carry no permissions and no display name.");
                }
            }
            else if (!IdentityText.IsValidDisplayName(displayName))
            {
                throw new IdentityFormatException("The membership record does not contain a valid display name.");
            }

            if (lamport == 0)
            {
                if (operation != MembershipOperation.Add || issuerId != subjectId
                    || issuerKey != subjectKey || permissions != MembershipPermissions.All)
                {
                    throw new IdentityFormatException("The Lamport-zero record is not a valid genesis record.");
                }
            }

            byte[] bodyBytes = body.ToArray();
            byte[] signatureBytes = signature.ToArray();
            RecordId id = RecordId.FromBytes(SHA256.HashData(body));
            return new MembershipRecord(membershipId, lamport, operation, issuerId, issuerKey, subjectId, subjectKey,
                permissions, displayName, bodyBytes, signatureBytes, id);
        }
        catch (ArgumentException exception)
        {
            throw new IdentityFormatException("The input is not a valid canonical membership record.", exception);
        }
    }

    private static MembershipRecord Sign(
        IdentityKeyPair issuer,
        MembershipId membershipId,
        ulong lamport,
        MembershipOperation operation,
        IdentityId issuerId,
        IdentityPublicKey issuerKey,
        IdentityId subjectId,
        IdentityPublicKey subjectKey,
        MembershipPermissions permissions,
        string displayName)
    {
        byte[] body = SerializeBody(membershipId, lamport, operation, issuerId, issuerKey, subjectId, subjectKey,
            permissions, displayName);
        byte[] signature = issuer.Sign(body);
        RecordId id = RecordId.FromBytes(SHA256.HashData(body));
        return new MembershipRecord(membershipId, lamport, operation, issuerId, issuerKey, subjectId, subjectKey,
            permissions, displayName, body, signature, id);
    }

    private static byte[] SerializeBody(
        MembershipId membershipId,
        ulong lamport,
        MembershipOperation operation,
        IdentityId issuerId,
        IdentityPublicKey issuerKey,
        IdentityId subjectId,
        IdentityPublicKey subjectKey,
        MembershipPermissions permissions,
        string displayName)
    {
        var writer = new CanonicalWriter();
        writer.WriteDomain(Domain);
        writer.WriteByte(FormatVersion);
        writer.WriteFixed(membershipId.CopyBytes());
        writer.WriteUInt64(lamport);
        writer.WriteByte((byte)operation);
        writer.WriteFixed(issuerId.CopyBytes());
        writer.WriteFixed(issuerKey.AsSpan());
        writer.WriteFixed(subjectId.CopyBytes());
        writer.WriteBytes(subjectKey.AsSpan());
        writer.WriteUInt32((uint)permissions);
        writer.WriteString(displayName);
        return writer.ToArray();
    }

    private static void RequireMembershipId(MembershipId membershipId)
    {
        if (membershipId.IsEmpty)
        {
            throw new IdentityValidationException("A membership record requires a non-empty membership identifier.");
        }
    }

    private static void RequireSubject(IdentityId subjectId)
    {
        if (subjectId.IsEmpty)
        {
            throw new IdentityValidationException("A membership record requires a non-empty subject identifier.");
        }
    }

    private static void RequireNonGenesisLamport(ulong lamport)
    {
        if (lamport == 0)
        {
            throw new IdentityValidationException("Only the genesis record may use Lamport clock value zero.");
        }
    }

    private static void RequireDisplayName(string displayName)
    {
        if (!IdentityText.IsValidDisplayName(displayName))
        {
            throw new IdentityValidationException("A display name must be non-blank, trimmed, at most 128 characters and must not contain control characters.");
        }
    }
}
