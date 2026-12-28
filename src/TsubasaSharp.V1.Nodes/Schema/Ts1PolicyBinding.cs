using System.Security.Cryptography;

namespace TsubasaSharp.V1.Nodes;

/// <summary>Opaque binding to one compiled policy snapshot; this library never interprets either value.</summary>
public sealed record Ts1PolicyBinding
{
    /// <summary>Creates a binding from a policy revision identifier and a lowercase SHA-256 fingerprint.</summary>
    public Ts1PolicyBinding(string revision, string sha256)
    {
        Revision = Ts1Validation.NormalizePolicyRevision(revision, "$.policyBinding.revision");
        Sha256 = Ts1Validation.NormalizeSha256Hex(sha256, "$.policyBinding.sha256");
    }

    /// <summary>Caller-owned opaque revision identifier. For the V1 policy compiler this equals the fingerprint.</summary>
    public string Revision { get; }

    /// <summary>Lower-case 64-character hex SHA-256 of the policy content.</summary>
    public string Sha256 { get; }

    /// <summary>Computes a binding fingerprint over caller-supplied canonical policy bytes.</summary>
    public static Ts1PolicyBinding FromPolicyBytes(string revision, ReadOnlySpan<byte> policyBytes) =>
        new(revision, Convert.ToHexString(SHA256.HashData(policyBytes)).ToLowerInvariant());

    /// <inheritdoc />
    public override string ToString() => $"Ts1PolicyBinding {{ Revision = {Revision}, Sha256 = {Sha256} }}";
}
