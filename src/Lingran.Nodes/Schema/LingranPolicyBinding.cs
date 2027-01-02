using System.Security.Cryptography;

namespace Lingran.Nodes;

/// <summary>Opaque binding to one compiled policy snapshot; this library never interprets either value.</summary>
public sealed record LingranPolicyBinding
{
    /// <summary>Creates a binding from a policy revision identifier and a lowercase SHA-256 fingerprint.</summary>
    public LingranPolicyBinding(string revision, string sha256)
    {
        Revision = LingranValidation.NormalizePolicyRevision(revision, "$.policyBinding.revision");
        Sha256 = LingranValidation.NormalizeSha256Hex(sha256, "$.policyBinding.sha256");
    }

    /// <summary>Caller-owned opaque revision identifier. For the V1 policy compiler this equals the fingerprint.</summary>
    public string Revision { get; }

    /// <summary>Lower-case 64-character hex SHA-256 of the policy content.</summary>
    public string Sha256 { get; }

    /// <summary>Computes a binding fingerprint over caller-supplied canonical policy bytes.</summary>
    public static LingranPolicyBinding FromPolicyBytes(string revision, ReadOnlySpan<byte> policyBytes) =>
        new(revision, Convert.ToHexString(SHA256.HashData(policyBytes)).ToLowerInvariant());

    /// <inheritdoc />
    public override string ToString() => $"LingranPolicyBinding {{ Revision = {Revision}, Sha256 = {Sha256} }}";
}
