namespace TsubasaSharp.Mesh;

/// <summary>
/// Logging helpers for mesh values. Secret-bearing types in this library already
/// override ToString without secrets; these helpers format public metadata and
/// turn whole tokens into a type tag plus "&lt;redacted&gt;". Never log raw owner,
/// invitation or share tokens: they contain private key seed material or shared secrets.
/// </summary>
public static class MeshLogRedaction
{
    public const string Redacted = "<redacted>";

    /// <summary>Shows only which kind of TsubasaSharp token the text is (or Redacted for anything else).</summary>
    public static string Token(string? token)
    {
        if (string.IsNullOrWhiteSpace(token)) return "<empty>";
        string trimmed = token.Trim();
        if (trimmed.StartsWith(MeshFormat.OwnerTokenPrefix, StringComparison.Ordinal)) return MeshFormat.OwnerTokenPrefix + Redacted;
        if (trimmed.StartsWith(MeshFormat.JoinTokenPrefix, StringComparison.Ordinal)) return MeshFormat.JoinTokenPrefix + Redacted;
        if (trimmed.StartsWith(MeshFormat.ShareTokenPrefix, StringComparison.Ordinal)) return MeshFormat.ShareTokenPrefix + Redacted;
        return Redacted;
    }

    public static string Describe(MeshInvitation invitation)
    {
        ArgumentNullException.ThrowIfNull(invitation);
        return $"invitation(owner={Fingerprint(invitation.OwnerPublicKey)}, rank={invitation.Rank}, nodes={invitation.Nodes.Count}, secret={Redacted})";
    }

    public static string Describe(MeshShareLine shareLine)
    {
        ArgumentNullException.ThrowIfNull(shareLine);
        return shareLine.ToString();
    }

    public static string Describe(MeshShareGrant grant)
    {
        ArgumentNullException.ThrowIfNull(grant);
        return $"grant(guest={grant.GuestNodeId}, grantor={grant.GrantorNodeId}, serial={grant.Serial}, expires={grant.ExpiresAt}, target={grant.Target}, relays={grant.Relays.Count})";
    }

    public static string Describe(MeshCertificate certificate)
    {
        ArgumentNullException.ThrowIfNull(certificate);
        return $"certificate(node={certificate.Node}, by={certificate.By}, rank={certificate.Rank}, serial={certificate.Serial}, rights={certificate.Rights}, name={certificate.Name})";
    }

    public static string Describe(MeshRecord record)
    {
        ArgumentNullException.ThrowIfNull(record);
        return $"record(node={record.Node}, version={record.Version}, endpoints={record.Endpoints.Count}, neighbors={record.Neighbors.Count}, wanted={record.Wanted.Count})";
    }

    private static string Fingerprint(ReadOnlySpan<byte> key) => key.Length <= 4 ? Convert.ToHexString(key).ToLowerInvariant() : Convert.ToHexString(key[..4]).ToLowerInvariant() + "..";
}
