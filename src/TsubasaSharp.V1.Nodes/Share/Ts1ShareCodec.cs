using System.Text;

namespace TsubasaSharp.V1.Nodes;

/// <summary>Encodes and decodes the project's own ts1 share URI. Only canonical TS1 payloads are accepted.</summary>
public static class Ts1ShareCodec
{
    /// <summary>
    /// Encodes a manifest (and only the explicitly supplied referenced credentials) as a share URI.
    /// Credentials not referenced by a node are omitted. Passing no credentials produces a credential-free share.
    /// </summary>
    public static Ts1ShareUri Encode(Ts1NodeManifest manifest, IEnumerable<Ts1Credential>? includeCredentials = null)
    {
        ArgumentNullException.ThrowIfNull(manifest);
        var referenced = new HashSet<string>(StringComparer.Ordinal);
        foreach (Ts1Node node in manifest.Nodes) referenced.Add(node.CredentialId);

        var included = new List<Ts1Credential>();
        var seen = new HashSet<string>(StringComparer.Ordinal);
        if (includeCredentials is not null)
        {
            foreach (Ts1Credential? credential in includeCredentials)
            {
                if (credential is null) throw new Ts1FormatException("null_item", "$.credentials");
                if (!seen.Add(credential.Id)) throw new Ts1FormatException("duplicate_credential_id", "$.credentials");
                if (referenced.Contains(credential.Id)) included.Add(credential);
            }
        }

        byte[] payload = Ts1Json.Write(writer => Ts1Json.WriteConfig(writer, manifest, included));
        string uri = Ts1Formats.ShareUriPrefix + EncodeBase64Url(payload);
        if (Encoding.UTF8.GetByteCount(uri) > Ts1Limits.MaxShareUriBytes)
        {
            throw new Ts1FormatException("share_uri_too_long", "$");
        }

        return new Ts1ShareUri(uri, included.Count > 0);
    }

    /// <summary>Decodes a TS1 share URI without changing any runtime state. The returned document owns its credentials.</summary>
    public static Ts1ConfigDocument Decode(string uri)
    {
        ArgumentNullException.ThrowIfNull(uri);
        if (Encoding.UTF8.GetByteCount(uri) > Ts1Limits.MaxShareUriBytes
            || !uri.StartsWith(Ts1Formats.ShareUriPrefix, StringComparison.Ordinal))
        {
            throw new Ts1FormatException("invalid_share_uri", "$");
        }

        string encoded = uri[Ts1Formats.ShareUriPrefix.Length..];
        if (encoded.Length == 0) throw new Ts1FormatException("invalid_share_uri", "$");
        byte[] payload = DecodeBase64Url(encoded);
        using var document = Ts1Json.ParseDocument(payload);
        return Ts1Json.ReadConfig(document.RootElement, "$");
    }

    /// <summary>Decodes an owned share URI object without changing it.</summary>
    public static Ts1ConfigDocument Decode(Ts1ShareUri uri)
    {
        ArgumentNullException.ThrowIfNull(uri);
        return Decode(uri.RevealUri());
    }

    private static string EncodeBase64Url(byte[] bytes) =>
        Convert.ToBase64String(bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_');

    private static byte[] DecodeBase64Url(string encoded)
    {
        foreach (char c in encoded)
        {
            if (!(c is >= 'A' and <= 'Z' or >= 'a' and <= 'z' or >= '0' and <= '9' or '-' or '_'))
            {
                throw new Ts1FormatException("invalid_share_encoding", "$");
            }
        }

        if (encoded.Length % 4 == 1) throw new Ts1FormatException("invalid_share_encoding", "$");
        string padded = encoded.Replace('-', '+').Replace('_', '/');
        padded += new string('=', (4 - (padded.Length % 4)) % 4);
        byte[] bytes;
        try
        {
            bytes = Convert.FromBase64String(padded);
        }
        catch (FormatException)
        {
            throw new Ts1FormatException("invalid_share_encoding", "$");
        }

        if (!string.Equals(EncodeBase64Url(bytes), encoded, StringComparison.Ordinal))
        {
            throw new Ts1FormatException("invalid_share_encoding", "$");
        }

        return bytes;
    }
}
