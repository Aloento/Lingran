using System.Security.Cryptography;

namespace TsubasaSharp.Mesh;

/// <summary>Unpadded, canonical base64url text envelopes used for mesh tokens.</summary>
internal static class MeshTokenText
{
    public static string ToBase64Url(ReadOnlySpan<byte> payload) =>
        Convert.ToBase64String(payload).TrimEnd('=').Replace('+', '-').Replace('/', '_');

    public static string Encode(string prefix, ReadOnlySpan<byte> payload) => prefix + ToBase64Url(payload);

    public static byte[] Decode(string token, string expectedPrefix)
    {
        if (token is null) throw new FormatException("token is null");
        string trimmed = token.Trim();
        if (!trimmed.StartsWith(expectedPrefix, StringComparison.Ordinal))
            throw new FormatException("token does not start with " + expectedPrefix);
        string body = trimmed[expectedPrefix.Length..];
        if (body.Length == 0) throw new FormatException("token payload is empty");
        if (body.Length % 4 == 1) throw new FormatException("invalid base64url length");
        foreach (char c in body)
        {
            if (!((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_'))
                throw new FormatException("invalid base64url character");
        }
        string padded = body.Replace('-', '+').Replace('_', '/') + new string('=', (4 - (body.Length % 4)) % 4);
        byte[] payload;
        try
        {
            payload = Convert.FromBase64String(padded);
        }
        catch (FormatException ex)
        {
            throw new FormatException("invalid base64url payload", ex);
        }
        if (!string.Equals(ToBase64Url(payload), body, StringComparison.Ordinal))
            throw new FormatException("non-canonical base64url payload");
        return payload;
    }
}

/// <summary>
/// TsubasaSharp owner-key text token v1 (`tsubasa-owner:`), carrying the 32-byte
/// Ed25519 seed and its public key. Public docs name the prefix only; the payload
/// layout is ours and can be replaced behind <see cref="MeshFormat.OwnerTokenVersion"/>.
/// </summary>
public static class MeshOwnerToken
{
    public static string Encode(MeshOwnerKeyPair owner)
    {
        ArgumentNullException.ThrowIfNull(owner);
        var writer = new MeshWriter(65);
        writer.U8(MeshFormat.OwnerTokenVersion);
        writer.Bytes(owner.PublicKeySpan);
        writer.Bytes(owner.SeedSpan);
        byte[] payload = writer.ToArray();
        try
        {
            return MeshTokenText.Encode(MeshFormat.OwnerTokenPrefix, payload);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(payload);
        }
    }

    public static MeshOwnerKeyPair Parse(string token)
    {
        byte[] payload = MeshTokenText.Decode(token, MeshFormat.OwnerTokenPrefix);
        try
        {
            if (payload.Length < 1 + 32 + 32) throw new FormatException("owner token is too short");
            var reader = new MeshReader(payload);
            if (reader.U8() != MeshFormat.OwnerTokenVersion) throw new FormatException("unsupported owner token version");
            byte[] embeddedPublicKey = reader.Bytes(MeshFormat.KeySize).ToArray();
            byte[] seed = reader.Bytes(MeshFormat.KeySize).ToArray();
            try
            {
                if (!reader.AtEnd) throw new FormatException("owner token has trailing bytes");
                MeshOwnerKeyPair owner = MeshOwnerKeyPair.FromSeed(seed);
                if (!CryptographicOperations.FixedTimeEquals(owner.PublicKeySpan, embeddedPublicKey))
                {
                    owner.Dispose();
                    throw new FormatException("owner token public key does not match its seed");
                }
                return owner;
            }
            finally
            {
                CryptographicOperations.ZeroMemory(seed);
            }
        }
        catch (MeshFormatException ex)
        {
            throw new FormatException("invalid owner token", ex);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(payload);
        }
    }

    public static bool TryParse(string token, out MeshOwnerKeyPair? owner)
    {
        try
        {
            owner = Parse(token);
            return true;
        }
        catch (FormatException)
        {
            owner = null;
            return false;
        }
    }
}
