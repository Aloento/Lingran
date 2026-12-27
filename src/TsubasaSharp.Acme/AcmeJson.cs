using System.Text;

namespace TsubasaSharp.Acme;

public static class Base64Url
{
    public static string Encode(ReadOnlySpan<byte> data)
    {
        return Convert.ToBase64String(data).TrimEnd('=').Replace('+', '-').Replace('/', '_');
    }

    public static byte[] Decode(string value)
    {
        ArgumentNullException.ThrowIfNull(value);
        string s = value.Replace('-', '+').Replace('_', '/');
        switch (s.Length % 4)
        {
            case 0:
                break;
            case 2:
                s += "==";
                break;
            case 3:
                s += "=";
                break;
            default:
                throw new FormatException("The value is not valid base64url.");
        }

        return Convert.FromBase64String(s);
    }

    public static bool IsValid(string? value)
    {
        if (string.IsNullOrEmpty(value))
        {
            return false;
        }

        foreach (char c in value)
        {
            bool ok = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_';
            if (!ok)
            {
                return false;
            }
        }

        return value.Length % 4 != 1;
    }

    public static string Sha256Thumbprint(ReadOnlySpan<byte> data)
    {
        return Encode(System.Security.Cryptography.SHA256.HashData(data));
    }

    public static string Sha256Thumbprint(string text)
    {
        return Sha256Thumbprint(Encoding.UTF8.GetBytes(text));
    }
}
