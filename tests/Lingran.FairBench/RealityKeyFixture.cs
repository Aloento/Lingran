using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Security;

namespace Lingran.FairBench;

/// <summary>Ephemeral X25519 key pair for a black-box REALITY runner config; private key is born per run and never reported.</summary>
public static class RealityKeyFixture
{
    public static (string PrivateKey, string PublicKey) Generate()
    {
        var privateKey = new X25519PrivateKeyParameters(new SecureRandom());
        return (ToBase64Url(privateKey.GetEncoded()), ToBase64Url(privateKey.GeneratePublicKey().GetEncoded()));
    }

    private static string ToBase64Url(byte[] bytes)
        => Convert.ToBase64String(bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_');
}
