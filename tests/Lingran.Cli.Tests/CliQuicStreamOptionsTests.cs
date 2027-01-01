using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Lingran.Config;
using Lingran.QuicStreams;

namespace Lingran.Cli.Tests;

public sealed class CliQuicStreamOptionsTests
{
    [Fact]
    public void Http3_cover_options_are_explicit_opt_in_and_carry_look_profile_and_trust_roots()
    {
        using RSA key = RSA.Create(2048);
        var request = new CertificateRequest("CN=cli-http3-cover-test-root", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        using X509Certificate2 root = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-1), DateTimeOffset.UtcNow.AddDays(7));
        QuicStreamClientOptions options = CliCommandLine.CreateHttp3ExitClientOptions(
            new ClientQuicStreamConfig { Profile = QuicStreamProfile.Http3Exit, LookProfile = QuicStreamLookProfile.U2Look },
            [root]);
        Assert.Equal(QuicStreamProfile.Http3Exit, options.Profile);
        Assert.Equal(QuicStreamLookProfile.U2Look, options.LookProfile);
        Assert.Same(root, Assert.Single(options.TrustRoots));
        options.Validate();
    }

    [Fact]
    public void Http3_cover_options_reject_missing_trust_roots_and_default_config_is_streamcore()
    {
        ClientQuicStreamConfig defaults = new();
        Assert.Equal(QuicStreamProfile.StreamCoreV1, defaults.Profile);
        Assert.True(defaults.TcpFallbackEnabled);
        QuicStreamClientOptions options = CliCommandLine.CreateHttp3ExitClientOptions(defaults, []);
        Assert.Equal(QuicStreamProfile.Http3Exit, options.Profile);
        Assert.Throws<ArgumentException>(() => options.Validate());
    }
}
