using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using TsubasaSharp.V1.Session;

namespace TsubasaSharp.V1.H3Client.Tests;

public sealed class H3ClientOptionsTests
{
    private static string NewToken() =>
        Convert.ToBase64String(RandomNumberGenerator.GetBytes(32)).TrimEnd('=').Replace('+', '-').Replace('/', '_');

    private static H3ClientOptions Options(
        H3TestCertificate certificate,
        string? token = null,
        int maxPacketSize = 1200,
        int initialPacketSize = 1280,
        string? serverName = null,
        Uri? endpoint = null,
        string? helperPath = null,
        IReadOnlyList<X509Certificate2>? trustRoots = null,
        bool omitTrustRoots = false,
        int startupTimeoutMs = 10_000,
        int shutdownTimeoutMs = 2_000,
        int handshakeTimeoutMs = 5_000,
        int idleTimeoutMs = 30_000,
        int keepAliveMs = 15_000,
        int settingsTimeoutMs = 5_000)
    {
        return new H3ClientOptions
        {
            Endpoint = endpoint ?? new Uri("https://node.example.test/api/stream"),
            ServerName = serverName,
            BearerToken = token ?? NewToken(),
            TrustRoots = omitTrustRoots ? null : trustRoots ?? new[] { certificate.TrustRoot },
            MaxPacketSize = maxPacketSize,
            QuicInitialPacketSize = initialPacketSize,
            HelperExecutablePath = helperPath ?? Path.Combine(Path.GetTempPath(), "tsubasa-h3-client-helper-under-test"),
            StartupTimeoutMs = startupTimeoutMs,
            ShutdownTimeoutMs = shutdownTimeoutMs,
            HandshakeTimeoutMs = handshakeTimeoutMs,
            IdleTimeoutMs = idleTimeoutMs,
            KeepAliveMs = keepAliveMs,
            SettingsTimeoutMs = settingsTimeoutMs,
        };
    }

    private static string InvalidCode(Action action)
    {
        H3ClientConfigurationException error = Assert.Throws<H3ClientConfigurationException>(action);
        Assert.False(string.IsNullOrWhiteSpace(error.Code));
        return error.Code;
    }

    [Fact]
    public void Defaults_Publish_The_Fixed_QuicGo_Datagram_Capability()
    {
        using H3TestCertificate certificate = H3TestCertificate.Create();
        H3ClientOptions options = Options(certificate);
        var factory = new H3ClientCarrierFactory(options);

        Assert.Equal(Ts1CarrierKind.QuicHttp3, factory.Kind);
        Assert.Equal(1200, factory.MaxPacketSize);
        Assert.Equal(1280, factory.QuicInitialPacketSize);
        Assert.Equal(1240, factory.DatagramPayloadCapability);
        Assert.Equal("node.example.test", factory.ServerName);
        Assert.Equal(1240, H3ClientOptions.GetDatagramPayloadCapability(1280));
        Assert.Equal(1412, H3ClientOptions.GetDatagramPayloadCapability(H3ClientOptions.MaximumQuicInitialPacketSize));
        Assert.Equal(1160, H3ClientOptions.GetDatagramPayloadCapability(H3ClientOptions.MinimumQuicInitialPacketSize));
    }

    [Fact]
    public void MaxPacketSize_At_The_Exact_Capability_Is_Accepted_And_One_Byte_Over_Fails_Typed()
    {
        using H3TestCertificate certificate = H3TestCertificate.Create();
        var atCap = new H3ClientCarrierFactory(Options(certificate, maxPacketSize: 1240));
        Assert.Equal(1240, atCap.MaxPacketSize);
        Assert.Equal(1240, atCap.DatagramPayloadCapability);

        string code = InvalidCode(() => _ = new H3ClientCarrierFactory(Options(certificate, maxPacketSize: 1241)));
        Assert.Equal("datagram_capability_mismatch", code);

        var maxInitial = new H3ClientCarrierFactory(Options(certificate, maxPacketSize: 1412, initialPacketSize: 1452));
        Assert.Equal(1412, maxInitial.DatagramPayloadCapability);
        Assert.Equal("datagram_capability_mismatch",
            InvalidCode(() => _ = new H3ClientCarrierFactory(Options(certificate, maxPacketSize: 1413, initialPacketSize: 1452))));
    }

    [Theory]
    [InlineData(1199)]
    [InlineData(1453)]
    public void InitialPacketSize_Outside_The_QuicGo_Configuration_Range_Fails(int initialPacketSize)
    {
        using H3TestCertificate certificate = H3TestCertificate.Create();
        string code = InvalidCode(() => _ = new H3ClientCarrierFactory(
            Options(certificate, maxPacketSize: 64, initialPacketSize: initialPacketSize)));
        Assert.Equal("quic_initial_size_invalid", code);
    }

    [Theory]
    [InlineData(63)]
    [InlineData(2049)]
    public void MaxPacketSize_Outside_The_TS1_Carrier_Range_Fails(int maxPacketSize)
    {
        using H3TestCertificate certificate = H3TestCertificate.Create();
        string code = InvalidCode(() => _ = new H3ClientCarrierFactory(
            Options(certificate, maxPacketSize: maxPacketSize, initialPacketSize: 1452)));
        Assert.Equal("max_packet_size_invalid", code);
    }

    [Fact]
    public void Missing_Or_Malformed_Bearer_Is_Rejected_And_ToString_Is_Redacted()
    {
        using H3TestCertificate certificate = H3TestCertificate.Create();
        Assert.Equal("bearer_invalid", InvalidCode(() => _ = new H3ClientCarrierFactory(
            Options(certificate, token: ""))));
        string malformedCredential = string.Concat("not-a-", "canonical-token");
        Assert.Equal("bearer_invalid", InvalidCode(() => _ = new H3ClientCarrierFactory(
            Options(certificate, token: malformedCredential))));

        string syntheticCredential = NewToken();
        H3ClientOptions options = Options(certificate, token: syntheticCredential);
        string text = options.ToString();
        Assert.DoesNotContain(syntheticCredential, text, StringComparison.Ordinal);
        Assert.DoesNotContain("BEGIN CERTIFICATE", text, StringComparison.Ordinal);
        Assert.Contains("[redacted]", text, StringComparison.Ordinal);
    }

    [Fact]
    public void Explicit_Trust_Roots_Are_Required()
    {
        using H3TestCertificate certificate = H3TestCertificate.Create();
        Assert.Equal("trust_roots_required", InvalidCode(() => _ = new H3ClientCarrierFactory(
            Options(certificate, omitTrustRoots: true))));
        Assert.Equal("trust_roots_required", InvalidCode(() => _ = new H3ClientCarrierFactory(
            Options(certificate, trustRoots: Array.Empty<X509Certificate2>()))));
    }

    [Fact]
    public void Endpoint_Must_Be_Https_And_Contain_No_UserInfo_Query_Fragment_Or_Unsafe_Path()
    {
        using H3TestCertificate certificate = H3TestCertificate.Create();
        Assert.Equal("endpoint_not_https", InvalidCode(() => _ = new H3ClientCarrierFactory(
            Options(certificate, endpoint: new Uri("http://node.example.test/api/stream")))));
        Assert.Equal("endpoint_unsafe", InvalidCode(() => _ = new H3ClientCarrierFactory(
            Options(certificate, endpoint: new Uri("https://node.example.test/api/stream?lane=1")))));
        Assert.Equal("endpoint_unsafe", InvalidCode(() => _ = new H3ClientCarrierFactory(
            Options(certificate, endpoint: new Uri("https://node.example.test/api/stream#fragment")))));
        Assert.Equal("endpoint_unsafe", InvalidCode(() => _ = new H3ClientCarrierFactory(
            Options(certificate, endpoint: new Uri("https://user:password@node.example.test/api/stream")))));
        Assert.Equal("endpoint_path_unsafe", InvalidCode(() => _ = new H3ClientCarrierFactory(
            Options(certificate, endpoint: new Uri("https://node.example.test/api%2fstream")))));
    }

    [Fact]
    public void ServerName_Override_Is_Validated_And_A_Relative_Helper_Path_Is_Rejected()
    {
        using H3TestCertificate certificate = H3TestCertificate.Create();
        var overrideName = new H3ClientCarrierFactory(Options(certificate, serverName: "localhost"));
        Assert.Equal("localhost", overrideName.ServerName);
        Assert.Equal("server_name_invalid", InvalidCode(() => _ = new H3ClientCarrierFactory(
            Options(certificate, serverName: "bad name"))));
        Assert.Equal("server_name_invalid", InvalidCode(() => _ = new H3ClientCarrierFactory(
            Options(certificate, serverName: "host:443"))));
        Assert.Equal("helper_path_invalid", InvalidCode(() => _ = new H3ClientCarrierFactory(
            Options(certificate, helperPath: "relative-helper"))));
    }

    [Fact]
    public void Timeout_Ranges_And_KeepAlive_Shorter_Than_Idle_Are_Enforced()
    {
        using H3TestCertificate certificate = H3TestCertificate.Create();
        Assert.Equal("timeout_invalid", InvalidCode(() => _ = new H3ClientCarrierFactory(
            Options(certificate, keepAliveMs: 1000, idleTimeoutMs: 1000))));
        Assert.Equal("timeout_invalid", InvalidCode(() => _ = new H3ClientCarrierFactory(
            Options(certificate, startupTimeoutMs: 99))));
        Assert.Equal("timeout_invalid", InvalidCode(() => _ = new H3ClientCarrierFactory(
            Options(certificate, shutdownTimeoutMs: 49))));
        Assert.Equal("timeout_invalid", InvalidCode(() => _ = new H3ClientCarrierFactory(
            Options(certificate, handshakeTimeoutMs: 60_001))));
        Assert.Equal("timeout_invalid", InvalidCode(() => _ = new H3ClientCarrierFactory(
            Options(certificate, settingsTimeoutMs: 99))));
    }

    [Fact]
    public async Task Factory_IsHealthy_And_Validation_Launches_No_Helper()
    {
        using H3TestCertificate certificate = H3TestCertificate.Create();
        var factory = new H3ClientCarrierFactory(Options(certificate));
        Assert.True(await factory.IsHealthyAsync());
        using var cancellation = new CancellationTokenSource();
        cancellation.Cancel();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(async () => await factory.IsHealthyAsync(cancellation.Token));
    }
}
