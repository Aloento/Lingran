using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using Lingran.ClientHost.Tests;

namespace Lingran.Cli.Tests;

public sealed class CliTrustRootTests
{
    [Fact]
    public void Load_accepts_utf8_bom_and_returns_usable_owned_certificates()
    {
        using var directory = new CliTempDirectory();
        using X509Certificate2 certificate = CreateCertificate("cli-trust-bom");
        byte[] payload = Encoding.UTF8.GetBytes("  " + certificate.ExportCertificatePem() + "  ");
        byte[] bytes = new byte[payload.Length + 3];
        bytes[0] = 0xEF;
        bytes[1] = 0xBB;
        bytes[2] = 0xBF;
        Buffer.BlockCopy(payload, 0, bytes, 3, payload.Length);
        string path = directory.WriteBytes("bom.pem", bytes);

        CliTrustRootLoadResult result = CliTrustRoots.Load(path);

        Assert.True(result.IsValid);
        Assert.Empty(result.Diagnostics);
        CliTrustRoots roots = Assert.IsType<CliTrustRoots>(result.Roots);
        Assert.Equal(1, roots.Count);
        X509Certificate2 loaded = Assert.Single(roots.Certificates);
        Assert.Equal(certificate.RawData, loaded.RawData);
        Assert.False(loaded.HasPrivateKey);
        roots.Dispose();
        roots.Dispose();
        Assert.Throws<ObjectDisposedException>(() => _ = roots.Certificates);
        Assert.Throws<ObjectDisposedException>(() => _ = roots.Count);
    }

    [Fact]
    public void Load_accepts_multiple_certificate_blocks_and_exactly_sixty_four()
    {
        using var directory = new CliTempDirectory();
        using X509Certificate2 first = CreateCertificate("cli-trust-first");
        using X509Certificate2 second = CreateCertificate("cli-trust-second");
        string bundle = "  " + first.ExportCertificatePem() + Environment.NewLine + Environment.NewLine
            + second.ExportCertificatePem() + "  ";
        CliTrustRootLoadResult result = CliTrustRoots.Load(directory.WriteText("bundle.pem", bundle));

        Assert.True(result.IsValid);
        using CliTrustRoots roots = Assert.IsType<CliTrustRoots>(result.Roots);
        Assert.Equal(2, roots.Count);
        Assert.Contains(roots.Certificates, candidate => candidate.RawData.SequenceEqual(first.RawData));
        Assert.Contains(roots.Certificates, candidate => candidate.RawData.SequenceEqual(second.RawData));

        string one = first.ExportCertificatePem() + Environment.NewLine;
        string sixtyFour = string.Concat(Enumerable.Repeat(one, 64));
        CliTrustRootLoadResult maximum = CliTrustRoots.Load(directory.WriteText("64.pem", sixtyFour));

        Assert.True(maximum.IsValid);
        using CliTrustRoots maximumRoots = Assert.IsType<CliTrustRoots>(maximum.Roots);
        Assert.Equal(64, maximumRoots.Count);
    }

    [Fact]
    public void Load_rejects_an_oversized_certificate_count()
    {
        using var directory = new CliTempDirectory();
        using X509Certificate2 certificate = CreateCertificate("cli-trust-too-many");
        string one = certificate.ExportCertificatePem() + Environment.NewLine;
        string sixtyFive = string.Concat(Enumerable.Repeat(one, 65));
        string path = directory.WriteText("65.pem", sixtyFive);

        CliTrustRootLoadResult result = CliTrustRoots.Load(path);

        Assert.False(result.IsValid);
        Assert.Null(result.Roots);
        CliDiagnostic diagnostic = Assert.Single(result.Diagnostics);
        Assert.Equal(CliTrustRoots.InvalidCode, diagnostic.Code);
        Assert.Equal("$", diagnostic.Path);
        Assert.DoesNotContain("65.pem", diagnostic.Message);
    }

    [Fact]
    public void Load_rejects_empty_non_certificate_malformed_non_utf8_and_private_key_files()
    {
        using var directory = new CliTempDirectory();
        using X509Certificate2 certificate = CreateCertificate("cli-trust-invalid");
        using RSA key = RSA.Create(2048);
        string pem = certificate.ExportCertificatePem();
        string[] invalidTexts =
        [
            "",
            "   ",
            "not a certificate",
            pem + "trailing text",
            "-----BEGIN CERTIFICATE-----" + Environment.NewLine + "AAAA" + Environment.NewLine + "-----END CERTIFICATE-----",
            "-----BEGIN PUBLIC KEY-----" + Environment.NewLine + "AAAA" + Environment.NewLine + "-----END PUBLIC KEY-----",
            key.ExportPkcs8PrivateKeyPem(),
        ];

        foreach (string text in invalidTexts)
        {
            string path = directory.WriteText("invalid.pem", text);
            AssertInvalid(CliTrustRoots.Load(path));
        }

        string nonUtf8 = directory.WriteBytes("non-utf8.pem", [0xC3, 0x28]);
        AssertInvalid(CliTrustRoots.Load(nonUtf8));
    }

    [Fact]
    public void Load_rejects_missing_paths_directories_and_files_over_the_size_limit()
    {
        using var directory = new CliTempDirectory();
        string missing = Path.Combine(directory.Root, "missing.pem");
        CliTrustRootLoadResult notFound = CliTrustRoots.Load(missing);
        Assert.False(notFound.IsValid);
        Assert.Null(notFound.Roots);
        CliDiagnostic missingDiagnostic = Assert.Single(notFound.Diagnostics);
        Assert.Equal(CliTrustRoots.UnreadableCode, missingDiagnostic.Code);
        Assert.Equal("$", missingDiagnostic.Path);
        Assert.DoesNotContain("missing.pem", missingDiagnostic.Message);

        string directoryPath = Path.Combine(directory.Root, "is-a-directory");
        Directory.CreateDirectory(directoryPath);
        CliTrustRootLoadResult directoryResult = CliTrustRoots.Load(directoryPath);
        Assert.Equal(CliTrustRoots.UnreadableCode, Assert.Single(directoryResult.Diagnostics).Code);

        string oversized = directory.WriteBytes("oversized.pem", new byte[CliTrustRoots.MaxFileBytes + 1]);
        CliTrustRootLoadResult tooLarge = CliTrustRoots.Load(oversized);
        Assert.False(tooLarge.IsValid);
        Assert.Null(tooLarge.Roots);
        CliDiagnostic largeDiagnostic = Assert.Single(tooLarge.Diagnostics);
        Assert.Equal(CliTrustRoots.TooLargeCode, largeDiagnostic.Code);
        Assert.Equal("$", largeDiagnostic.Path);
        Assert.DoesNotContain("oversized.pem", largeDiagnostic.Message);
    }

    [Fact]
    public async Task Help_advertises_the_explicit_trust_root_option()
    {
        CliHarnessResult result = await CliHarness.RunAsync(["help"]);

        Assert.Equal(0, result.ExitCode);
        Assert.Contains("--trust-root <file>", result.StandardOutput);
        Assert.Contains("1-64 anchors", result.StandardOutput);
        Assert.Contains("TLS 1.3", result.StandardOutput);
        Assert.Equal("", result.StandardError);
    }

    [Fact]
    public async Task Trust_root_option_requires_one_nonempty_nonoption_path()
    {
        string configPath = "config-not-read.json";
        string[][] invalidArguments =
        [
            ["check-config", "--config", configPath, "--trust-root"],
            ["check-config", "--config", configPath, "--trust-root", "   "],
            ["run", "--config", configPath, "--trust-root", "--config"],
            ["run", "--config", configPath, "--trust-root", "--check-secrets"],
        ];

        foreach (string[] arguments in invalidArguments)
        {
            CliHarnessResult result = await CliHarness.RunAsync(arguments);
            Assert.Equal(2, result.ExitCode);
            Assert.Equal("", result.StandardOutput);
            Assert.Contains("error: --trust-root requires a non-empty PEM file path.", result.StandardError);
            Assert.Contains("Usage:", result.StandardError);
        }

        CliHarnessResult duplicate = await CliHarness.RunAsync(
            ["check-config", "--config", configPath, "--trust-root", "first.pem", "--trust-root", "second.pem"]);

        Assert.Equal(2, duplicate.ExitCode);
        Assert.Equal("", duplicate.StandardOutput);
        Assert.Contains("error: --trust-root may be specified only once.", duplicate.StandardError);
        Assert.DoesNotContain("first.pem", duplicate.StandardError);
        Assert.DoesNotContain("second.pem", duplicate.StandardError);
    }

    [Fact]
    public async Task Missing_trust_root_rejects_check_config_and_run_before_secret_lookup()
    {
        using var directory = new CliTempDirectory();
        using var environment = new CliEnvironmentScope(CliTestConfig.EnvironmentNameA, null);
        string configPath = directory.WriteConfig(CliTestConfig.SingleNode());
        string trustRootPath = Path.Combine(directory.Root, "missing-trust-root.pem");

        foreach (string command in new[] { "check-config", "run" })
        {
            string[] arguments = command == "check-config"
                ? ["check-config", "--config", configPath, "--check-secrets", "--trust-root", trustRootPath]
                : ["run", "--config", configPath, "--trust-root", trustRootPath];
            CliHarnessResult result = await CliHarness.RunAsync(arguments);

            Assert.Equal(1, result.ExitCode);
            Assert.Equal("", result.StandardOutput);
            Assert.Contains("error: cli.trust_root_unreadable [$]", result.StandardError);
            Assert.Contains(command + ": rejected", result.StandardError);
            Assert.DoesNotContain("cli.secret_", result.StandardError);
            Assert.DoesNotContain("missing-trust-root.pem", result.AllOutput);
        }
    }

    [Fact]
    public async Task Invalid_trust_root_rejects_check_secrets_before_environment_lookup()
    {
        using var directory = new CliTempDirectory();
        using var environment = new CliEnvironmentScope(CliTestConfig.EnvironmentNameA, null);
        string configPath = directory.WriteConfig(CliTestConfig.SingleNode());
        string trustRootPath = directory.WriteText("invalid-trust-root.pem", "not a certificate");

        CliHarnessResult result = await CliHarness.RunAsync(
            ["check-config", "--config", configPath, "--check-secrets", "--trust-root", trustRootPath]);

        Assert.Equal(1, result.ExitCode);
        Assert.Equal("", result.StandardOutput);
        Assert.Contains("error: cli.trust_root_invalid [$]", result.StandardError);
        Assert.Contains("check-config: rejected", result.StandardError);
        Assert.DoesNotContain("cli.secret_", result.StandardError);
        Assert.DoesNotContain("invalid-trust-root.pem", result.AllOutput);
    }

    [Fact]
    public async Task Check_secrets_accepts_a_valid_trust_root_without_opening_sockets()
    {
        using var directory = new CliTempDirectory();
        using X509Certificate2 certificate = CreateCertificate("cli-trust-check-config");
        string trustRootPath = directory.WriteText("trust.pem", certificate.ExportCertificatePem());
        string configPath = directory.WriteConfig(CliTestConfig.SingleNode());
        string token = ClientHostTestData.CreateSyntheticToken();
        using var environment = new CliEnvironmentScope(CliTestConfig.EnvironmentNameA, token);

        CliHarnessResult result = await CliHarness.RunAsync(
            ["check-config", "--config", configPath, "--check-secrets", "--trust-root", trustRootPath]);

        Assert.True(result.ExitCode == 0, result.StandardError + result.StandardOutput);
        Assert.Contains("check-config: accepted", result.StandardOutput);
        Assert.Contains("secrets: resolved", result.StandardOutput);
        Assert.Contains("composition: accepted", result.StandardOutput);
        Assert.DoesNotContain(token, result.AllOutput);
        Assert.DoesNotContain("error:", result.StandardError);
        Assert.Contains("warning: cli.fasttcp_raw_skipped", result.StandardError, StringComparison.Ordinal);
        Assert.Contains("StreamCore/TLS-TCP", result.StandardError, StringComparison.Ordinal);
    }

    private static X509Certificate2 CreateCertificate(string commonName)
    {
        using RSA rsa = RSA.Create(2048);
        var request = new CertificateRequest("CN=" + commonName, rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        return request.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-1), DateTimeOffset.UtcNow.AddDays(7));
    }

    private static void AssertInvalid(CliTrustRootLoadResult result)
    {
        Assert.False(result.IsValid);
        Assert.Null(result.Roots);
        CliDiagnostic diagnostic = Assert.Single(result.Diagnostics);
        Assert.Equal(CliTrustRoots.InvalidCode, diagnostic.Code);
        Assert.Equal("$", diagnostic.Path);
        Assert.DoesNotContain("invalid.pem", diagnostic.Message);
        Assert.DoesNotContain("non-utf8.pem", diagnostic.Message);
    }
}
