using System.Net;
using System.Net.Sockets;
using TsubasaSharp.V1.Config;
using TsubasaSharp.V1.Cover.Certificates;

namespace TsubasaSharp.V1.ServerHost.Tests;

public sealed class ServerHostCreationTests
{
    [Fact]
    public async Task CreateAsync_ValidSelfSigned_ComposesHostWithoutBindingTheConfiguredPort()
    {
        using var directory = new TestDirectory();
        var port = HostProcess.FindFreeLoopbackPort();
        var config = HostConfigJson.Parse(HostConfigJson.SelfSigned(port: port));

        var result = await ServerHost.CreateAsync(config);

        Assert.True(result.Succeeded, HostConfigJson.Describe(result.Diagnostics));
        await using var host = result.Host!;
        Assert.Empty(result.Diagnostics);
        Assert.False(host.GetStatus().Running);
        Assert.Equal("127.0.0.1", Assert.Single(host.BoundListeners).ListenAddress);
        using var probe = new TcpListener(IPAddress.Loopback, port);
        probe.Start();
        Assert.True(probe.Server.IsBound);
        probe.Stop();
    }

    [Fact]
    public async Task CreateAsync_InvalidModelBypassingCodec_IsRevalidatedBeforeProvider()
    {
        var valid = HostConfigJson.Parse(HostConfigJson.SelfSigned());
        var invalid = valid with
        {
            Listeners = [new ListenerConfig { Id = "bad", Bind = "127.0.0.1", Port = 0 }],
        };
        var provider = new StubCertificateMaterialProvider(_ =>
            throw new InvalidOperationException("The provider must not run for an invalid model."));

        var result = await ServerHost.CreateAsync(invalid, new ServerHostOptions { CertificateMaterialProvider = provider });

        Assert.False(result.Succeeded);
        Assert.Null(result.Host);
        Assert.Contains(result.Diagnostics, diagnostic => diagnostic.Path == "$.listeners[0].port");
        Assert.Equal(0, provider.Calls);
    }

    [Fact]
    public async Task CreateAsync_Acme_IsRejectedBeforeProviderOrSecretResolution()
    {
        var document = HostConfigJson.SelfSigned();
        document["certificate"] = HostConfigJson.Acme(
            HostConfigJson.Secret("environment", "ACME_ACCOUNT_SECRET_MUST_NOT_BE_READ"));
        var config = HostConfigJson.Parse(document);
        var provider = new StubCertificateMaterialProvider(_ =>
            throw new InvalidOperationException("The provider must not run for ACME."));

        var result = await ServerHost.CreateAsync(config, new ServerHostOptions
        {
            CertificateMaterialProvider = provider,
            EnvironmentSecretResolver = new InMemorySecretResolver(),
        });

        Assert.False(result.Succeeded);
        Assert.Null(result.Host);
        var diagnostic = Assert.Single(result.Diagnostics);
        Assert.Equal(HostErrorCodes.AcmeAccountSecretUnavailable, diagnostic.Code);
        Assert.Equal("$.certificate.account", diagnostic.Path);
        Assert.DoesNotContain("ACME_ACCOUNT_SECRET_MUST_NOT_BE_READ", diagnostic.ToString(), StringComparison.Ordinal);
        Assert.Equal(0, provider.Calls);
    }

    [Fact]
    public async Task CreateAsync_UnacknowledgedSelfSigned_RejectedBeforeProvider()
    {
        var config = HostConfigJson.Parse(HostConfigJson.SelfSigned()) with
        {
            Certificate = new SelfSignedCertificateConfig { AcknowledgeRisk = false },
        };
        var provider = new StubCertificateMaterialProvider(_ =>
            throw new InvalidOperationException("The provider must not run without acknowledgement."));

        var result = await ServerHost.CreateAsync(config, new ServerHostOptions { CertificateMaterialProvider = provider });

        Assert.False(result.Succeeded);
        var diagnostic = Assert.Single(result.Diagnostics);
        Assert.Equal(HostErrorCodes.SelfSignedNotAcknowledged, diagnostic.Code);
        Assert.Equal("$.certificate.acknowledgeRisk", diagnostic.Path);
        Assert.Equal(0, provider.Calls);
    }

    [Fact]
    public async Task CreateAsync_ManualPemPathsWithoutOptIn_RejectedBeforeProvider()
    {
        using var directory = new TestDirectory();
        var certPath = Path.Combine(directory.Root, "secret-cert-name.pem");
        var keyPath = Path.Combine(directory.Root, "secret-key-name.pem");
        var document = HostConfigJson.WithCertificate(
            HostConfigJson.SelfSigned(),
            HostConfigJson.ManualPem(HostConfigJson.PathReference(certPath), HostConfigJson.PathReference(keyPath)));
        var config = HostConfigJson.Parse(document);
        var provider = new StubCertificateMaterialProvider(_ =>
            throw new InvalidOperationException("The provider must not run without file opt-in."));

        var result = await ServerHost.CreateAsync(config, new ServerHostOptions { CertificateMaterialProvider = provider });

        Assert.False(result.Succeeded);
        Assert.Equal(0, provider.Calls);
        Assert.NotEmpty(result.Diagnostics);
        Assert.All(result.Diagnostics, diagnostic =>
            Assert.Equal(HostErrorCodes.ExternalCertificatePathNotAllowed, diagnostic.Code));
        Assert.Contains(result.Diagnostics, diagnostic => diagnostic.Path == "$.certificate.certificate");
        Assert.Contains(result.Diagnostics, diagnostic => diagnostic.Path == "$.certificate.privateKey");
        Assert.DoesNotContain("secret-cert-name", HostConfigJson.Describe(result.Diagnostics), StringComparison.Ordinal);
        Assert.DoesNotContain("secret-key-name", HostConfigJson.Describe(result.Diagnostics), StringComparison.Ordinal);
    }

    [Fact]
    public async Task CreateAsync_ManualPfxPathWithoutOptIn_RejectedBeforeProvider()
    {
        using var directory = new TestDirectory();
        var pfxPath = Path.Combine(directory.Root, "secret-pfx-name.pfx");
        var document = HostConfigJson.WithCertificate(
            HostConfigJson.SelfSigned(),
            HostConfigJson.ManualPfx(HostConfigJson.PathReference(pfxPath)));
        var config = HostConfigJson.Parse(document);
        var provider = new StubCertificateMaterialProvider(_ =>
            throw new InvalidOperationException("The provider must not run without file opt-in."));

        var result = await ServerHost.CreateAsync(config, new ServerHostOptions { CertificateMaterialProvider = provider });

        Assert.False(result.Succeeded);
        Assert.Equal(0, provider.Calls);
        var diagnostic = Assert.Single(result.Diagnostics);
        Assert.Equal(HostErrorCodes.ExternalCertificatePathNotAllowed, diagnostic.Code);
        Assert.Equal("$.certificate.file", diagnostic.Path);
        Assert.DoesNotContain("secret-pfx-name", diagnostic.ToString(), StringComparison.Ordinal);
    }

    [Fact]
    public async Task CreateAsync_AllowExternalFiles_InvokesProviderWithValidatedRequestAndHostOwnsSource()
    {
        using var directory = new TestDirectory();
        var pfxPath = Path.Combine(directory.Root, "synthetic.pfx");
        directory.WriteBytes("synthetic.pfx", [1, 2, 3]);
        var document = HostConfigJson.WithCertificate(
            HostConfigJson.SelfSigned(), HostConfigJson.ManualPfx(HostConfigJson.PathReference(pfxPath)));
        var config = HostConfigJson.Parse(document);
        var initial = await ScriptedCertificates.CreateSelfSignedAsync();
        var source = new ScriptedCertificateSource(CertificateSourceKind.ManualPfx, initial);
        var provider = new StubCertificateMaterialProvider(request =>
        {
            Assert.Equal([HostConfigJson.Domain], request.Domains);
            Assert.True(request.AllowExternalCertificateFiles);
            Assert.IsType<ManualPfxCertificateConfig>(request.Certificate);
            return CertificateMaterialResult.Success(source);
        });

        var result = await ServerHost.CreateAsync(config, new ServerHostOptions
        {
            AllowExternalCertificateFiles = true,
            CertificateMaterialProvider = provider,
        });

        Assert.True(result.Succeeded, HostConfigJson.Describe(result.Diagnostics));
        Assert.Equal(1, provider.Calls);
        await result.Host!.DisposeAsync();
        Assert.True(source.Disposed);
    }

    [Fact]
    public async Task CreateAsync_ProviderReturnsWrongKind_RejectedAndSourceDisposed()
    {
        using var directory = new TestDirectory();
        var certPath = Path.Combine(directory.Root, "synthetic.pem");
        var keyPath = Path.Combine(directory.Root, "synthetic-key.pem");
        var document = HostConfigJson.WithCertificate(
            HostConfigJson.SelfSigned(),
            HostConfigJson.ManualPem(HostConfigJson.PathReference(certPath), HostConfigJson.PathReference(keyPath)));
        var config = HostConfigJson.Parse(document);
        var initial = await ScriptedCertificates.CreateSelfSignedAsync();
        var source = new ScriptedCertificateSource(CertificateSourceKind.SelfSigned, initial);
        var provider = new StubCertificateMaterialProvider(_ => CertificateMaterialResult.Success(source));

        var result = await ServerHost.CreateAsync(config, new ServerHostOptions
        {
            AllowExternalCertificateFiles = true,
            CertificateMaterialProvider = provider,
        });

        Assert.False(result.Succeeded);
        Assert.Equal(HostErrorCodes.CertificateSourceKindMismatch, Assert.Single(result.Diagnostics).Code);
        Assert.True(source.Disposed);
        Assert.Equal(1, provider.Calls);
    }

    [Fact]
    public async Task CreateAsync_ProviderFailureWithSource_DiagnosticsWinAndSourceIsDisposed()
    {
        var config = HostConfigJson.Parse(HostConfigJson.SelfSigned());
        var initial = await ScriptedCertificates.CreateSelfSignedAsync();
        var source = new ScriptedCertificateSource(CertificateSourceKind.SelfSigned, initial);
        var provider = new StubCertificateMaterialProvider(_ => new CertificateMaterialResult
        {
            Source = source,
            Diagnostics = [new HostDiagnostic(HostErrorCodes.ResolverNotFound, "$.certificate", "Synthetic provider diagnostic.")],
        });

        var result = await ServerHost.CreateAsync(config, new ServerHostOptions { CertificateMaterialProvider = provider });

        Assert.False(result.Succeeded);
        var diagnostic = Assert.Single(result.Diagnostics);
        Assert.Equal(HostErrorCodes.ResolverNotFound, diagnostic.Code);
        Assert.True(source.Disposed);
    }

    [Fact]
    public async Task CreateAsync_ProviderReturnsNullResult_ReportsProviderFailure()
    {
        var config = HostConfigJson.Parse(HostConfigJson.SelfSigned());
        var provider = new StubCertificateMaterialProvider(_ => null!);

        var result = await ServerHost.CreateAsync(config, new ServerHostOptions { CertificateMaterialProvider = provider });

        Assert.False(result.Succeeded);
        var diagnostic = Assert.Single(result.Diagnostics);
        Assert.Equal(HostErrorCodes.CertificateProviderFailed, diagnostic.Code);
        Assert.Contains("no result", diagnostic.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task CreateAsync_ProviderReturnsNoSource_ReportsProviderFailure()
    {
        var config = HostConfigJson.Parse(HostConfigJson.SelfSigned());
        var provider = new StubCertificateMaterialProvider(_ => new CertificateMaterialResult());

        var result = await ServerHost.CreateAsync(config, new ServerHostOptions { CertificateMaterialProvider = provider });

        Assert.False(result.Succeeded);
        var diagnostic = Assert.Single(result.Diagnostics);
        Assert.Equal(HostErrorCodes.CertificateProviderFailed, diagnostic.Code);
        Assert.Contains("no certificate source", diagnostic.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task CreateAsync_ProviderThrows_DoesNotLeakExceptionText()
    {
        var config = HostConfigJson.Parse(HostConfigJson.SelfSigned());
        const string sentinel = "PROVIDER_SECRET_SENTINEL";
        var provider = new StubCertificateMaterialProvider(_ =>
            throw new InvalidOperationException(sentinel + " must not be reported"));

        var result = await ServerHost.CreateAsync(config, new ServerHostOptions { CertificateMaterialProvider = provider });

        Assert.False(result.Succeeded);
        var diagnostic = Assert.Single(result.Diagnostics);
        Assert.Equal(HostErrorCodes.CertificateProviderFailed, diagnostic.Code);
        Assert.Contains(nameof(InvalidOperationException), diagnostic.Message, StringComparison.Ordinal);
        Assert.DoesNotContain(sentinel, diagnostic.ToString(), StringComparison.Ordinal);
    }

    [Fact]
    public async Task CreateAsync_StaticRootMissing_IsRejectedByCoverWithoutLeakingThePath()
    {
        using var directory = new TestDirectory();
        var missingRoot = Path.Combine(directory.Root, "missing-static-root-sentinel");
        var config = HostConfigJson.Parse(HostConfigJson.SelfSigned(mode: "static", staticRoot: missingRoot));

        var result = await ServerHost.CreateAsync(config);

        Assert.False(result.Succeeded);
        Assert.Null(result.Host);
        var diagnostic = Assert.Single(result.Diagnostics);
        Assert.Equal(HostErrorCodes.CoverOptionsRejected, diagnostic.Code);
        Assert.Equal("$", diagnostic.Path);
        Assert.Contains("(", diagnostic.Message, StringComparison.Ordinal);
        Assert.DoesNotContain("missing-static-root-sentinel", diagnostic.ToString(), StringComparison.Ordinal);
    }
}
