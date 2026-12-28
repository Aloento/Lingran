using TsubasaSharp.V1.Config;

namespace TsubasaSharp.V1.ServerHost.Tests;

public sealed class SecretResolversTests
{
    private static SecretReference Reference(SecretReferenceKind kind, string name)
        => new(kind, new SecretValue(name));

    [Fact]
    public async Task InMemory_ResolvesEnvironmentAndFileAndMasksFormatting()
    {
        var resolver = new InMemorySecretResolver()
            .AddEnvironment("host-env-name", "synthetic-environment-value")
            .AddFile("host-file-name", "synthetic-file-value");
        var environment = await resolver.ResolveAsync(Reference(SecretReferenceKind.Environment, "host-env-name"));
        var file = await ((IFileSecretResolver)resolver).ResolveAsync(
            Reference(SecretReferenceKind.File, "host-file-name"));

        Assert.True(environment.IsResolved);
        Assert.Equal("synthetic-environment-value", environment.Value.Reveal());
        Assert.True(file.IsResolved);
        Assert.Equal("synthetic-file-value", file.Value.Reveal());
        Assert.DoesNotContain("synthetic-environment-value", environment.ToString(), StringComparison.Ordinal);
        Assert.DoesNotContain("synthetic-file-value", environment.Value.ToString(), StringComparison.Ordinal);
        Assert.Equal("***", environment.Value.ToString());
    }

    [Fact]
    public async Task InMemory_ReturnsCategorizedFailuresAndRejectsUnsupportedKinds()
    {
        var resolver = new InMemorySecretResolver().AddEnvironment("known", "synthetic-value");
        var missing = await resolver.ResolveAsync(Reference(SecretReferenceKind.Environment, "missing"));
        var wrongKindToEnvironment = await resolver.ResolveAsync(Reference(SecretReferenceKind.File, "known"));
        var wrongKindToFile = await ((IFileSecretResolver)resolver).ResolveAsync(
            Reference(SecretReferenceKind.Environment, "known"));

        Assert.Equal(SecretResolutionFailure.NotFound, missing.Failure);
        Assert.False(missing.IsResolved);
        Assert.Equal(SecretResolutionFailure.UnsupportedKind, wrongKindToEnvironment.Failure);
        Assert.Equal(SecretResolutionFailure.UnsupportedKind, wrongKindToFile.Failure);
        Assert.Throws<ArgumentOutOfRangeException>(() => resolver.Add(SecretReferenceKind.Store, "name", "value"));
        Assert.Throws<ArgumentOutOfRangeException>(() => SecretResolution.Fail(SecretResolutionFailure.None));
        Assert.Throws<InvalidOperationException>(() => _ = missing.Value);
        Assert.DoesNotContain("synthetic-value", missing.ToString(), StringComparison.Ordinal);
    }

    [Fact]
    public async Task EnvironmentSecretResolver_ReadsLiveEnvironmentAndDoesNotResolveAnotherKind()
    {
        var name = "TSUBASA_V1_SERVERHOST_TEST_" + Guid.NewGuid().ToString("N");
        var resolver = new EnvironmentSecretResolver();
        try
        {
            var missing = await resolver.ResolveAsync(Reference(SecretReferenceKind.Environment, name));
            Assert.Equal(SecretResolutionFailure.NotFound, missing.Failure);
            Environment.SetEnvironmentVariable(name, "synthetic-live-environment-value");
            var present = await resolver.ResolveAsync(Reference(SecretReferenceKind.Environment, name));
            Assert.True(present.IsResolved);
            Assert.Equal("synthetic-live-environment-value", present.Value.Reveal());
            var wrongKind = await resolver.ResolveAsync(Reference(SecretReferenceKind.File, name));
            Assert.Equal(SecretResolutionFailure.UnsupportedKind, wrongKind.Failure);
        }
        finally
        {
            Environment.SetEnvironmentVariable(name, null);
        }
    }

    [Fact]
    public async Task FileSecretResolver_ResolvesFilenameUnderRootAndTrimsTrailingLineEndings()
    {
        using var directory = new TestDirectory();
        directory.WriteText("secret-name.txt", "synthetic-file-value\r\n");
        var resolver = new FileSecretResolver(directory.Root);

        var resolved = await resolver.ResolveAsync(Reference(SecretReferenceKind.File, "secret-name.txt"));
        var missing = await resolver.ResolveAsync(Reference(SecretReferenceKind.File, "missing.txt"));
        var wrongKind = await resolver.ResolveAsync(Reference(SecretReferenceKind.Environment, "secret-name.txt"));

        Assert.True(resolved.IsResolved);
        Assert.Equal("synthetic-file-value", resolved.Value.Reveal());
        Assert.Equal(SecretResolutionFailure.NotFound, missing.Failure);
        Assert.Equal(SecretResolutionFailure.UnsupportedKind, wrongKind.Failure);
        Assert.Throws<ArgumentException>(() => new FileSecretResolver("   "));
    }

    [Theory]
    [InlineData("../outside.txt")]
    [InlineData("sub/secret.txt")]
    [InlineData("sub\\secret.txt")]
    [InlineData("..")]
    [InlineData(".")]
    [InlineData("")]
    [InlineData("with\ncontrol")]
    [InlineData("with\0nul")]
    public async Task FileSecretResolver_RejectsNamesThatAreNotSingleFilenames(string name)
    {
        using var directory = new TestDirectory();
        var resolver = new FileSecretResolver(directory.Root);
        var resolution = await resolver.ResolveAsync(Reference(SecretReferenceKind.File, name));
        Assert.Equal(SecretResolutionFailure.Invalid, resolution.Failure);
        Assert.False(resolution.IsResolved);
    }

    [Fact]
    public async Task FileSecretResolver_EnforcesSizeLimitAndStrictUtf8()
    {
        using var directory = new TestDirectory();
        directory.WriteBytes("at-limit.bin", new byte[FileSecretResolver.MaxSecretFileBytes]);
        directory.WriteBytes("too-large.bin", new byte[FileSecretResolver.MaxSecretFileBytes + 1]);
        directory.WriteBytes("invalid-utf8.bin", [0xC3, 0x28]);
        var resolver = new FileSecretResolver(directory.Root);

        var atLimit = await resolver.ResolveAsync(Reference(SecretReferenceKind.File, "at-limit.bin"));
        var tooLarge = await resolver.ResolveAsync(Reference(SecretReferenceKind.File, "too-large.bin"));
        var invalidUtf8 = await resolver.ResolveAsync(Reference(SecretReferenceKind.File, "invalid-utf8.bin"));

        Assert.True(atLimit.IsResolved);
        Assert.Equal(FileSecretResolver.MaxSecretFileBytes, atLimit.Value.Reveal().Length);
        Assert.Equal(SecretResolutionFailure.Invalid, tooLarge.Failure);
        Assert.Equal(SecretResolutionFailure.Invalid, invalidUtf8.Failure);
    }

    [Fact]
    public async Task FileSecretResolver_RejectsLoosePermissions()
    {
        using var directory = new TestDirectory();
        var path = directory.WriteText("loose-secret.txt", "synthetic-value");
        TestFilePermissions.MakeWorldReadable(path);
        var resolver = new FileSecretResolver(directory.Root);
        var resolution = await resolver.ResolveAsync(Reference(SecretReferenceKind.File, "loose-secret.txt"));
        Assert.Equal(SecretResolutionFailure.Invalid, resolution.Failure);
    }

    [Fact]
    public async Task FileSecretResolver_RejectsReparsePointWhenThePlatformCanCreateOne()
    {
        using var directory = new TestDirectory();
        var target = directory.WriteText("target.txt", "synthetic-value");
        var link = directory.PathOf("link.txt");
        try
        {
            File.CreateSymbolicLink(link, target);
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException or PlatformNotSupportedException or NotSupportedException)
        {
            return; // Creating symlinks requires an optional OS privilege on Windows.
        }
        var resolver = new FileSecretResolver(directory.Root);
        var resolution = await resolver.ResolveAsync(Reference(SecretReferenceKind.File, "link.txt"));
        Assert.Equal(SecretResolutionFailure.Invalid, resolution.Failure);
    }

    [Fact]
    public async Task HostSecretDispatcher_MapsConfiguredResolversAndUnavailableResolvers()
    {
        var captured = default(CertificateMaterialRequest);
        var provider = new StubCertificateMaterialProvider(request =>
        {
            captured = request;
            return CertificateMaterialResult.Failure(HostErrorCodes.CertificateProviderFailed, "$.certificate", "Captured.");
        });
        var environment = new InMemorySecretResolver().AddEnvironment("host-env", "synthetic-env-value");
        var file = new InMemorySecretResolver().AddFile("host-file", "synthetic-file-value");
        var config = HostConfigJson.Parse(HostConfigJson.SelfSigned());
        var created = await ServerHost.CreateAsync(config, new ServerHostOptions
        {
            EnvironmentSecretResolver = environment,
            FileSecretResolver = file,
            CertificateMaterialProvider = provider,
        });
        Assert.NotNull(captured);
        var env = await captured!.ResolveSecretAsync(
            Reference(SecretReferenceKind.Environment, "host-env"), CancellationToken.None);
        var fileResolution = await captured.ResolveSecretAsync(
            Reference(SecretReferenceKind.File, "host-file"), CancellationToken.None);
        var store = await captured.ResolveSecretAsync(
            Reference(SecretReferenceKind.Store, "store-name"), CancellationToken.None);

        Assert.Equal("synthetic-env-value", env.Value.Reveal());
        Assert.Equal("synthetic-file-value", fileResolution.Value.Reveal());
        Assert.Equal(SecretResolutionFailure.UnsupportedKind, store.Failure);
    }

    [Fact]
    public async Task HostSecretDispatcher_ReportsNotConfiguredAndMapsThrowingResolverToUnavailable()
    {
        var captured = new List<CertificateMaterialRequest>();
        var provider = new StubCertificateMaterialProvider(request =>
        {
            captured.Add(request);
            return CertificateMaterialResult.Failure(HostErrorCodes.CertificateProviderFailed, "$.certificate", "Captured.");
        });
        var config = HostConfigJson.Parse(HostConfigJson.SelfSigned());
        await ServerHost.CreateAsync(config, new ServerHostOptions
        {
            EnvironmentSecretResolver = null,
            FileSecretResolver = null,
            CertificateMaterialProvider = provider,
        });
        var unconfigured = captured[0];
        Assert.Equal(SecretResolutionFailure.ResolverNotConfigured, (await unconfigured.ResolveSecretAsync(
            Reference(SecretReferenceKind.Environment, "host-env"), CancellationToken.None)).Failure);
        Assert.Equal(SecretResolutionFailure.ResolverNotConfigured, (await unconfigured.ResolveSecretAsync(
            Reference(SecretReferenceKind.File, "host-file"), CancellationToken.None)).Failure);

        await ServerHost.CreateAsync(config, new ServerHostOptions
        {
            EnvironmentSecretResolver = new ThrowingEnvironmentSecretResolver(),
            FileSecretResolver = new ThrowingFileSecretResolver(),
            CertificateMaterialProvider = provider,
        });
        var throwing = captured[1];
        Assert.Equal(SecretResolutionFailure.Unavailable, (await throwing.ResolveSecretAsync(
            Reference(SecretReferenceKind.Environment, "host-env"), CancellationToken.None)).Failure);
        Assert.Equal(SecretResolutionFailure.Unavailable, (await throwing.ResolveSecretAsync(
            Reference(SecretReferenceKind.File, "host-file"), CancellationToken.None)).Failure);
    }

    private sealed class ThrowingEnvironmentSecretResolver : IEnvironmentSecretResolver
    {
        public ValueTask<SecretResolution> ResolveAsync(SecretReference reference, CancellationToken cancellationToken = default)
            => throw new InvalidOperationException("SYNTHETIC_SECRET_SENTINEL");
    }

    private sealed class ThrowingFileSecretResolver : IFileSecretResolver
    {
        public ValueTask<SecretResolution> ResolveAsync(SecretReference reference, CancellationToken cancellationToken = default)
            => throw new InvalidOperationException("SYNTHETIC_SECRET_SENTINEL");
    }
}
