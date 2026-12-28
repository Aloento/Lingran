using System.Text.Json.Nodes;
using TsubasaSharp.V1.Config;

namespace TsubasaSharp.V1.ServerHost.Tests;

public sealed class ServerHostConfigurationLoaderTests
{
    [Fact]
    public async Task LoadAsync_ValidDocument_ReturnsConfiguration()
    {
        using var directory = new TestDirectory();
        var path = HostConfigJson.Write(directory, HostConfigJson.SelfSigned());

        var result = await ServerHostConfigurationLoader.LoadAsync(path);

        Assert.True(result.IsValid);
        Assert.NotNull(result.Configuration);
        Assert.Empty(result.Diagnostics);
        Assert.Equal(1, result.Configuration!.Version);
        Assert.Equal("cover.example", Assert.Single(result.Configuration.Domains));
        Assert.Equal(18443, Assert.Single(result.Configuration.Listeners).Port);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("   ")]
    public async Task LoadAsync_MissingExplicitPath_IsRejectedWithoutSearching(string? path)
    {
        var result = await ServerHostConfigurationLoader.LoadAsync(path);

        Assert.False(result.IsValid);
        Assert.Null(result.Configuration);
        var diagnostic = Assert.Single(result.Diagnostics);
        Assert.Equal(HostErrorCodes.ConfigFilePathRequired, diagnostic.Code);
        Assert.Equal("$", diagnostic.Path);
    }

    [Fact]
    public async Task LoadAsync_NonexistentFile_ReportsNotFoundWithoutThePath()
    {
        using var directory = new TestDirectory();
        var path = Path.Combine(directory.Root, "sensitive-config-sentinel.json");

        var result = await ServerHostConfigurationLoader.LoadAsync(path);

        Assert.False(result.IsValid);
        var diagnostic = Assert.Single(result.Diagnostics);
        Assert.Equal(HostErrorCodes.ConfigFileNotFound, diagnostic.Code);
        Assert.Equal("$", diagnostic.Path);
        Assert.DoesNotContain("sensitive-config-sentinel", diagnostic.Message, StringComparison.Ordinal);
        Assert.DoesNotContain(directory.Root, diagnostic.Message, StringComparison.Ordinal);
        Assert.DoesNotContain(path, diagnostic.ToString(), StringComparison.Ordinal);
    }

    [Fact]
    public async Task LoadAsync_DirectoryPath_ReportsUnreadableWithoutThePath()
    {
        using var directory = new TestDirectory();
        var path = Path.Combine(directory.Root, "sensitive-config-directory");
        Directory.CreateDirectory(path);

        var result = await ServerHostConfigurationLoader.LoadAsync(path);

        Assert.False(result.IsValid);
        var diagnostic = Assert.Single(result.Diagnostics);
        Assert.Equal(HostErrorCodes.ConfigFileUnreadable, diagnostic.Code);
        Assert.DoesNotContain("sensitive-config-directory", diagnostic.ToString(), StringComparison.Ordinal);
    }

    [Fact]
    public async Task LoadAsync_ExclusivelyLockedFile_ReportsUnreadableWithoutThePath()
    {
        if (!OperatingSystem.IsWindows()) return;
        using var directory = new TestDirectory();
        var path = HostConfigJson.Write(directory, HostConfigJson.SelfSigned());
        using var locked = new FileStream(path, FileMode.Open, FileAccess.ReadWrite, FileShare.None);

        var result = await ServerHostConfigurationLoader.LoadAsync(path);

        Assert.False(result.IsValid);
        var diagnostic = Assert.Single(result.Diagnostics);
        Assert.Equal(HostErrorCodes.ConfigFileUnreadable, diagnostic.Code);
        Assert.DoesNotContain(path, diagnostic.ToString(), StringComparison.Ordinal);
    }

    [Fact]
    public async Task LoadAsync_OversizedDocument_ReportsTooLargeWithoutThePath()
    {
        using var directory = new TestDirectory();
        var path = directory.WriteText("oversized.json", new string(' ', ConfigLimits.MaxDocumentBytes + 1));

        var result = await ServerHostConfigurationLoader.LoadAsync(path);

        Assert.False(result.IsValid);
        var diagnostic = Assert.Single(result.Diagnostics);
        Assert.Equal(HostErrorCodes.ConfigFileTooLarge, diagnostic.Code);
        Assert.Equal("$", diagnostic.Path);
        Assert.DoesNotContain(path, diagnostic.ToString(), StringComparison.Ordinal);
    }

    [Fact]
    public async Task LoadAsync_InvalidJson_IsRejectedWithoutLeakingTheDocument()
    {
        using var directory = new TestDirectory();
        var path = directory.WriteText("broken.json", "{ \"secret\": \"not-real-but-keep-out-of-diagnostics\" ");

        var result = await ServerHostConfigurationLoader.LoadAsync(path);

        Assert.False(result.IsValid);
        Assert.Null(result.Configuration);
        Assert.NotEmpty(result.Diagnostics);
        Assert.All(result.Diagnostics, diagnostic =>
            Assert.DoesNotContain("not-real-but-keep-out-of-diagnostics", diagnostic.ToString(), StringComparison.Ordinal));
        Assert.All(result.Diagnostics, diagnostic => Assert.False(string.IsNullOrEmpty(diagnostic.Code)));
    }

    [Fact]
    public async Task LoadAsync_UnknownProperty_IsRejected()
    {
        using var directory = new TestDirectory();
        var document = HostConfigJson.SelfSigned();
        document["unexpectedSetting"] = true;
        var path = HostConfigJson.Write(directory, document);

        var result = await ServerHostConfigurationLoader.LoadAsync(path);

        Assert.False(result.IsValid);
        Assert.NotEmpty(result.Diagnostics);
    }

    [Fact]
    public async Task LoadAsync_UnacknowledgedSelfSigned_IsRejectedByValidation()
    {
        using var directory = new TestDirectory();
        var path = HostConfigJson.Write(directory, HostConfigJson.SelfSigned(acknowledgeRisk: false));

        var result = await ServerHostConfigurationLoader.LoadAsync(path);

        Assert.False(result.IsValid);
        var diagnostic = Assert.Single(result.Diagnostics);
        Assert.Equal(HostErrorCodes.SelfSignedNotAcknowledged, diagnostic.Code);
        Assert.Equal("$.certificate.acknowledgeRisk", diagnostic.Path);
        Assert.Contains("acknowledgeRisk", diagnostic.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task LoadAsync_PreCancelledToken_ThrowsOperationCanceled()
    {
        using var directory = new TestDirectory();
        var path = HostConfigJson.Write(directory, HostConfigJson.SelfSigned());
        using var cancellation = new CancellationTokenSource();
        cancellation.Cancel();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
            ServerHostConfigurationLoader.LoadAsync(path, cancellation.Token));
    }

    [Fact]
    public async Task LoadAsync_EmptyFile_IsRejected()
    {
        using var directory = new TestDirectory();
        var path = directory.WriteText("empty.json", string.Empty);

        var result = await ServerHostConfigurationLoader.LoadAsync(path);

        Assert.False(result.IsValid);
        Assert.NotEmpty(result.Diagnostics);
    }
}
