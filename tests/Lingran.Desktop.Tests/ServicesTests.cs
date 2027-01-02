using System.Text;
using Lingran.Config;
using Lingran.Desktop.Core.Services;
using Lingran.Diagnostics;
using Lingran.Nodes;

namespace Lingran.Desktop.Tests;

public sealed class ClientConfigValidationServiceTests
{
    private readonly ClientConfigValidationService _service = new();

    [Fact]
    public void Valid_document_returns_real_summary_and_core_redacted_output()
    {
        ClientConfigValidation result = _service.Validate(DesktopFixtures.ClientJson);

        Assert.True(result.IsValid);
        Assert.Empty(result.Diagnostics);
        ClientConfigSummary summary = Assert.IsType<ClientConfigSummary>(result.Summary);
        Assert.Equal(2, summary.NodeCount);
        Assert.Equal(1, summary.PoolCount);
        Assert.Equal("primary", summary.DefaultPool);
        Assert.Contains("baseline", summary.RuleSetIds);
        Assert.Equal("127.0.0.1", summary.LocalProxyBind);
        Assert.Equal(7890, summary.LocalProxyPort);
        Assert.Equal(TunMode.Disabled, summary.TunMode);
        Assert.False(summary.SystemProxyEnabled);
        Assert.False(summary.LanShareEnabled);
        ClientPoolSummary pool = Assert.Single(summary.Pools);
        Assert.Equal("primary", pool.Id);
        Assert.Equal(ExitSelectorKind.Auto, pool.Selector);
        Assert.Equal(2, pool.Members.Count);

        string redacted = Assert.IsType<string>(result.RedactedJson);
        Assert.DoesNotContain(DesktopFixtures.CredentialHandle, redacted, StringComparison.Ordinal);
        Assert.Contains("\"name\": \"***\"", redacted, StringComparison.Ordinal);
        Assert.Contains("\"redacted\": true", redacted, StringComparison.Ordinal);
        Assert.DoesNotContain(DesktopFixtures.CredentialHandle, result.ToString(), StringComparison.Ordinal);
        Assert.False(_service.Validate(redacted).IsValid);
    }

    [Fact]
    public void Invalid_document_returns_only_fixed_diagnostics_and_never_echoes_the_secret_handle()
    {
        ClientConfigValidation result = _service.Validate(DesktopFixtures.InvalidJsonWithSecretEcho);

        Assert.False(result.IsValid);
        Assert.Null(result.Summary);
        Assert.Null(result.RedactedJson);
        Assert.NotEmpty(result.Diagnostics);
        string rendered = string.Join("\n", result.Diagnostics.Select(d => d.ToString() + " " + d.Message));
        Assert.DoesNotContain(DesktopFixtures.CredentialHandle, rendered, StringComparison.Ordinal);
        Assert.DoesNotContain(DesktopFixtures.CredentialHandle, result.ToString(), StringComparison.Ordinal);
    }

    [Fact]
    public void Whitespace_only_input_is_rejected_without_throwing()
    {
        ClientConfigValidation result = _service.Validate("   ");

        Assert.False(result.IsValid);
        Assert.Null(result.Summary);
        Assert.Null(result.RedactedJson);
        Assert.NotEmpty(result.Diagnostics);
    }
}

public sealed class LocalConfigFileSourceTests
{
    private readonly LocalConfigFileSource _source = new();

    [Fact]
    public async Task Valid_bom_file_returns_stripped_text_and_file_name()
    {
        using TempDirectory temp = new();
        string path = temp.Combine("client.json");
        await File.WriteAllTextAsync(path, DesktopFixtures.ClientJson, new UTF8Encoding(encoderShouldEmitUTF8Identifier: true));

        ConfigFileReadResult result = await _source.ReadAsync(path);

        Assert.True(result.IsSuccess);
        Assert.Equal(ConfigFileError.None, result.Error);
        Assert.Equal(DesktopFixtures.ClientJson, result.Text);
        Assert.Equal("client.json", result.FileName);
    }

    [Fact]
    public async Task Null_empty_and_whitespace_paths_are_empty_path_errors()
    {
        foreach (string? path in new string?[] { null, "", "   " })
        {
            ConfigFileReadResult result = await _source.ReadAsync(path);
            Assert.False(result.IsSuccess);
            Assert.Equal(ConfigFileError.EmptyPath, result.Error);
            Assert.Null(result.Text);
            Assert.Null(result.FileName);
        }
    }

    [Fact]
    public async Task Missing_file_is_not_found_without_creating_a_file()
    {
        using TempDirectory temp = new();
        string path = temp.Combine("absent.json");

        ConfigFileReadResult result = await _source.ReadAsync(path);

        Assert.False(result.IsSuccess);
        Assert.Equal(ConfigFileError.NotFound, result.Error);
        Assert.False(File.Exists(path));
    }

    [Fact]
    public async Task Invalid_utf8_bytes_are_reported_as_not_utf8()
    {
        using TempDirectory temp = new();
        string path = temp.Combine("invalid.json");
        await File.WriteAllBytesAsync(path, [0xC3, 0x28, 0x41]);

        ConfigFileReadResult result = await _source.ReadAsync(path);

        Assert.False(result.IsSuccess);
        Assert.Equal(ConfigFileError.NotUtf8, result.Error);
    }

    [Fact]
    public async Task Oversized_file_is_rejected_by_the_config_size_limit()
    {
        using TempDirectory temp = new();
        string path = temp.Combine("too-large.json");
        await File.WriteAllBytesAsync(path, new byte[ConfigLimits.MaxDocumentBytes + 1]);

        ConfigFileReadResult result = await _source.ReadAsync(path);

        Assert.False(result.IsSuccess);
        Assert.Equal(ConfigFileError.TooLarge, result.Error);
    }

    [Fact]
    public async Task Cancelled_read_throws_cancellation()
    {
        using TempDirectory temp = new();
        string path = temp.Combine("client.json");
        await File.WriteAllTextAsync(path, DesktopFixtures.ClientJson);
        using CancellationTokenSource cancellation = new();
        cancellation.Cancel();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => _source.ReadAsync(path, cancellation.Token));
    }
}

public sealed class LocalSnapshotDirectorySourceTests
{
    [Fact]
    public async Task Missing_directory_is_an_empty_success_and_is_not_created()
    {
        using TempDirectory temp = new();
        string directory = temp.Combine("absent");
        LocalSnapshotDirectorySource source = new(directory);

        SnapshotLoadResult result = await source.ReadAsync();

        Assert.True(result.IsSuccess);
        Assert.Null(result.ErrorCode);
        Assert.Empty(result.Snapshots);
        Assert.False(Directory.Exists(directory));
        Assert.Equal(Path.GetFullPath(directory), source.DirectoryPath);
    }

    [Fact]
    public async Task Reads_real_confirmed_snapshots_from_the_local_store()
    {
        using TempDirectory temp = new();
        string directory = DesktopFixtures.CreateTempSnapshotDirectory(temp, 2);
        LocalSnapshotDirectorySource source = new(directory);

        SnapshotLoadResult result = await source.ReadAsync();

        Assert.True(result.IsSuccess);
        Assert.Null(result.ErrorCode);
        Assert.Equal(new[] { 1, 2 }, result.Snapshots.Select(snapshot => snapshot.Sequence).ToArray());
        Assert.Equal(2, result.Snapshots[1].Manifest.Count);
        Assert.Equal("rev-1", result.Snapshots[1].PolicyBinding?.Revision);
    }

    [Fact]
    public async Task Corrupt_snapshot_file_returns_corrupt_failure_code()
    {
        using TempDirectory temp = new();
        string directory = DesktopFixtures.CreateTempSnapshotDirectory(temp, 1);
        string snapshotFile = Assert.Single(Directory.GetFiles(directory, "snapshot-*.json"));
        await File.WriteAllTextAsync(snapshotFile, "not a snapshot");

        SnapshotLoadResult result = await new LocalSnapshotDirectorySource(directory).ReadAsync();

        Assert.False(result.IsSuccess);
        Assert.Equal("corrupt", result.ErrorCode);
        Assert.Empty(result.Snapshots);
    }

    [Fact]
    public async Task Path_that_is_a_file_returns_io_error()
    {
        using TempDirectory temp = new();
        string path = temp.Combine("not-a-directory");
        await File.WriteAllTextAsync(path, "content");

        SnapshotLoadResult result = await new LocalSnapshotDirectorySource(path).ReadAsync();

        Assert.False(result.IsSuccess);
        Assert.Equal("io_error", result.ErrorCode);
        Assert.Empty(result.Snapshots);
    }
}

public sealed class LingranImportPreviewServiceTests
{
    private readonly LingranImportPreviewService _service = new();

    [Fact]
    public void Valid_manifest_maps_every_non_secret_node_field_and_region_count()
    {
        LingranImportPreview preview = _service.Preview(DesktopFixtures.SampleManifestJson());

        Assert.True(preview.IsSuccess);
        Assert.Equal(LingranImportKind.Manifest, preview.Kind);
        Assert.Null(preview.ErrorCode);
        Assert.Null(preview.ErrorPath);
        Assert.Equal(2, preview.NodeCount);
        Assert.Equal(2, preview.RegionGroupCount);
        Assert.Equal(0, preview.HiddenCredentialCount);
        LingranImportNode first = preview.Nodes[0];
        Assert.Equal("node-a", first.Id);
        Assert.Equal("Frankfurt One", first.DisplayName);
        Assert.Equal("eu-west", first.Region);
        Assert.Equal("node-a.example.test", first.Host);
        Assert.Equal(443, first.Port);
        Assert.Equal("node-a.example.test", first.ServerName);
        Assert.Equal(new[] { "quic", "tls-tcp" }, first.Carriers);
        Assert.Equal("cred-main", first.CredentialId);
        LingranImportNode second = preview.Nodes[1];
        Assert.Null(second.ServerName);
        Assert.Equal(8443, second.Port);
        Assert.Equal(new[] { "tcp" }, second.Carriers);
    }

    [Fact]
    public void Valid_config_counts_hidden_credentials_and_never_exposes_the_token()
    {
        string json = DesktopFixtures.SampleConfigJson(out string token);
        LingranImportPreview preview = _service.Preview(json);

        Assert.True(preview.IsSuccess);
        Assert.Equal(LingranImportKind.Config, preview.Kind);
        Assert.Equal(2, preview.NodeCount);
        Assert.Equal(2, preview.RegionGroupCount);
        Assert.Equal(1, preview.HiddenCredentialCount);
        string rendered = preview + "\n" + string.Join("\n", preview.Nodes.Select(node => node.ToString()));
        Assert.DoesNotContain(token, rendered, StringComparison.Ordinal);
        Assert.DoesNotContain("token", rendered, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void Empty_input_returns_empty_input_failure_without_feedback_values()
    {
        LingranImportPreview preview = _service.Preview("   \n\t");

        Assert.False(preview.IsSuccess);
        Assert.Equal("empty_input", preview.ErrorCode);
        Assert.Null(preview.ErrorPath);
        Assert.Null(preview.Kind);
        Assert.Empty(preview.Nodes);
        Assert.Equal(0, preview.NodeCount);
        Assert.Equal(0, preview.RegionGroupCount);
        Assert.Equal(0, preview.HiddenCredentialCount);
    }

    [Fact]
    public void Oversized_input_is_rejected_before_parsing()
    {
        string oversized = new('a', LingranLimits.MaxDocumentBytes + 1);

        LingranImportPreview preview = _service.Preview(oversized);

        Assert.False(preview.IsSuccess);
        Assert.Equal("too_large", preview.ErrorCode);
        Assert.Empty(preview.Nodes);
    }

    [Fact]
    public void Unsupported_format_returns_fixed_code_and_path_and_never_echoes_input()
    {
        string document = "{\"format\":\"" + DesktopFixtures.CredentialHandle + "\",\"version\":1}";

        LingranImportPreview preview = _service.Preview(document);

        Assert.False(preview.IsSuccess);
        Assert.Equal("unsupported_format", preview.ErrorCode);
        Assert.Equal("$.format", preview.ErrorPath);
        Assert.Empty(preview.Nodes);
        Assert.DoesNotContain(DesktopFixtures.CredentialHandle, preview.ToString(), StringComparison.Ordinal);
    }

    [Fact]
    public void Null_document_is_a_programming_error()
    {
        Assert.Throws<ArgumentNullException>(() => _service.Preview(null!));
    }
}

public sealed class DiagnosticStatusServiceTests
{
    [Fact]
    public void Default_catalog_is_an_inspection_only_snapshot_with_no_registered_probes()
    {
        DiagnosticStatusSnapshot status = new DiagnosticStatusService(DiagnosticRegistry.CreateDefault()).GetStatus();

        Assert.Equal(25, status.DefinitionCount);
        Assert.Equal(0, status.ProbeCount);
        Assert.Equal(25, status.Checks.Count);
        Assert.Equal(11, status.Checks.Count(check => check.Group == DiagnosticCheckGroup.Configuration));
        Assert.Equal(14, status.Checks.Count(check => check.Group == DiagnosticCheckGroup.Network));
        Assert.Equal(25, status.Checks.Select(check => check.Id).Distinct().Count());
        Assert.All(status.Checks, check =>
        {
            Assert.False(check.HasProbe);
            Assert.False(string.IsNullOrWhiteSpace(check.Id));
            Assert.False(string.IsNullOrWhiteSpace(check.TitleKey));
            Assert.False(string.IsNullOrWhiteSpace(check.ClaimKey));
            Assert.False(string.IsNullOrWhiteSpace(check.RemediationKey));
        });
    }
}
