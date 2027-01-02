using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using Lingran.Config;
using Lingran.Mobile.Core.Configuration;
using Lingran.Mobile.Core.Import;
using Xunit;

namespace Lingran.Mobile.Core.Tests;

public sealed class MobileConfigImportTests
{
    private sealed class TempDirectory : IDisposable
    {
        public string Root { get; } = Path.Combine(Path.GetTempPath(), "lingran-mobile-import-" + Guid.NewGuid().ToString("N"));

        public TempDirectory() => Directory.CreateDirectory(Root);

        public string Combine(string name) => Path.Combine(Root, name.Replace('/', Path.DirectorySeparatorChar));

        public void Dispose()
        {
            try { Directory.Delete(Root, recursive: true); } catch (Exception) { }
        }
    }

    private static string MobileConfig(
        string endpoint = "https://127.0.0.1:4433/lingran",
        string? serverName = "edge.test",
        string kind = "environment",
        string name = "MOBILE_VPN_TOKEN",
        bool includeCredential = true,
        string? tunJson = "{ \"mode\": \"full\" }",
        string? extraTopLevel = null,
        string? quicStreamJson = null,
        string? policyRulesJson = null)
    {
        var nodeFields = new List<string>
        {
            "\"id\": \"edge-a\"",
            "\"endpoint\": " + JsonSerializer.Serialize(endpoint),
            "\"name\": \"Edge A\"",
        };
        if (serverName is not null) nodeFields.Add("\"serverName\": " + JsonSerializer.Serialize(serverName));
        if (includeCredential)
        {
            nodeFields.Add("\"credential\": { \"kind\": \"" + kind + "\", \"name\": " + JsonSerializer.Serialize(name) + " }");
        }
        string tunField = tunJson is null ? string.Empty : ", \"tun\": " + tunJson;
        string quicStreamField = quicStreamJson is null ? string.Empty : ", \"quicStream\": " + quicStreamJson;
        string rulesField = policyRulesJson is null ? string.Empty : ", \"rulesVersion\": 1, \"rules\": " + policyRulesJson;
        string extraField = string.IsNullOrEmpty(extraTopLevel) ? string.Empty : ", " + extraTopLevel;
        return "{\n" +
               "  \"version\": 1,\n" +
               "  \"nodes\": [{\n    " + string.Join(",\n    ", nodeFields) + "\n  }],\n" +
               "  \"pools\": [{ \"id\": \"primary\", \"members\": [\"edge-a\"], \"selector\": \"auto\" }],\n" +
               "  \"policy\": { \"defaultPool\": \"primary\"" + rulesField + " }" +
               tunField + quicStreamField + extraField + "\n" +
               "}";
    }

    private static string CertificatePem(X509Certificate2 certificate) =>
        PemEncoding.WriteString("CERTIFICATE", certificate.RawData) + "\n";

    private static string Describe(MobileConfigPreview preview) =>
        string.Join(" | ", preview.Diagnostics.Select(d => d.Code + "@" + d.Path + ": " + d.Message));

    private static string Describe(MobileTrustRootPreview preview) =>
        string.Join(" | ", preview.Diagnostics.Select(d => d.Code + "@" + d.Path + ": " + d.Message));

    [Fact]
    public void Valid_standard_document_previews_summary_without_l3_section()
    {
        string json = MobileConfig();
        MobileConfigPreview preview = MobileConfigImporter.PreviewConfig(json);

        Assert.True(preview.IsValid, Describe(preview));
        Assert.NotNull(preview.Summary);
        MobileConfigSummary summary = preview.Summary!;
        Assert.Equal(1, summary.NodeCount);
        Assert.Equal(1, summary.PoolCount);
        Assert.Equal("edge-a", summary.PrimaryNodeId);
        Assert.Equal("127.0.0.1", summary.EndpointHost);
        Assert.Equal(4433, summary.Port);
        Assert.False(summary.HasPolicyRules);
        Assert.Empty(preview.Diagnostics);
        Assert.True(MobileConfigImporter.PreviewConfig("\uFEFF" + json).IsValid);

        // The VPN always runs full-tunnel on mobile; tun may be disabled or full in the document.
        Assert.True(MobileConfigImporter.PreviewConfig(MobileConfig(tunJson: null)).IsValid);
        Assert.True(MobileConfigImporter.PreviewConfig(MobileConfig(tunJson: "{ \"mode\": \"disabled\" }")).IsValid);
        MobileConfigPreview split = MobileConfigImporter.PreviewConfig(MobileConfig(tunJson: "{ \"mode\": \"split\", \"routes\": [\"10.0.0.0/8\"] }"));
        Assert.False(split.IsValid);
        Assert.Equal("mobile.config.tun_split_unsupported", Assert.Single(split.Diagnostics).Code);
    }

    [Fact]
    public void Preview_rejects_removed_l3_http3Exit_and_u2Look_fields_with_explicit_messages()
    {
        MobileConfigPreview legacyL3 = MobileConfigImporter.PreviewConfig(MobileConfig(extraTopLevel: "\"l3\": { \"nodeId\": \"edge-a\" }"));
        Assert.False(legacyL3.IsValid);
        MobileImportDiagnostic l3 = Assert.Single(legacyL3.Diagnostics);
        Assert.Equal("mobile.config.legacy_field", l3.Code);
        Assert.Equal("$.l3", l3.Path);
        Assert.Contains("l3 section has been removed", l3.Message, StringComparison.Ordinal);

        MobileConfigPreview h3 = MobileConfigImporter.PreviewConfig(MobileConfig(quicStreamJson: "{ \"profile\": \"http3Exit\" }"));
        Assert.False(h3.IsValid);
        MobileImportDiagnostic http3 = Assert.Single(h3.Diagnostics);
        Assert.Equal("mobile.config.legacy_field", http3.Code);
        Assert.Contains("http3Exit", http3.Message, StringComparison.Ordinal);
        Assert.Contains("streamCore", http3.Message, StringComparison.Ordinal);

        MobileConfigPreview u2 = MobileConfigImporter.PreviewConfig(MobileConfig(quicStreamJson: "{ \"lookProfile\": \"u2Look\" }"));
        Assert.False(u2.IsValid);
        Assert.Contains(u2.Diagnostics, d => d.Code == "mobile.config.legacy_field");

        MobileConfigPreview legacyValue = MobileConfigImporter.PreviewConfig(MobileConfig(extraTopLevel: "\"note\": \"http3Exit\""));
        Assert.False(legacyValue.IsValid);
        Assert.Equal("mobile.config.legacy_field", Assert.Single(legacyValue.Diagnostics).Code);
    }

    [Fact]
    public void Preview_rejects_oversized_non_utf8_unknown_fields_and_never_echoes_values()
    {
        MobileConfigPreview oversized = MobileConfigImporter.PreviewConfig(new string('a', ConfigLimits.MaxDocumentBytes + 1));
        Assert.False(oversized.IsValid);
        Assert.Equal(ConfigErrorCodes.DocumentTooLarge, Assert.Single(oversized.Diagnostics).Code);

        MobileConfigPreview badUtf16 = MobileConfigImporter.PreviewConfig("{\"version\":1,\"note\":\"\uD800\"}");
        Assert.False(badUtf16.IsValid);
        Assert.Equal("mobile.import.error.not_utf8", Assert.Single(badUtf16.Diagnostics).Code);

        MobileConfigPreview badUtf8 = MobileConfigImporter.PreviewConfig(new byte[] { 0x7B, 0xFF, 0x7D });
        Assert.False(badUtf8.IsValid);
        Assert.Equal("mobile.import.error.not_utf8", Assert.Single(badUtf8.Diagnostics).Code);

        // privacy-scan: allow-next-line secret.assignment reason="Synthetic negative-test sentinel used only to prove config import rejects unknown fields and never echoes it"
        const string secretValue = "import-secret-value-must-not-echo";
        string withUnknown = MobileConfig(extraTopLevel: "\"authToken\": \"" + secretValue + "\"");
        MobileConfigPreview unknown = MobileConfigImporter.PreviewConfig(withUnknown);
        Assert.False(unknown.IsValid);
        Assert.Contains(unknown.Diagnostics, d => d.Code == ConfigErrorCodes.UnknownField);
        Assert.DoesNotContain(secretValue, Describe(unknown));
    }

    [Fact]
    public void Preview_rejects_store_and_missing_credentials_and_accepts_file_env_and_carrier_profiles()
    {
        MobileConfigPreview store = MobileConfigImporter.PreviewConfig(MobileConfig(kind: "store"));
        Assert.False(store.IsValid);
        Assert.Equal("mobile.config.credential_unsupported", Assert.Single(store.Diagnostics).Code);

        MobileConfigPreview missingCredential = MobileConfigImporter.PreviewConfig(MobileConfig(includeCredential: false));
        Assert.False(missingCredential.IsValid);
        Assert.Equal("mobile.config.credential_missing", Assert.Single(missingCredential.Diagnostics).Code);

        Assert.True(MobileConfigImporter.PreviewConfig(MobileConfig(kind: "file", name: "edge-a.token")).IsValid);
        Assert.True(MobileConfigImporter.PreviewConfig(MobileConfig(quicStreamJson: "{ \"profile\": \"tlsTcp\" }")).IsValid);
        Assert.True(MobileConfigImporter.PreviewConfig(MobileConfig(quicStreamJson: "{ \"profile\": \"streamCore\", \"tcpFallback\": true, \"fastTcpFallback\": false }")).IsValid);

        string withRules = MobileConfig(policyRulesJson: "[{ \"id\": \"block-test\", \"match\": { \"domainSuffix\": [\"blocked.example\"] }, \"action\": \"block\" }]");
        MobileConfigPreview rules = MobileConfigImporter.PreviewConfig(withRules);
        Assert.True(rules.IsValid, Describe(rules));
        Assert.True(rules.Summary!.HasPolicyRules);
    }

    [Fact]
    public void Trust_root_preview_requires_only_valid_certificate_blocks_within_limits()
    {
        using MobileSyntheticCertificate certificates = MobileSyntheticCertificate.Create("edge.test");
        string pem = CertificatePem(certificates.Root);

        MobileTrustRootPreview valid = MobileConfigImporter.PreviewTrustRoots(Encoding.UTF8.GetBytes(pem));
        Assert.True(valid.IsValid, Describe(valid));
        Assert.Equal(1, valid.CertificateCount);
        Assert.True(MobileConfigImporter.PreviewTrustRoots(Encoding.UTF8.GetPreamble().Concat(Encoding.UTF8.GetBytes(pem)).ToArray()).IsValid);
        Assert.True(MobileConfigImporter.PreviewTrustRoots(pem).IsValid);

        MobileTrustRootPreview empty = MobileConfigImporter.PreviewTrustRoots(string.Empty);
        Assert.False(empty.IsValid);
        Assert.Equal("mobile.trust_root_invalid", Assert.Single(empty.Diagnostics).Code);

        string privateKey = PemEncoding.WriteString("PRIVATE KEY", new byte[32]);
        Assert.False(MobileConfigImporter.PreviewTrustRoots(privateKey).IsValid);
        Assert.False(MobileConfigImporter.PreviewTrustRoots("prefix\n" + pem).IsValid);
        Assert.False(MobileConfigImporter.PreviewTrustRoots(pem + "suffix").IsValid);
        Assert.False(MobileConfigImporter.PreviewTrustRoots(Encoding.UTF8.GetBytes(pem + privateKey)).IsValid);
        Assert.False(MobileConfigImporter.PreviewTrustRoots(string.Concat(Enumerable.Repeat(pem, 33))).IsValid);
        Assert.False(MobileConfigImporter.PreviewTrustRoots(new byte[] { 0xFF, 0xFE }).IsValid);

        MobileTrustRootPreview tooLarge = MobileConfigImporter.PreviewTrustRoots(new byte[MobileClientFiles.MaxTrustRootBytes + 1]);
        Assert.False(tooLarge.IsValid);
        Assert.Equal("mobile.trust_root_too_large", Assert.Single(tooLarge.Diagnostics).Code);
    }

    [Fact]
    public async Task Store_atomically_writes_valid_config_and_trust_roots_and_keeps_old_files_on_failure()
    {
        using var temp = new TempDirectory();
        MobileClientConfigPaths paths = MobileClientConfigPaths.FromDirectory(temp.Combine("files"));
        var store = new MobileConfigImportStore(paths.ConfigPath, paths.TrustRootPath);
        string config = MobileConfig();

        MobileImportWriteResult first = await store.ImportConfigAsync("\uFEFF" + config);
        Assert.True(first.IsSuccess);
        Assert.Equal(config, await File.ReadAllTextAsync(store.ConfigPath));
        Assert.True(File.Exists(store.ConfigPath));
        Assert.Equal("client.json", Path.GetFileName(store.ConfigPath));
        Assert.Equal("trust-roots.pem", Path.GetFileName(store.TrustRootPath));
        Assert.False(Directory.Exists(Path.Combine(temp.Combine("files"), "secrets")));

        const string replacement = "{ \"version\": 1, \"broken\": true }";
        MobileImportWriteResult rejected = await store.ImportConfigAsync(replacement);
        Assert.False(rejected.IsSuccess);
        Assert.NotEmpty(rejected.Diagnostics);
        Assert.Equal(config, await File.ReadAllTextAsync(store.ConfigPath));

        using MobileSyntheticCertificate certificates = MobileSyntheticCertificate.Create("edge.test");
        byte[] pemBytes = Encoding.UTF8.GetBytes(CertificatePem(certificates.Root));
        Assert.True((await store.ImportTrustRootsAsync(pemBytes)).IsSuccess);
        Assert.Equal(pemBytes, await File.ReadAllBytesAsync(store.TrustRootPath));
        MobileImportWriteResult badRoots = await store.ImportTrustRootsAsync(Encoding.UTF8.GetBytes("not a pem"));
        Assert.False(badRoots.IsSuccess);
        Assert.Equal(pemBytes, await File.ReadAllBytesAsync(store.TrustRootPath));

        string directory = Path.GetDirectoryName(store.ConfigPath)!;
        Assert.Empty(Directory.GetFiles(directory, "*.tmp"));
        Assert.Equal(2, Directory.GetFiles(directory).Length);
        Assert.False(Directory.Exists(Path.Combine(directory, "secrets")));
    }

    [Fact]
    public async Task Store_write_failure_preserves_previous_content_and_cleans_temporary_files()
    {
        using var temp = new TempDirectory();
        string directory = temp.Combine("files");
        Directory.CreateDirectory(directory);
        string configPath = Path.Combine(directory, "client.json");
        await File.WriteAllTextAsync(configPath, "old-content");
        var store = new MobileConfigImportStore(configPath, Path.Combine(directory, "trust-roots.pem"));

        Directory.CreateDirectory(Path.Combine(directory, "blocked"));
        var blockedStore = new MobileConfigImportStore(
            Path.Combine(directory, "blocked"), Path.Combine(directory, "blocked-trust.pem"));
        MobileImportWriteResult blocked = await blockedStore.ImportConfigAsync(MobileConfig());
        Assert.False(blocked.IsSuccess);
        Assert.Equal("mobile.import.write_failed", blocked.Diagnostics[0].Code);
        Assert.Empty(Directory.GetFiles(directory, "*.tmp"));
        Assert.Equal("old-content", await File.ReadAllTextAsync(configPath));

        MobileImportWriteResult ok = await store.ImportConfigAsync(MobileConfig());
        Assert.True(ok.IsSuccess);
        Assert.NotEqual("old-content", await File.ReadAllTextAsync(configPath));
    }

    [Fact]
    public async Task Bounded_file_reader_reports_size_and_read_failures()
    {
        byte[] data = Enumerable.Range(0, 10).Select(i => (byte)i).ToArray();
        MobileImportFileRead exact = await MobileImportFile.ReadBoundedAsync(new MemoryStream(data), 10);
        Assert.True(exact.IsSuccess);
        Assert.Equal(data, exact.Bytes);

        MobileImportFileRead tooLarge = await MobileImportFile.ReadBoundedAsync(new MemoryStream(data), 9);
        Assert.False(tooLarge.IsSuccess);
        Assert.Equal("mobile.import.error.too_large", tooLarge.ErrorCode);

        var disposed = new MemoryStream(data);
        disposed.Dispose();
        MobileImportFileRead failed = await MobileImportFile.ReadBoundedAsync(disposed, 10);
        Assert.False(failed.IsSuccess);
        Assert.Equal("mobile.import.error.read", failed.ErrorCode);
    }

    [Fact]
    public async Task View_model_validates_previews_confirms_and_keeps_the_old_file_when_editing_invalidates_the_draft()
    {
        using var temp = new TempDirectory();
        MobileClientConfigPaths paths = MobileClientConfigPaths.FromDirectory(temp.Combine("files"));
        var store = new MobileConfigImportStore(paths.ConfigPath, paths.TrustRootPath);
        var changes = new List<string?>();
        int savedCallbacks = 0;
        var viewModel = new MobileImportViewModel(store,
            key => "T:" + key,
            (key, args) => "F:" + key + ":" + string.Join(",", args),
            () => savedCallbacks++);
        viewModel.PropertyChanged += (_, args) => changes.Add(args.PropertyName);

        Assert.Equal("T:mobile.import.title", viewModel.ImportTitle);
        Assert.False(viewModel.ConfirmEnabled);
        Assert.False(await viewModel.ConfirmConfigAsync());
        Assert.Equal(0, savedCallbacks);
        Assert.Contains(store.ConfigPath, viewModel.DestinationText);
        Assert.Contains(store.TrustRootPath, viewModel.TrustDestinationText);

        string config = MobileConfig();
        viewModel.ImportText = config;
        Assert.True(viewModel.HasConfigPreview);
        Assert.True(viewModel.ConfigPreviewValid);
        Assert.True(viewModel.ConfirmEnabled);
        Assert.StartsWith("F:mobile.import.preview.valid:1,1,edge-a,127.0.0.1,4433", viewModel.ConfigPreviewTitle);
        Assert.Empty(viewModel.ConfigDiagnosticLines);

        Assert.True(await viewModel.ConfirmConfigAsync());
        Assert.Equal(1, savedCallbacks);
        Assert.True(viewModel.HasSuccessStatus);
        Assert.False(viewModel.HasErrorStatus);
        Assert.Contains("mobile.import.confirmed", viewModel.StatusText);
        Assert.Contains(store.ConfigPath, viewModel.StatusText);
        Assert.Equal(config, await File.ReadAllTextAsync(store.ConfigPath));

        viewModel.ImportText = "{ \"version\": 1 }";
        Assert.True(viewModel.HasConfigPreview);
        Assert.True(viewModel.ConfigPreviewInvalid);
        Assert.False(viewModel.ConfirmEnabled);
        Assert.NotEmpty(viewModel.ConfigDiagnosticLines);
        Assert.False(await viewModel.ConfirmConfigAsync());
        Assert.Equal(1, savedCallbacks);
        Assert.Equal(config, await File.ReadAllTextAsync(store.ConfigPath));
        Assert.Contains(string.Empty, changes);
    }

    [Fact]
    public async Task View_model_handles_file_bytes_clipboard_and_trust_root_previews()
    {
        using var temp = new TempDirectory();
        MobileClientConfigPaths paths = MobileClientConfigPaths.FromDirectory(temp.Combine("files"));
        var store = new MobileConfigImportStore(paths.ConfigPath, paths.TrustRootPath);
        var viewModel = new MobileImportViewModel(store, key => key, (key, args) => key + ":" + string.Join(",", args));
        string config = MobileConfig();
        byte[] bomConfig = Encoding.UTF8.GetPreamble().Concat(Encoding.UTF8.GetBytes(config)).ToArray();

        viewModel.LoadConfigFromBytes(bomConfig);
        Assert.Equal(config, viewModel.ImportText);
        Assert.True(viewModel.ConfigPreviewValid);
        Assert.True(viewModel.ConfirmEnabled);
        Assert.False(viewModel.HasErrorStatus);

        viewModel.LoadConfigFromBytes(new byte[] { 0x7B, 0xFF, 0x7D });
        Assert.Equal(string.Empty, viewModel.ImportText);
        Assert.True(viewModel.ConfigPreviewInvalid);
        Assert.False(viewModel.ConfirmEnabled);
        Assert.True(viewModel.HasErrorStatus);
        Assert.Contains("mobile.import.error.not_utf8", viewModel.StatusText);

        viewModel.ImportText = config;
        viewModel.ApplyClipboardText(null);
        Assert.Equal(config, viewModel.ImportText);
        Assert.True(viewModel.ConfigPreviewValid);
        Assert.True(viewModel.HasErrorStatus);
        Assert.Contains("mobile.import.error.clipboard_empty", viewModel.StatusText);

        viewModel.ApplyClipboardText(config);
        Assert.False(viewModel.HasStatus);
        Assert.True(viewModel.ConfigPreviewValid);

        viewModel.ReportReadError("mobile.import.error.too_large");
        Assert.True(viewModel.HasErrorStatus);
        Assert.Contains("mobile.import.error.too_large", viewModel.StatusText);
        viewModel.ReportUnavailable();
        Assert.Contains("mobile.import.error.unavailable", viewModel.StatusText);

        using MobileSyntheticCertificate certificates = MobileSyntheticCertificate.Create("edge.test");
        byte[] pemBytes = Encoding.UTF8.GetBytes(CertificatePem(certificates.Root));
        viewModel.PreviewTrustRoots(Encoding.UTF8.GetBytes("bad pem"));
        Assert.True(viewModel.HasTrustPreview);
        Assert.True(viewModel.TrustPreviewInvalid);
        Assert.False(viewModel.CanConfirmTrustRoots);
        Assert.False(await viewModel.ConfirmTrustRootsAsync());
        Assert.False(File.Exists(store.TrustRootPath));

        viewModel.PreviewTrustRoots(pemBytes);
        Assert.True(viewModel.TrustPreviewValid);
        Assert.True(viewModel.CanConfirmTrustRoots);
        Assert.Equal("mobile.import.trust.valid:1", viewModel.TrustPreviewTitle);
        Assert.True(await viewModel.ConfirmTrustRootsAsync());
        Assert.Equal(pemBytes, await File.ReadAllBytesAsync(store.TrustRootPath));
        Assert.True(viewModel.HasSuccessStatus);
        Assert.Contains("mobile.import.trust.confirmed", viewModel.StatusText);
        Assert.Contains(store.TrustRootPath, viewModel.StatusText);

        viewModel.RefreshText();
    }

    [Fact]
    public async Task View_model_without_a_store_reports_unavailable_destination_and_cannot_confirm()
    {
        var viewModel = new MobileImportViewModel(null, key => "T:" + key, (key, args) => "F:" + key);
        viewModel.ImportText = MobileConfig();

        Assert.Equal("T:mobile.import.destination.unavailable", viewModel.DestinationText);
        Assert.Equal("T:mobile.import.destination.unavailable", viewModel.TrustDestinationText);
        Assert.True(viewModel.ConfigPreviewValid);
        Assert.False(viewModel.ConfirmEnabled);
        Assert.False(await viewModel.ConfirmConfigAsync());
        Assert.False(viewModel.CanConfirmTrustRoots);
        Assert.False(await viewModel.ConfirmTrustRootsAsync());
    }
}